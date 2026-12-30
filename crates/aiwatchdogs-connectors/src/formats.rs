//! Multi-format dataset sniffing and bounded, safe parsers for CSV, JSON, JSONL,
//! OOXML XLSX, XML, HTML, PDF (pure Rust via `lopdf` with optional `pdftotext` fallback),
//! and World Bank STEP procurement notices.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{Cursor, Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use aiwatchdogs_core::numbers::parse_decimal;
use csv::ReaderBuilder;
use lopdf::{
    content::Content as PdfContent, xref::XrefEntry as PdfXrefEntry,
    xref::XrefRecovery as PdfXrefRecovery, DecompressError as PdfDecompressError,
    Dictionary as PdfDictionary, Document as PdfDocument, Encoding as PdfEncoding,
    Error as PdfError, LoadOptions as PdfLoadOptions, Object as PdfObject, ObjectId as PdfObjectId,
    ObjectStream as PdfObjectStream, Stream as PdfStream,
};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use quick_xml::events::Event;
use quick_xml::Reader as XmlReader;
use regex::Regex;
use scraper::{ElementRef, Html, Node};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use url::Url;
use zip::ZipArchive;

use crate::decompress::{read_zip_member_by_name_bounded, DecompressionBudget};
use crate::ocds::{
    flatten_ocds_release, infer_ocds_jurisdiction, is_http_url, is_ocds_flat_row,
    looks_like_ocds_release, normalize_currency, normalize_fy, normalize_ocds_flat_row,
    normalize_procurement_method, parse_datetime_flex, to_float_safe, to_int_opt, val_to_str,
};
use crate::ConnectorError;

/// Maximum rows allowed while parsing tabular/JSON/HTML datasets.
pub const DEFAULT_MAX_PARSE_ROWS: usize = 250_000;
/// Maximum PDF pages allowed per document.
pub const DEFAULT_MAX_PDF_PAGES: usize = 1000;
/// Maximum extracted text characters allowed per PDF/HTML document.
pub const DEFAULT_MAX_PDF_CHARS: usize = 50_000_000;
/// Maximum shared strings permitted in an XLSX `sharedStrings.xml` table.
pub const DEFAULT_MAX_SHARED_STRINGS: usize = 500_000;
/// Maximum cumulative materialized cell string bytes across an XLSX workbook (64 MiB).
pub const DEFAULT_MAX_XLSX_MATERIALIZED_BYTES: usize = 64 * 1024 * 1024;
/// Maximum columns permitted in a single CSV header or data row.
const MAX_CSV_COLS: usize = 2_048;
/// Base cumulative materialized key/value bytes cap for small/sparse CSV datasets (64 MiB).
const DEFAULT_MAX_CSV_MATERIALIZED_BYTES: usize = 64 * 1024 * 1024;
/// Upper ceiling on materialized CSV bytes for large dense datasets (512 MiB), scaled from raw
/// CSV byte size so small sparse amplification bombs remain strictly capped at 64 MiB.
const MAX_CSV_MATERIALIZED_BYTES_CEILING: usize = 512 * 1024 * 1024;
/// Maximum cumulative materialized cell/record bytes across parsed HTML tables (64 MiB).
const DEFAULT_MAX_HTML_MATERIALIZED_BYTES: usize = 64 * 1024 * 1024;
/// Fixed per-entry structural heap overhead (bytes) charged per materialized cell/map entry
/// (`BTreeMap` node + key/value `String` allocation overhead) across CSV, XLSX, and HTML parsers.
const MATERIALIZED_ENTRY_OVERHEAD_BYTES: usize = 64;
/// Base cumulative materialized cells/entries permitted per CSV, XLSX, or HTML dataset.
const MAX_MATERIALIZED_CELLS: usize = 1_000_000;
/// Upper ceiling on materialized CSV cells for large dense datasets (5,000,000 cells), scaled
/// from raw CSV byte size so small sparse amplification bombs remain strictly capped at 1,000,000.
const MAX_CSV_MATERIALIZED_CELLS_CEILING: usize = 5_000_000;
/// Maximum cumulative `/Subtype /Form` XObject `Do` invocations permitted per PDF before `pdftotext`.
const MAX_PDF_FORM_DO_INVOCATIONS: usize = 4_096;
/// Maximum nesting depth permitted for recursive `/Subtype /Form` XObject `Do` chains.
const MAX_PDF_FORM_DO_DEPTH: usize = 32;
/// Maximum compressed `/ObjStm` containers permitted on encrypted PDFs (eagerly unpacked by `lopdf`).
const MAX_ENCRYPTED_PDF_OBJSTMS: usize = 512;
/// RFC 3986 path-segment percent-encoding set for World Bank notice IDs (encodes `/`, `.`, `?`, `#`, etc.).
const WB_NOTICE_ID_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'~');
/// Maximum populated columns permitted in a single XLSX row.
const MAX_XLSX_COLS_PER_ROW: usize = 2_048;
/// Maximum OOXML column index (`XFD` = 16,383, 0-based).
const MAX_XLSX_COL_INDEX: usize = 16_383;
/// Maximum bytes permitted in a single XLSX shared string entry (1 MiB).
const MAX_XLSX_SINGLE_SHARED_STRING_BYTES: usize = 1024 * 1024;
/// Maximum cumulative bytes permitted across all entries in `xl/sharedStrings.xml` (64 MiB).
const MAX_XLSX_TOTAL_SHARED_STRING_BYTES: usize = 64 * 1024 * 1024;
/// Maximum award rows merged per single `ocid` in XLSX `tenders`+`awards` auto-join.
const MAX_XLSX_AWARDS_PER_OCID: usize = 64;
/// Maximum cumulative map entries across XLSX `tenders`+`awards` auto-join.
const MAX_XLSX_JOIN_TOTAL_ENTRIES: usize = 2_000_000;
/// Maximum cumulative stream decompression budget (bytes) across all pages in pure-Rust `lopdf`.
pub(crate) const MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES: usize = 128 * 1024 * 1024;
/// Maximum cumulative bytes decompressed from PDF XMP `/Metadata` streams during PII inspection.
const MAX_PDF_METADATA_STREAM_BYTES: usize = 4 * 1024 * 1024;
/// Maximum consecutive single-cell banner/title rows buffered before committing a single-column XLSX header.
const MAX_XLSX_BANNER_LOOKAHEAD: usize = 10;
/// Maximum DOM traversal depth for iterative HTML walkers.
const MAX_HTML_DOM_DEPTH: usize = 256;
/// Maximum DOM nodes visited in a single HTML walk / table extraction pass.
const MAX_HTML_DOM_NODES: usize = 500_000;
/// Default subprocess timeout (seconds) for `pdftotext -layout`.
pub const DEFAULT_PDFTOTEXT_TIMEOUT_SECS: u64 = 60;
/// Hard ceiling on buffered `pdftotext` stdout bytes (32 MiB) to prevent memory amplification.
const MAX_PDFTOTEXT_STDOUT_BYTES: u64 = 32 * 1024 * 1024;
/// Virtual address-space limit (bytes) enforced on `pdftotext` via `prlimit --as=...` on Linux.
#[cfg(target_os = "linux")]
const PDFTOTEXT_RLIMIT_AS_BYTES: u64 = 512 * 1024 * 1024;

static PDFTOTEXT_AVAILABLE: LazyLock<bool> = LazyLock::new(|| {
    Command::new("pdftotext")
        .arg("-v")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
});

#[cfg(target_os = "linux")]
static PRLIMIT_AVAILABLE: LazyLock<bool> = LazyLock::new(|| {
    Command::new("prlimit")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
});

/// Return `true` when Poppler's `pdftotext` binary is installed and executable on `PATH`.
pub fn pdftotext_available() -> bool {
    *PDFTOTEXT_AVAILABLE
}

fn require_pdftotext_env() -> bool {
    std::env::var("AIWATCHDOGS_REQUIRE_PDFTOTEXT")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

fn pdftotext_timeout() -> Duration {
    let secs = std::env::var("AIWATCHDOGS_PDFTOTEXT_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_PDFTOTEXT_TIMEOUT_SECS)
        .clamp(5, 300);
    Duration::from_secs(secs)
}

static ALPHA3_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z]{3,}").expect("valid static regex"));
static ACCESS_DENIED_TITLE_H1_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<(?:title|h1)\b[^>]*>[^<]{0,120}\baccess\s+denied\b[^<]{0,120}</(?:title|h1)>")
        .expect("valid static regex")
});
static CGA_FY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)Budget\s+Estimates\s+(20[0-9]{2})\s*[-–]\s*([0-9]{4}|[0-9]{2})\b")
        .expect("valid static regex")
});
static CGA_UPTO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)Actuals[@\s]*up\s*to\s+([A-Za-z]+)\.?[,\s]+(20[0-9]{2})\b")
        .expect("valid static regex")
});
static WB_AWARDED_HEAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:awarded|successful)\s+(?:bidder(?:\(s\)|s)?|firm(?:/individual|s)?|consultant(?:\(s\)|s)?|contractor(?:\(s\)|s)?|supplier(?:\(s\)|s)?)\s*[:|-]*")
        .expect("valid static regex")
});
static WB_EVALUATED_HEAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:other\s+)?evaluated\s+(?:bidder(?:\(s\)|s)?|firm(?:/individual|s)?|consultant(?:\(s\)|s)?|contractor(?:\(s\)|s)?|supplier(?:\(s\)|s)?)\s*[:|-]*")
        .expect("valid static regex")
});
static WB_REJECTED_HEAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:rejected|non[\s-]*responsive|disqualified)\s+(?:bidder(?:\(s\)|s)?|firm(?:/individual|s)?|consultant(?:\(s\)|s)?|contractor(?:\(s\)|s)?|supplier(?:\(s\)|s)?)\s*[:|-]*")
        .expect("valid static regex")
});
static WB_STOP_HEAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:scope\s+of\s+contract|contract\s+signature\s+date|duration\s+of\s+contract|evaluation\s+currency|beneficial\s+ownership|summary\s+of\s+contract|selection\s+method|procurement\s+method|project\s+id|country\s*:?\s*$)")
        .expect("valid static regex")
});
static WB_NAME_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:name|bidder\s*name|firm\s*name|consultant\s*name|supplier\s*name)\s*[:|]\s*(.+)$",
    )
    .expect("valid static regex")
});
static WB_SUPPLIER_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.*?)\s*\((\d{4,12})\)\s*$").expect("valid static regex"));
static WB_META_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:address|country|city|province|postal|zip|phone|tel|fax|email|read[\s-]*out|evaluated\s+price|signed\s+contract|contract\s+price|contract\s+signature|duration|reason\s+for\s+rejection|rejection\s+reason|currency|price|amount|score|rank|technical\s+score|financial\s+score|combined\s+score)\b")
        .expect("valid static regex")
});
static WB_SIGNED_INR_RE_1: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:signed\s+contract\s+price|final\s+contract\s+price|contract\s+price|awarded\s+(?:price|value|amount))[^0-9]{0,50}?(?:INR|Rs\.?|₹|Indian\s+Rupees?)\s*([0-9][0-9,]*(?:\.\d+)?)(?:[ \t]*(crores?|crs?|cr|lakhs?|lacs?|lac|millions?|mn|billions?|bn|thousands?|k)\b)?")
        .expect("valid static regex")
});
static WB_SIGNED_INR_RE_2: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:signed\s+contract\s+price|final\s+contract\s+price|contract\s+price|awarded\s+(?:price|value|amount))[^0-9]{0,50}?([0-9][0-9,]*(?:\.\d+)?)(?:[ \t]*(crores?|crs?|cr|lakhs?|lacs?|lac|millions?|mn|billions?|bn|thousands?|k)\b)?[ \t]*(?:INR|Indian\s+Rupees?)")
        .expect("valid static regex")
});
static WB_AWARD_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:contract\s+signature\s+date|date\s+of\s+contract\s+signature|date\s+of\s+award|award\s+date)\s*[:|]?\s*(?:\(YYYY/MM/DD\)\s*|\([^)]{1,16}\)\s*)?([0-9]{1,2}[-/\s][A-Za-z0-9]{2,9}[-/\s]20\d{2}|20\d{2}[/-]\d{2}[/-]\d{2})")
        .expect("valid static regex")
});

const ACCESS_DENIED_WAF_CUES: &[&str] = &[
    "you don't have permission",
    "you do not have permission",
    "reference #",
    "akamai",
    "cloudflare",
    "incapsula",
    "imperva",
    "request blocked",
    "error 403",
    "403 forbidden",
];

/// Tuple returned by tabular/HTML/PDF/JSONL parsers: `(records, preview_text, resolved_format_or_locator)`.
pub type ParsedFormatTuple = (Vec<Map<String, Value>>, String, String);

/// A single extracted page from a PDF document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfPage {
    pub page: usize,
    pub raw_text: String,
}

/// Output returned by [`parse_json_bytes`].
#[derive(Debug, Clone)]
pub struct ParsedJson {
    pub records: Vec<Map<String, Value>>,
    pub preview: String,
    pub payload: Option<Value>,
    pub format: String,
}

/// Output returned by [`parse_xlsx_bytes`].
#[derive(Debug, Clone)]
pub struct ParsedXlsx {
    pub records: Vec<Map<String, Value>>,
    pub preview: String,
    pub format: String,
    pub source_locator: String,
}

/// Decode bytes as UTF-8 (lossy) and strip a leading UTF-8 BOM (`\u{feff}`) if present.
pub(crate) fn decode_utf8_sig_lossy(raw_bytes: &[u8]) -> String {
    let trimmed = raw_bytes
        .strip_prefix(&[0xef, 0xbb, 0xbf])
        .unwrap_or(raw_bytes);
    String::from_utf8_lossy(trimmed).into_owned()
}

/// Decode text bytes cleanly across UTF-8 (with optional BOM), UTF-16LE/BE (with BOM),
/// and legacy Windows-1252 / ISO-8859-1 encodings used on government portals.
pub(crate) fn decode_text_bytes(raw_bytes: &[u8]) -> String {
    if let Some(rest) = raw_bytes.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        if let Ok(s) = std::str::from_utf8(rest) {
            return s.to_string();
        }
        return decode_windows_1252(rest);
    }
    if let Some(rest) = raw_bytes.strip_prefix(&[0xff, 0xfe]) {
        return decode_utf16_le(rest);
    }
    if let Some(rest) = raw_bytes.strip_prefix(&[0xfe, 0xff]) {
        return decode_utf16_be(rest);
    }
    if let Ok(s) = std::str::from_utf8(raw_bytes) {
        return s.to_string();
    }
    decode_windows_1252(raw_bytes)
}

fn decode_windows_1252(bytes: &[u8]) -> String {
    const CP1252_80_9F: [char; 32] = [
        '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
        '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
    ];
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x80..=0x9F).contains(&b) {
            out.push(CP1252_80_9F[(b - 0x80) as usize]);
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// Split text into line slices preserving `\r\n`, `\n`, or standalone `\r` line endings.
fn split_lines_inclusive_any(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                out.push(&text[start..=i]);
                i += 1;
                start = i;
            }
            b'\r' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    out.push(&text[start..=i + 1]);
                    i += 2;
                } else {
                    out.push(&text[start..=i]);
                    i += 1;
                }
                start = i;
            }
            _ => i += 1,
        }
    }
    if start < bytes.len() {
        out.push(&text[start..]);
    }
    out
}

/// Find the first byte offset of `delim` outside CSV double-quoted fields.
fn find_unquoted_delim(line: &str, delim: u8) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'"' {
            if in_quotes && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                i += 2;
                continue;
            }
            in_quotes = !in_quotes;
        } else if !in_quotes && ch == delim {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Truncate a string to at most `max_chars` Unicode scalar values cleanly.
pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Collapse runs of Unicode whitespace (including NBSP) into single ASCII spaces.
pub(crate) fn collapse_ws(s: &str) -> String {
    s.replace('\u{00a0}', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Disambiguate duplicate non-empty column headers by appending `_2`, `_3`, ... while avoiding
/// collisions with already-present suffixed column names.
fn deduplicate_headers(raw_headers: &[String]) -> Vec<String> {
    let mut used: HashSet<String> = raw_headers
        .iter()
        .filter(|h| !h.is_empty())
        .cloned()
        .collect();
    let mut emitted_first: HashSet<String> = HashSet::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut out = Vec::with_capacity(raw_headers.len());

    for h in raw_headers {
        if h.is_empty() {
            out.push(String::new());
            continue;
        }
        if emitted_first.insert(h.clone()) {
            counts.entry(h.clone()).or_insert(1);
            out.push(h.clone());
        } else {
            let mut n = counts.get(h).copied().unwrap_or(1) + 1;
            let mut cand = format!("{h}_{n}");
            while !used.insert(cand.clone()) {
                n += 1;
                cand = format!("{h}_{n}");
            }
            counts.insert(h.clone(), n);
            out.push(cand);
        }
    }
    out
}

// ============================================================================
// 1. Format sniffing
// ============================================================================

/// Infer format purely from a file path or URL extension / query parameter.
pub fn infer_format_from_ref(reference: &str) -> Option<&'static str> {
    if reference.is_empty() {
        return None;
    }
    let (lower_path, lower_query) = if is_http_url(reference) {
        if let Ok(u) = Url::parse(reference.trim()) {
            (
                u.path().to_ascii_lowercase(),
                u.query().unwrap_or("").to_ascii_lowercase(),
            )
        } else {
            (reference.to_ascii_lowercase(), String::new())
        }
    } else {
        (reference.to_ascii_lowercase(), String::new())
    };

    if lower_path.ends_with(".tar")
        || lower_path.ends_with(".tar.gz")
        || lower_path.ends_with(".tgz")
        || lower_query.contains(".tar.gz")
        || lower_query.contains(".tgz")
    {
        return Some("tar");
    }
    if lower_path.ends_with(".gz") || lower_query.contains(".gz") {
        return Some("gzip");
    }
    if lower_path.ends_with(".xlsx") {
        return Some("xlsx");
    }
    if lower_path.ends_with(".json.zip") || lower_path.ends_with(".zip") {
        return Some("zip");
    }
    if lower_path.ends_with(".jsonl")
        || lower_path.ends_with(".ndjson")
        || lower_query.contains(".jsonl")
        || lower_query.contains(".ndjson")
    {
        return Some("jsonl");
    }
    if lower_path.ends_with(".csv")
        || lower_query.contains(".csv")
        || lower_path.ends_with(".tsv")
        || lower_query.contains(".tsv")
    {
        return Some("csv");
    }
    if lower_path.ends_with(".json") {
        return Some("json");
    }
    if lower_path.ends_with(".pdf") {
        return Some("pdf");
    }
    if lower_path.ends_with(".html")
        || lower_path.ends_with(".htm")
        || lower_path.ends_with(".aspx")
    {
        return Some("html");
    }
    if lower_path.ends_with(".xml") {
        return Some("xml");
    }
    if lower_path.ends_with(".txt") {
        return Some("txt");
    }
    None
}

/// Distinguish OOXML `.xlsx` workbooks from ordinary `.zip` archives by inspecting zip entries.
pub fn is_xlsx_zip_bytes(raw_bytes: &[u8]) -> bool {
    let Ok(archive) = ZipArchive::new(Cursor::new(raw_bytes)) else {
        return false;
    };
    let mut has_content_types = false;
    let mut has_xl_prefix = false;
    for i in 0..archive.len() {
        if let Some(Ok(name)) = archive.name_for_index(i) {
            if name.as_ref() == "xl/workbook.xml" {
                return true;
            }
            if name.as_ref() == "[Content_Types].xml" {
                has_content_types = true;
            }
            if name.starts_with("xl/") {
                has_xl_prefix = true;
            }
        }
    }
    has_content_types && has_xl_prefix
}

struct RecordDelimCounts {
    raw: [usize; 3],
    trimmed: [usize; 3],
    end: usize,
    blank: bool,
}

fn count_record_delims(bytes: &[u8], start: usize) -> RecordDelimCounts {
    let mut i = start;
    while i < bytes.len() && matches!(bytes[i], b'\r' | b'\n') {
        i += 1;
    }
    if i >= bytes.len() {
        return RecordDelimCounts {
            raw: [0; 3],
            trimmed: [0; 3],
            end: i,
            blank: true,
        };
    }
    let mut in_quotes = false;
    let mut raw = [0usize; 3];
    let mut trimmed = [0usize; 3];
    let mut blank = true;

    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'"' {
            blank = false;
            trimmed = raw;
            if in_quotes && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                i += 2;
                continue;
            }
            in_quotes = !in_quotes;
        } else if !in_quotes {
            if ch == b'\r' || ch == b'\n' {
                break;
            }
            match ch {
                b',' => {
                    raw[0] += 1;
                    // For `;` and `\t`, a comma is non-empty content inside a field.
                    trimmed[1] = raw[1];
                    trimmed[2] = raw[2];
                    blank = false;
                }
                b';' => {
                    raw[1] += 1;
                    trimmed[0] = raw[0];
                    trimmed[2] = raw[2];
                    blank = false;
                }
                b'\t' => {
                    raw[2] += 1;
                }
                b' ' => {}
                _ => {
                    blank = false;
                    trimmed = raw;
                }
            }
        } else {
            if !ch.is_ascii_whitespace() {
                blank = false;
            }
            trimmed = raw;
        }
        i += 1;
    }
    RecordDelimCounts {
        raw,
        trimmed,
        end: i,
        blank,
    }
}

/// Choose among separators in the header by matching the number of
/// unquoted fields in following records. Grouping commas in Indian rupee
/// amounts and trailing empty delimiters do not turn TSV/semicolon exports
/// into comma CSV.
pub fn sniff_csv_delimiter_from_sample(sample: &str) -> u8 {
    let bytes = sample.as_bytes();
    let mut header = count_record_delims(bytes, 0);
    while header.blank && header.end < bytes.len() {
        let next = count_record_delims(bytes, header.end);
        if next.end <= header.end {
            break;
        }
        header = next;
    }
    let mut start = header.end;
    let mut matches = [0usize; 3];
    let mut sampled = 0usize;
    while sampled < 4 && start < bytes.len() {
        let rec = count_record_delims(bytes, start);
        if rec.end <= start {
            break;
        }
        start = rec.end;
        if rec.blank {
            continue;
        }
        sampled += 1;
        for i in 0..3 {
            if header.raw[i] > 0
                && (rec.raw[i] == header.raw[i]
                    || (header.trimmed[i] > 0 && rec.trimmed[i] == header.trimmed[i]))
            {
                matches[i] += 1;
            }
        }
    }
    // On equal match consistency, prefer `\t` over `;` over `,` because tabs
    // and semicolons rarely appear inside formatted numbers like `12,345` or
    // prose labels like `Department, State`.
    let mut best: Option<usize> = None;
    for i in 0..3 {
        if header.raw[i] == 0 {
            continue;
        }
        let score = (matches[i], i == 2, header.trimmed[i], i);
        let better = match best {
            None => true,
            Some(prev) => {
                let prev_score = (matches[prev], prev == 2, header.trimmed[prev], prev);
                score > prev_score
            }
        };
        if better {
            best = Some(i);
        }
    }
    b",;\t"[best.unwrap_or(0)]
}

/// Return `true` for leading `#` metadata banner/comment lines, and `false` for real CSV headers
/// starting with `#` (such as `#,Name,Amount`, `#ID,Name,Amount`, `# ID,Name,Amount`).
pub fn is_csv_comment_line(line: &str, next_line: Option<&str>) -> bool {
    is_csv_comment_line_with_delim(line, next_line, None)
}

fn is_csv_comment_line_with_delim(
    line: &str,
    next_line: Option<&str>,
    explicit_delim: Option<u8>,
) -> bool {
    let stripped = line.trim_start();
    let Some(after_hash) = stripped.strip_prefix('#') else {
        return false;
    };
    if after_hash.starts_with([',', ';', '\t']) {
        return false;
    }
    let delim = explicit_delim.unwrap_or_else(|| {
        if let Some(nxt) = next_line {
            let pair = format!("{stripped}\n{}", nxt.trim_start());
            sniff_csv_delimiter_from_sample(&pair)
        } else {
            sniff_csv_delimiter_from_sample(stripped)
        }
    });
    let Some(first_sep) = find_unquoted_delim(stripped, delim) else {
        return true;
    };
    let first_cell = &stripped[..first_sep];
    // Compact header token like "#ID" or "#Sr_No" with no whitespace -> real header row.
    if !first_cell.chars().any(char::is_whitespace) && first_cell.len() <= 40 {
        return false;
    }
    // Short spaced header label like "# ID,Name,Amount" whose column count matches next row.
    if let Some(nxt) = next_line {
        if first_cell.trim().len() <= 32 && !first_cell.contains(':') {
            let mut r1 = ReaderBuilder::new()
                .has_headers(false)
                .delimiter(delim)
                .flexible(true)
                .from_reader(stripped.as_bytes());
            let mut r2 = ReaderBuilder::new()
                .has_headers(false)
                .delimiter(delim)
                .flexible(true)
                .from_reader(nxt.trim_start().as_bytes());
            if let (Some(Ok(c1)), Some(Ok(c2))) = (r1.records().next(), r2.records().next()) {
                if c1.len() >= 2 && c1.len() == c2.len() {
                    return false;
                }
            }
        }
    }
    true
}

/// A spreadsheet export can start with an explicit separator line. Only
/// consume the exact directive so a header such as "sep=1,Name" survives.
fn separator_directive(line: &str) -> Option<u8> {
    let raw = line.trim_end_matches(['\r', '\n']).as_bytes();
    if raw.len() == 5
        && raw[..4].eq_ignore_ascii_case(b"sep=")
        && matches!(raw[4], b',' | b';' | b'\t')
    {
        Some(raw[4])
    } else {
        None
    }
}

/// Trim a trailing incomplete UTF-8 multi-byte sequence caused by fixed-size
/// prefix slicing so valid Indic/UTF-8 text does not fall back to Windows-1252.
fn trim_trailing_incomplete_utf8(slice: &[u8]) -> &[u8] {
    let body = slice.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(slice);
    match std::str::from_utf8(body) {
        Ok(_) => slice,
        Err(err) if err.error_len().is_none() => {
            let bom_len = slice.len() - body.len();
            &slice[..bom_len + err.valid_up_to()]
        }
        Err(_) => slice,
    }
}

/// Heuristically detect comma/semicolon/tab-delimited tabular data in extensionless files.
pub fn looks_like_csv_bytes(raw_bytes: &[u8]) -> bool {
    let mut sample_slice = &raw_bytes[..raw_bytes.len().min(16_384)];
    let utf16 = sample_slice.starts_with(&[0xff, 0xfe]) || sample_slice.starts_with(&[0xfe, 0xff]);
    if sample_slice.is_empty() || (!utf16 && sample_slice.contains(&0)) {
        return false;
    }
    if !utf16 && raw_bytes.len() > sample_slice.len() {
        sample_slice = trim_trailing_incomplete_utf8(sample_slice);
    }
    let sample = decode_text_bytes(sample_slice);
    if sample.contains('\0') {
        return false;
    }
    let lines: Vec<&str> = split_lines_inclusive_any(&sample)
        .into_iter()
        .filter(|ln| !ln.trim().is_empty())
        .collect();
    if lines.is_empty() {
        return false;
    }

    let mut idx = 0usize;
    while idx < lines.len() && is_csv_comment_line(lines[idx], lines.get(idx + 1).copied()) {
        idx += 1;
    }
    if idx >= lines.len() {
        return false;
    }
    let explicit = separator_directive(lines[idx]);
    if explicit.is_some() {
        idx += 1;
        while idx < lines.len()
            && is_csv_comment_line_with_delim(lines[idx], lines.get(idx + 1).copied(), explicit)
        {
            idx += 1;
        }
        if idx >= lines.len() {
            return false;
        }
    }
    let first_non_empty = lines[idx].trim_start();
    if first_non_empty.starts_with(['{', '[', '<']) {
        return false;
    }

    let tail_end = (idx + 12).min(lines.len());
    let tail_sample = lines[idx..tail_end].concat();
    let delim = explicit.unwrap_or_else(|| sniff_csv_delimiter_from_sample(&tail_sample));

    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .delimiter(delim)
        .flexible(true)
        .from_reader(tail_sample.as_bytes());

    let mut rows: Vec<Vec<String>> = Vec::new();
    for rec_res in reader.records().take(5) {
        let Ok(rec) = rec_res else {
            return false;
        };
        let vals: Vec<String> = rec.iter().map(str::to_string).collect();
        if vals.iter().any(|c| !c.trim().is_empty()) {
            rows.push(vals);
        }
    }
    if rows.is_empty() {
        return false;
    }
    let effective_len = |r: &[String]| {
        r.iter()
            .rposition(|c| !c.trim().is_empty())
            .map(|i| i + 1)
            .unwrap_or(0)
    };
    let col_count = rows[0].len();
    let eff_col_count = effective_len(&rows[0]);
    if col_count < 2 || eff_col_count < 2 {
        return false;
    }
    if rows.len() >= 2 {
        let matching = rows[1..]
            .iter()
            .filter(|r| r.len() == col_count || effective_len(r) == eff_col_count)
            .count();
        return matching >= 1;
    }
    rows[0].iter().all(|c| c.trim().len() <= 80)
        && rows[0]
            .iter()
            .filter(|c| c.chars().any(char::is_alphabetic))
            .count()
            >= 1
}

/// Sniff dataset format from magic bytes, `Content-Type`, URL/path extension, canonical URL hint,
/// and content heuristics (safe for extensionless staged files and HTML soft-404 responses).
pub fn infer_format(
    bytes: &[u8],
    path_or_url: &str,
    content_type: &str,
    source_url_hint: &str,
) -> String {
    infer_format_with_override(bytes, path_or_url, None, content_type, source_url_hint)
}

/// Return `true` when `bytes` begins with the `%PDF-` header after an optional leading UTF-8 BOM
/// and bounded leading ASCII whitespace (per ISO 32000-1 §7.5.2, without matching `%PDF-` inside
/// arbitrary HTML/CSV/JSON content).
pub(crate) fn has_pdf_magic(bytes: &[u8]) -> bool {
    let after_bom = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let scan = &after_bom[..after_bom.len().min(1024 + 5)];
    let trimmed = scan.trim_ascii_start();
    trimmed.starts_with(b"%PDF-") && (scan.len() - trimmed.len()) <= 1024
}

/// Same as [`infer_format`], honoring an explicit caller format override when provided.
pub fn infer_format_with_override(
    bytes: &[u8],
    path_or_url: &str,
    explicit_fmt: Option<&str>,
    content_type: &str,
    source_url_hint: &str,
) -> String {
    if let Some(fmt) = explicit_fmt {
        let cleaned = fmt.trim().trim_start_matches('.').to_ascii_lowercase();
        if cleaned == "tsv" {
            return "csv".into();
        }
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    let ct = content_type.to_ascii_lowercase();

    // 1. Binary magic bytes are ground truth.
    if has_pdf_magic(bytes) {
        return "pdf".to_string();
    }
    if bytes.len() > 262 && &bytes[257..262] == b"ustar" {
        return "tar".to_string();
    }
    let ref_fmt = infer_format_from_ref(path_or_url);
    let hint_fmt = if ref_fmt.is_none() && !source_url_hint.is_empty() {
        infer_format_from_ref(source_url_hint)
    } else {
        None
    };
    let effective_ext_fmt = ref_fmt.or(hint_fmt);

    if bytes.starts_with(&[0x1f, 0x8b]) {
        if effective_ext_fmt == Some("tar") {
            return "tar".to_string();
        }
        return "gzip".to_string();
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        if is_xlsx_zip_bytes(bytes) {
            return "xlsx".to_string();
        }
        return "zip".to_string();
    }

    // 2. Do NOT let URL extension override Content-Type: text/html soft-404 responses.
    if ct.contains("text/html") || ct.contains("application/xhtml+xml") {
        return "html".to_string();
    }
    if ct.contains("application/pdf") {
        return "pdf".to_string();
    }

    // 3. URL / filename extension (falling back to canonical source_url_hint).
    if let Some(ext_fmt) = effective_ext_fmt {
        return ext_fmt.to_string();
    }

    // 4. Content-Type header inspection.
    if ct.contains("spreadsheetml") {
        return "xlsx".to_string();
    }
    if ct.contains("application/gzip") || ct.contains("application/x-gzip") {
        return "gzip".to_string();
    }
    if ct.contains("application/zip") {
        return "zip".to_string();
    }
    if ct.contains("application/x-ndjson") || ct.contains("application/jsonl") {
        return "jsonl".to_string();
    }
    if ct.contains("application/json") || ct.contains("+json") {
        return "json".to_string();
    }
    if ct.contains("text/csv") || ct.contains("text/tab-separated-values") {
        return "csv".to_string();
    }
    if ct.contains("application/xml") || ct.contains("text/xml") {
        return "xml".to_string();
    }
    if ct.contains("text/plain") {
        return "txt".to_string();
    }

    // 5. Content sniffing for extensionless staged files.
    if !bytes.is_empty() {
        let head_bytes = &bytes[..bytes.len().min(1024)];
        let head_nobom = head_bytes
            .strip_prefix(&[0xef, 0xbb, 0xbf])
            .unwrap_or(head_bytes);
        let head_trimmed = String::from_utf8_lossy(head_nobom)
            .trim_start()
            .to_ascii_lowercase();
        if head_trimmed.starts_with("<!doctype html") || head_trimmed.starts_with("<html") {
            return "html".to_string();
        }
        if head_trimmed.starts_with("<?xml") {
            if head_trimmed.contains("<html") {
                return "html".to_string();
            }
            return "xml".to_string();
        }
        if head_trimmed.starts_with('{') || head_trimmed.starts_with('[') {
            let sample_txt = decode_utf8_sig_lossy(&bytes[..bytes.len().min(16_384)]);
            let non_empty: Vec<&str> = sample_txt
                .lines()
                .map(str::trim)
                .filter(|ln| !ln.is_empty())
                .collect();
            if non_empty.len() >= 2
                && non_empty
                    .iter()
                    .take(3)
                    .all(|ln| ln.starts_with('{') && ln.ends_with('}'))
                && serde_json::from_str::<Value>(non_empty[0]).is_ok()
                && serde_json::from_str::<Value>(non_empty[1]).is_ok()
            {
                return "jsonl".to_string();
            }
            return "json".to_string();
        }
        if looks_like_csv_bytes(bytes) {
            return "csv".to_string();
        }
        let check_nul = &bytes[..bytes.len().min(4096)];
        if !check_nul.contains(&0u8) {
            return "txt".to_string();
        }
    }

    "json".to_string()
}

// ============================================================================
// 2. CSV parser
// ============================================================================

/// Parse CSV/TSV/semicolon-delimited bytes while preserving real `#`-prefixed headers and
/// multiline quoted headers, skipping leading `#` metadata comment lines, and normalizing flat OCDS rows.
pub fn parse_csv_bytes(
    raw_bytes: &[u8],
    source_ref: &str,
    max_parse_rows: usize,
) -> Result<(Vec<Map<String, Value>>, String), ConnectorError> {
    parse_csv_bytes_with_opts(raw_bytes, source_ref, max_parse_rows, false)
}

pub(crate) fn parse_csv_bytes_with_opts(
    raw_bytes: &[u8],
    source_ref: &str,
    max_parse_rows: usize,
    assume_currency_inr: bool,
) -> Result<(Vec<Map<String, Value>>, String), ConnectorError> {
    let full_text = decode_text_bytes(raw_bytes);
    let preview = truncate_chars(&full_text, 8192);
    let line_slices: Vec<&str> = split_lines_inclusive_any(&full_text);

    let mut skip_lines = 0usize;
    let mut byte_offset = 0usize;
    while skip_lines < line_slices.len() {
        let cur = line_slices[skip_lines];
        if cur.trim().is_empty() {
            byte_offset += cur.len();
            skip_lines += 1;
            continue;
        }
        let nxt_non_empty = line_slices[skip_lines + 1..]
            .iter()
            .copied()
            .find(|ln| !ln.trim().is_empty());
        if is_csv_comment_line(cur, nxt_non_empty) {
            byte_offset += cur.len();
            skip_lines += 1;
            continue;
        }
        break;
    }

    if skip_lines >= line_slices.len() {
        return Ok((Vec::new(), preview));
    }

    let explicit = separator_directive(line_slices[skip_lines]);
    if explicit.is_some() {
        byte_offset += line_slices[skip_lines].len();
        skip_lines += 1;
        while skip_lines < line_slices.len() {
            let cur = line_slices[skip_lines];
            if cur.trim().is_empty() {
                byte_offset += cur.len();
                skip_lines += 1;
                continue;
            }
            let nxt_non_empty = line_slices[skip_lines + 1..]
                .iter()
                .copied()
                .find(|ln| !ln.trim().is_empty());
            if is_csv_comment_line_with_delim(cur, nxt_non_empty, explicit) {
                byte_offset += cur.len();
                skip_lines += 1;
                continue;
            }
            break;
        }
        if skip_lines >= line_slices.len() {
            return Ok((Vec::new(), preview));
        }
    }
    let remaining = &full_text[byte_offset..];
    let delimiter = explicit.unwrap_or_else(|| {
        let sniff_window: String = remaining.chars().take(16_384).collect();
        sniff_csv_delimiter_from_sample(&sniff_window)
    });

    let mut reader = ReaderBuilder::new()
        .delimiter(delimiter)
        .flexible(true)
        .has_headers(true)
        .from_reader(remaining.as_bytes());

    let raw_headers = reader
        .headers()
        .map_err(|e| {
            ConnectorError::Parse(format!("Failed reading CSV headers in {source_ref}: {e}"))
        })?
        .clone();

    if raw_headers.len() > MAX_CSV_COLS {
        return Err(ConnectorError::SizeLimitExceeded(format!(
            "CSV dataset {source_ref} has {} header columns, exceeding cap of {MAX_CSV_COLS} columns.",
            raw_headers.len()
        )));
    }

    let trimmed_headers: Vec<String> = raw_headers.iter().map(|h| h.trim().to_string()).collect();
    let header_names = deduplicate_headers(&trimmed_headers);
    let header_set: HashSet<String> = header_names
        .iter()
        .filter(|h| !h.is_empty())
        .cloned()
        .collect();
    if header_set.is_empty() {
        return Ok((Vec::new(), preview));
    }
    let effective_header_len = header_names
        .iter()
        .rposition(|h| !h.is_empty())
        .map(|i| i + 1)
        .unwrap_or(0);
    let is_ocds = is_ocds_flat_row(&header_set);
    let source_is_url = is_http_url(source_ref);

    let max_csv_materialized_bytes = raw_bytes.len().saturating_mul(10).clamp(
        DEFAULT_MAX_CSV_MATERIALIZED_BYTES,
        MAX_CSV_MATERIALIZED_BYTES_CEILING,
    );
    let max_csv_materialized_cells =
        (raw_bytes.len() / 12).clamp(MAX_MATERIALIZED_CELLS, MAX_CSV_MATERIALIZED_CELLS_CEILING);

    let mut records: Vec<Map<String, Value>> = Vec::new();
    let mut materialized_bytes: usize = 0;
    let mut materialized_cells: usize = 0;
    for (idx, rec_res) in reader.records().enumerate() {
        let row_idx = idx + 1;
        let rec = rec_res.map_err(|e| {
            ConnectorError::Parse(format!(
                "CSV parse error at row {row_idx} in {source_ref}: {e}"
            ))
        })?;
        if rec.len() > MAX_CSV_COLS {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "CSV dataset {source_ref} row {row_idx} has {} columns, exceeding cap of {MAX_CSV_COLS} columns.",
                rec.len()
            )));
        }

        // Short rows and trailing empty cells (including trailing empty header
        // columns like `a,b,c,`) are common in exports. Extra populated fields
        // beyond the last named header can mean an unquoted grouping comma has
        // shifted one or more columns. Never audit a truncated/shifted row.
        if rec
            .iter()
            .skip(effective_header_len)
            .any(|v| !v.trim().is_empty())
        {
            return Err(ConnectorError::Parse(format!(
                "CSV dataset {source_ref} row {row_idx} has data beyond the {effective_header_len} header columns.",
            )));
        }
        let has_non_empty_val = header_names.iter().enumerate().any(|(col_idx, hdr)| {
            !hdr.is_empty() && !rec.get(col_idx).unwrap_or("").trim().is_empty()
        });
        if !has_non_empty_val {
            continue;
        }
        if records.len() >= max_parse_rows {
            return Err(ConnectorError::RowLimitExceeded(format!(
                "CSV dataset {source_ref} exceeds maximum allowed row cap ({max_parse_rows} rows)."
            )));
        }

        let mut cleaned_row = Map::new();
        for (col_idx, hdr) in header_names.iter().enumerate() {
            if hdr.is_empty() {
                continue;
            }
            let val = rec.get(col_idx).unwrap_or("").trim();
            materialized_cells = materialized_cells.saturating_add(1);
            if materialized_cells > max_csv_materialized_cells {
                return Err(ConnectorError::SizeLimitExceeded(format!(
                    "CSV dataset {source_ref} materialized cell count exceeds maximum cap ({max_csv_materialized_cells} cells)."
                )));
            }
            materialized_bytes = materialized_bytes
                .saturating_add(MATERIALIZED_ENTRY_OVERHEAD_BYTES)
                .saturating_add(hdr.len())
                .saturating_add(val.len());
            if materialized_bytes > max_csv_materialized_bytes {
                return Err(ConnectorError::SizeLimitExceeded(format!(
                    "CSV dataset {source_ref} materialized record text exceeds maximum cap ({max_csv_materialized_bytes} bytes)."
                )));
            }
            cleaned_row.insert(hdr.clone(), Value::String(val.to_string()));
        }
        if assume_currency_inr {
            cleaned_row
                .entry("assume_currency_inr".to_string())
                .or_insert(Value::Bool(true));
        }

        let final_row = if is_ocds {
            normalize_ocds_flat_row(&cleaned_row, source_ref, row_idx)
        } else {
            cleaned_row
                .entry("source_row_index".to_string())
                .or_insert_with(|| Value::Number((row_idx as u64).into()));
            if source_is_url {
                cleaned_row
                    .entry("source_url".to_string())
                    .or_insert_with(|| Value::String(source_ref.to_string()));
            }
            cleaned_row
        };
        records.push(final_row);
    }

    Ok((records, preview))
}

// ============================================================================
// 3. XML safety guard (XXE & Billion-Laughs immune)
// ============================================================================

fn contains_ascii_ci_subslice(haystack: &[u8], needle_upper: &[u8]) -> bool {
    if needle_upper.is_empty() || needle_upper.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle_upper.len()).any(|w| {
        w.iter()
            .zip(needle_upper.iter())
            .all(|(&hb, &nb)| hb.to_ascii_uppercase() == nb)
    })
}

pub(crate) fn decode_utf16_le(bytes: &[u8]) -> String {
    let (chunks, _) = bytes.as_chunks::<2>();
    let u16s: Vec<u16> = chunks
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
        .collect();
    String::from_utf16_lossy(&u16s)
}

pub(crate) fn decode_utf16_be(bytes: &[u8]) -> String {
    let (chunks, _) = bytes.as_chunks::<2>();
    let u16s: Vec<u16> = chunks
        .iter()
        .map(|&[hi, lo]| u16::from_be_bytes([hi, lo]))
        .collect();
    String::from_utf16_lossy(&u16s)
}

/// Strictly reject XML payloads containing `<!DOCTYPE` or `<!ENTITY` declarations (ASCII, UTF-8,
/// UTF-16LE, UTF-16BE) or custom entity references, and verify well-formed XML syntax.
pub fn check_xml_safe(xml_bytes: &[u8], member_name: &str) -> Result<String, ConnectorError> {
    // 1. Zero-copy raw byte inspection (case-insensitive ASCII + UTF-16LE/BE patterns)
    const FORBIDDEN_PATTERNS: &[&[u8]] = &[
        b"<!DOCTYPE",
        b"<!ENTITY",
        b"<\x00!\x00D\x00O\x00C\x00T\x00Y\x00P\x00E\x00",
        b"\x00<\x00!\x00D\x00O\x00C\x00T\x00Y\x00P\x00E",
        b"<\x00!\x00E\x00N\x00T\x00I\x00T\x00Y\x00",
        b"\x00<\x00!\x00E\x00N\x00T\x00I\x00T\x00Y",
    ];
    for pat in FORBIDDEN_PATTERNS {
        if contains_ascii_ci_subslice(xml_bytes, pat) {
            return Err(ConnectorError::UnsafeXml(format!(
                "Refused unsafe XML DTD/ENTITY declaration in '{member_name}'."
            )));
        }
    }

    // 2. Decode to UTF-8 string (supporting UTF-16LE/BE with BOM or NUL-interleaved bytes)
    let xml_str = if let Some(rest) = xml_bytes.strip_prefix(&[0xff, 0xfe]) {
        decode_utf16_le(rest)
    } else if let Some(rest) = xml_bytes.strip_prefix(&[0xfe, 0xff]) {
        decode_utf16_be(rest)
    } else if xml_bytes.len() >= 4 && xml_bytes[0] == 0 && xml_bytes[1] == b'<' {
        decode_utf16_be(xml_bytes)
    } else if xml_bytes.len() >= 4 && xml_bytes[0] == b'<' && xml_bytes[1] == 0 {
        decode_utf16_le(xml_bytes)
    } else {
        decode_utf8_sig_lossy(xml_bytes)
    };

    if contains_ascii_ci_subslice(xml_str.as_bytes(), b"<!DOCTYPE")
        || contains_ascii_ci_subslice(xml_str.as_bytes(), b"<!ENTITY")
    {
        return Err(ConnectorError::UnsafeXml(format!(
            "Refused unsafe XML DTD/ENTITY declaration in '{member_name}'."
        )));
    }

    // 3. Streaming quick-xml pass: forbid DocType events, custom entity references, and malformed XML
    let mut reader = XmlReader::from_str(&xml_str);
    reader.config_mut().check_end_names = true;
    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(ConnectorError::UnsafeXml(format!(
                    "Refused unsafe XML DTD/ENTITY declaration in '{member_name}'."
                )));
            }
            Ok(Event::Text(e)) => {
                if let Err(err) = e.decode() {
                    return Err(ConnectorError::UnsafeXml(format!(
                        "Refused unsafe XML text encoding in '{member_name}': {err}"
                    )));
                }
            }
            Ok(Event::GeneralRef(e)) => {
                let resolved_char = e.resolve_char_ref().map_err(|err| {
                    ConnectorError::UnsafeXml(format!(
                        "Refused unsafe/malformed XML character ref in '{member_name}': {err}"
                    ))
                })?;
                if resolved_char.is_none() {
                    let entity_name = e.decode().map_err(|err| {
                        ConnectorError::UnsafeXml(format!(
                            "Refused invalid XML entity name in '{member_name}': {err}"
                        ))
                    })?;
                    if quick_xml::escape::resolve_xml_entity(&entity_name).is_none() {
                        return Err(ConnectorError::UnsafeXml(format!(
                            "Refused unsafe/unknown XML entity '&{entity_name};' in '{member_name}'."
                        )));
                    }
                }
            }
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                for attr_res in e.attributes() {
                    let attr = attr_res.map_err(|err| {
                        ConnectorError::Parse(format!(
                            "Malformed XML attribute in '{member_name}': {err}"
                        ))
                    })?;
                    if let Err(err) = attr.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
                        return Err(ConnectorError::UnsafeXml(format!(
                            "Refused unsafe/unknown XML attribute entity in '{member_name}': {err}"
                        )));
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(ConnectorError::Parse(format!(
                    "Malformed XML in '{member_name}': {err}"
                )));
            }
        }
    }

    Ok(xml_str)
}

// ============================================================================
// 4. Pure-Rust streaming XLSX parser (`zip` + `quick-xml`)
// ============================================================================

fn col_letters_to_index(col: &str) -> Result<usize, ConnectorError> {
    let mut idx = 0usize;
    let mut saw_alpha = false;
    for b in col.bytes() {
        if b.is_ascii_alphabetic() {
            saw_alpha = true;
            let up = b.to_ascii_uppercase();
            let digit = (up - b'A') as usize + 1;
            idx = idx
                .checked_mul(26)
                .and_then(|v| v.checked_add(digit))
                .ok_or_else(|| {
                    ConnectorError::Parse(format!(
                        "XLSX column reference '{col}' overflows maximum column index."
                    ))
                })?;
            if idx > MAX_XLSX_COL_INDEX + 1 {
                return Err(ConnectorError::Parse(format!(
                    "XLSX column reference '{col}' exceeds maximum OOXML column cap (XFD)."
                )));
            }
        }
    }
    if !saw_alpha {
        return Err(ConnectorError::Parse(format!(
            "XLSX column reference '{col}' has no alphabetic column letters."
        )));
    }
    Ok(idx - 1)
}

/// Resolve an OOXML workbook relationship `Target` (including relative `../`) safely inside the ZIP.
///
/// Rejects empty targets and any path that would escape above the ZIP archive root.
pub fn resolve_xlsx_rel_target(target: &str) -> Option<String> {
    let raw = target.replace('\\', "/");
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut stack: Vec<&str> = Vec::new();
    let iter_path = if let Some(abs) = trimmed.strip_prefix('/') {
        abs
    } else {
        stack.push("xl");
        trimmed
    };

    for part in iter_path.split('/') {
        match part {
            "" | "." => continue,
            ".." => {
                // Reject root escape!
                stack.pop()?;
            }
            seg => stack.push(seg),
        }
    }

    if stack.is_empty() {
        return None;
    }
    Some(stack.join("/"))
}

fn local_xml_name(raw: &[u8]) -> &[u8] {
    match raw.iter().rposition(|&b| b == b':') {
        Some(pos) => &raw[pos + 1..],
        None => raw,
    }
}

pub(crate) fn parse_xlsx_shared_strings(
    sst_xml_bytes: &[u8],
) -> Result<Vec<String>, ConnectorError> {
    let xml_str = check_xml_safe(sst_xml_bytes, "xl/sharedStrings.xml")?;
    let mut reader = XmlReader::from_str(&xml_str);
    let mut shared_strings: Vec<String> = Vec::new();
    let mut total_bytes: usize = 0;
    let mut in_si = false;
    let mut in_t = false;
    let mut in_rph = false;
    let mut t_preserve_space = false;
    let mut cur_t = String::new();
    let mut cur_si = String::new();

    let append_si_chunk = |cur_si: &mut String, chunk: &str| -> Result<(), ConnectorError> {
        if cur_si.len().saturating_add(chunk.len()) > MAX_XLSX_SINGLE_SHARED_STRING_BYTES {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "XLSX sharedStrings.xml entry exceeds maximum single-string cap ({MAX_XLSX_SINGLE_SHARED_STRING_BYTES} bytes)."
            )));
        }
        cur_si.push_str(chunk);
        Ok(())
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let qname = e.name();
                let name = local_xml_name(qname.as_ref());
                if name == b"si" {
                    in_si = true;
                    in_rph = false;
                    cur_si.clear();
                } else if in_si && name == b"rPh" {
                    in_rph = true;
                } else if in_si && !in_rph && name == b"t" {
                    in_t = true;
                    cur_t.clear();
                    t_preserve_space = e.attributes().flatten().any(|attr| {
                        local_xml_name(attr.key.as_ref()) == b"space"
                            && attr
                                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                .is_ok_and(|v| v.trim().eq_ignore_ascii_case("preserve"))
                    });
                }
            }
            Ok(Event::Empty(e)) => {
                let qname = e.name();
                let name = local_xml_name(qname.as_ref());
                if name == b"si" {
                    if shared_strings.len() >= DEFAULT_MAX_SHARED_STRINGS {
                        return Err(ConnectorError::SizeLimitExceeded(format!(
                            "XLSX sharedStrings.xml exceeds maximum cap of {DEFAULT_MAX_SHARED_STRINGS} strings."
                        )));
                    }
                    shared_strings.push(String::new());
                }
            }
            Ok(Event::Text(e)) if in_si && !in_rph && in_t => {
                if let Ok(txt) = e.decode() {
                    if cur_t.len().saturating_add(txt.len()) > MAX_XLSX_SINGLE_SHARED_STRING_BYTES {
                        return Err(ConnectorError::SizeLimitExceeded(format!(
                            "XLSX sharedStrings.xml entry exceeds maximum single-string cap ({MAX_XLSX_SINGLE_SHARED_STRING_BYTES} bytes)."
                        )));
                    }
                    cur_t.push_str(&txt);
                }
            }
            Ok(Event::GeneralRef(e)) if in_si && !in_rph && in_t => {
                if let Ok(Some(ch)) = e.resolve_char_ref() {
                    cur_t.push(ch);
                } else if let Ok(name) = e.decode() {
                    if let Some(s) = quick_xml::escape::resolve_xml_entity(&name) {
                        cur_t.push_str(s);
                    }
                }
            }
            Ok(Event::CData(e)) if in_si && !in_rph && in_t => {
                let txt = String::from_utf8_lossy(e.as_ref());
                if cur_t.len().saturating_add(txt.len()) > MAX_XLSX_SINGLE_SHARED_STRING_BYTES {
                    return Err(ConnectorError::SizeLimitExceeded(format!(
                        "XLSX sharedStrings.xml entry exceeds maximum single-string cap ({MAX_XLSX_SINGLE_SHARED_STRING_BYTES} bytes)."
                    )));
                }
                cur_t.push_str(&txt);
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let name = local_xml_name(qname.as_ref());
                if name == b"rPh" {
                    in_rph = false;
                } else if name == b"t" && in_t {
                    in_t = false;
                    let piece = if t_preserve_space {
                        cur_t.as_str()
                    } else {
                        cur_t.trim_matches(['\r', '\n'])
                    };
                    append_si_chunk(&mut cur_si, piece)?;
                    cur_t.clear();
                    t_preserve_space = false;
                } else if name == b"si" && in_si {
                    in_si = false;
                    in_t = false;
                    in_rph = false;
                    if shared_strings.len() >= DEFAULT_MAX_SHARED_STRINGS {
                        return Err(ConnectorError::SizeLimitExceeded(format!(
                            "XLSX sharedStrings.xml exceeds maximum cap of {DEFAULT_MAX_SHARED_STRINGS} strings."
                        )));
                    }
                    total_bytes = total_bytes.saturating_add(cur_si.len());
                    if total_bytes > MAX_XLSX_TOTAL_SHARED_STRING_BYTES {
                        return Err(ConnectorError::SizeLimitExceeded(format!(
                            "XLSX sharedStrings.xml cumulative text exceeds cap of {MAX_XLSX_TOTAL_SHARED_STRING_BYTES} bytes."
                        )));
                    }
                    shared_strings.push(std::mem::take(&mut cur_si));
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(ConnectorError::Parse(format!(
                    "Malformed XML in xl/sharedStrings.xml: {err}"
                )));
            }
        }
    }

    Ok(shared_strings)
}

/// Stream-scan an XLSX XML member (worksheets, `sharedStrings.xml`, comments, drawings, etc.)
/// and invoke `check_pii` on the concatenated text of every `<si>`, `<c>`, `<text>`, `<p>`,
/// and `<rPh>` container — covering unheadered columns, discarded banner rows, split rich-text
/// runs (`<r><t>`), and phonetic `<rPh>` runs.
///
/// Returns `Ok(true)` on a PII match, `Ok(false)` when clean, and `Err(_)` on unsafe/malformed
/// XML or cap exceedance (so callers fail closed).
pub(crate) fn scan_xlsx_xml_containers_for_pii<F>(
    xml_bytes: &[u8],
    member_name: &str,
    mut check_pii: F,
) -> Result<bool, ConnectorError>
where
    F: FnMut(&str) -> bool,
{
    let xml_str = check_xml_safe(xml_bytes, member_name)?;
    let mut reader = XmlReader::from_str(&xml_str);

    let mut in_si = false;
    let mut in_c = false;
    let mut in_is = false;
    let mut in_v = false;
    let mut in_f = false;
    let mut in_t = false;
    let mut in_block = false;
    let mut rph_depth: usize = 0;

    let mut si_main = String::new();
    let mut si_rph = String::new();
    let mut si_all = String::new();

    let mut c_is_main = String::new();
    let mut c_is_rph = String::new();
    let mut c_is_all = String::new();
    let mut c_v = String::new();
    let mut c_f = String::new();

    let mut block_main = String::new();
    let mut block_rph = String::new();
    let mut block_all = String::new();

    let mut cur_rph = String::new();

    let append_capped = |buf: &mut String, chunk: &str| -> Result<(), ConnectorError> {
        if buf.len().saturating_add(chunk.len()) > MAX_XLSX_SINGLE_SHARED_STRING_BYTES {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "XLSX XML '{member_name}' text container exceeds single-string cap ({MAX_XLSX_SINGLE_SHARED_STRING_BYTES} bytes)."
            )));
        }
        buf.push_str(chunk);
        Ok(())
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let qname = e.name();
                let name = local_xml_name(qname.as_ref());
                match name {
                    b"si" => {
                        in_si = true;
                        si_main.clear();
                        si_rph.clear();
                        si_all.clear();
                    }
                    b"c" => {
                        in_c = true;
                        in_is = false;
                        in_v = false;
                        in_f = false;
                        c_is_main.clear();
                        c_is_rph.clear();
                        c_is_all.clear();
                        c_v.clear();
                        c_f.clear();
                    }
                    b"is" if in_c => {
                        in_is = true;
                    }
                    b"v" if in_c => {
                        in_v = true;
                    }
                    b"f" if in_c => {
                        in_f = true;
                    }
                    b"rPh" => {
                        if rph_depth == 0 {
                            cur_rph.clear();
                        }
                        rph_depth = rph_depth.saturating_add(1);
                    }
                    b"t" => {
                        in_t = true;
                    }
                    b"text" | b"p" if !in_si && !in_c => {
                        in_block = true;
                        block_main.clear();
                        block_rph.clear();
                        block_all.clear();
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                if let Ok(txt) = e.decode() {
                    let s = txt.as_ref();
                    if rph_depth > 0 {
                        append_capped(&mut cur_rph, s)?;
                    }
                    if in_si && (in_t || rph_depth > 0) {
                        append_capped(&mut si_all, s)?;
                        if rph_depth > 0 {
                            append_capped(&mut si_rph, s)?;
                        } else {
                            append_capped(&mut si_main, s)?;
                        }
                    }
                    if in_c {
                        if in_is && (in_t || rph_depth > 0) {
                            append_capped(&mut c_is_all, s)?;
                            if rph_depth > 0 {
                                append_capped(&mut c_is_rph, s)?;
                            } else {
                                append_capped(&mut c_is_main, s)?;
                            }
                        } else if in_v {
                            append_capped(&mut c_v, s)?;
                        } else if in_f {
                            append_capped(&mut c_f, s)?;
                        }
                    }
                    if in_block && (in_t || rph_depth > 0) {
                        append_capped(&mut block_all, s)?;
                        if rph_depth > 0 {
                            append_capped(&mut block_rph, s)?;
                        } else {
                            append_capped(&mut block_main, s)?;
                        }
                    }
                }
            }
            Ok(Event::GeneralRef(e)) => {
                let mut char_buf = [0u8; 4];
                let resolved: Option<&str> = if let Ok(Some(ch)) = e.resolve_char_ref() {
                    Some(ch.encode_utf8(&mut char_buf))
                } else if let Ok(name) = e.decode() {
                    quick_xml::escape::resolve_xml_entity(&name)
                } else {
                    None
                };
                if let Some(s) = resolved {
                    if rph_depth > 0 {
                        append_capped(&mut cur_rph, s)?;
                    }
                    if in_si && (in_t || rph_depth > 0) {
                        append_capped(&mut si_all, s)?;
                        if rph_depth > 0 {
                            append_capped(&mut si_rph, s)?;
                        } else {
                            append_capped(&mut si_main, s)?;
                        }
                    }
                    if in_c {
                        if in_is && (in_t || rph_depth > 0) {
                            append_capped(&mut c_is_all, s)?;
                            if rph_depth > 0 {
                                append_capped(&mut c_is_rph, s)?;
                            } else {
                                append_capped(&mut c_is_main, s)?;
                            }
                        } else if in_v {
                            append_capped(&mut c_v, s)?;
                        } else if in_f {
                            append_capped(&mut c_f, s)?;
                        }
                    }
                    if in_block && (in_t || rph_depth > 0) {
                        append_capped(&mut block_all, s)?;
                        if rph_depth > 0 {
                            append_capped(&mut block_rph, s)?;
                        } else {
                            append_capped(&mut block_main, s)?;
                        }
                    }
                }
            }
            Ok(Event::CData(e)) => {
                let txt = String::from_utf8_lossy(e.as_ref());
                let s = txt.as_ref();
                if rph_depth > 0 {
                    append_capped(&mut cur_rph, s)?;
                }
                if in_si && (in_t || rph_depth > 0) {
                    append_capped(&mut si_all, s)?;
                    if rph_depth > 0 {
                        append_capped(&mut si_rph, s)?;
                    } else {
                        append_capped(&mut si_main, s)?;
                    }
                }
                if in_c {
                    if in_is && (in_t || rph_depth > 0) {
                        append_capped(&mut c_is_all, s)?;
                        if rph_depth > 0 {
                            append_capped(&mut c_is_rph, s)?;
                        } else {
                            append_capped(&mut c_is_main, s)?;
                        }
                    } else if in_v {
                        append_capped(&mut c_v, s)?;
                    } else if in_f {
                        append_capped(&mut c_f, s)?;
                    }
                }
                if in_block && (in_t || rph_depth > 0) {
                    append_capped(&mut block_all, s)?;
                    if rph_depth > 0 {
                        append_capped(&mut block_rph, s)?;
                    } else {
                        append_capped(&mut block_main, s)?;
                    }
                }
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let name = local_xml_name(qname.as_ref());
                match name {
                    b"rPh" => {
                        rph_depth = rph_depth.saturating_sub(1);
                        if rph_depth == 0 {
                            if !cur_rph.is_empty() && check_pii(&cur_rph) {
                                return Ok(true);
                            }
                            cur_rph.clear();
                        }
                    }
                    b"t" => {
                        in_t = false;
                    }
                    b"is" => {
                        in_is = false;
                    }
                    b"v" => {
                        in_v = false;
                    }
                    b"f" => {
                        in_f = false;
                    }
                    b"si" if in_si => {
                        in_si = false;
                        in_t = false;
                        if (!si_main.is_empty() && check_pii(&si_main))
                            || (!si_rph.is_empty() && check_pii(&si_rph))
                            || (!si_all.is_empty() && check_pii(&si_all))
                        {
                            return Ok(true);
                        }
                        si_main.clear();
                        si_rph.clear();
                        si_all.clear();
                    }
                    b"c" if in_c => {
                        in_c = false;
                        in_is = false;
                        in_v = false;
                        in_f = false;
                        in_t = false;
                        if (!c_is_main.is_empty() && check_pii(&c_is_main))
                            || (!c_is_rph.is_empty() && check_pii(&c_is_rph))
                            || (!c_is_all.is_empty() && check_pii(&c_is_all))
                            || (!c_v.is_empty() && check_pii(&c_v))
                            || (!c_f.is_empty() && check_pii(&c_f))
                        {
                            return Ok(true);
                        }
                        c_is_main.clear();
                        c_is_rph.clear();
                        c_is_all.clear();
                        c_v.clear();
                        c_f.clear();
                    }
                    b"text" | b"p" if in_block => {
                        in_block = false;
                        in_t = false;
                        if (!block_main.is_empty() && check_pii(&block_main))
                            || (!block_rph.is_empty() && check_pii(&block_rph))
                            || (!block_all.is_empty() && check_pii(&block_all))
                        {
                            return Ok(true);
                        }
                        block_main.clear();
                        block_rph.clear();
                        block_all.clear();
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(ConnectorError::Parse(format!(
                    "Malformed XML in '{member_name}': {err}"
                )));
            }
        }
    }

    Ok(false)
}

#[derive(Debug, Clone, Default)]
pub(crate) struct XlsxStyleInfo {
    xf_is_date: Vec<bool>,
    date_1904: bool,
}

impl XlsxStyleInfo {
    fn is_date_xf(&self, style_idx: Option<usize>) -> bool {
        style_idx
            .and_then(|s| self.xf_is_date.get(s).copied())
            .unwrap_or(false)
    }
}

fn is_builtin_excel_date_fmt_id(id: u32) -> bool {
    matches!(id, 14..=17 | 22 | 27..=36 | 50..=58)
}

fn is_excel_date_format_code(code: &str) -> bool {
    // Evaluate section 0 (positive values, which Excel serial dates always use).
    // Strip quoted literals ("..."), backslash escapes (\x), width padding (_x),
    // repeat fill (*x), and bracketed color/locale/condition tags ([...]), replacing
    // each stripped construct with a non-separator token boundary (\x1f).
    let mut cleaned = String::with_capacity(code.len());
    let chars: Vec<char> = code.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == ';' {
            break;
        }
        if matches!(ch, '\\' | '_' | '*') {
            cleaned.push('\x1f');
            i += 2;
            continue;
        }
        if ch == '"' {
            cleaned.push('\x1f');
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                i += 1;
            }
            i += 1;
            continue;
        }
        if ch == '[' {
            cleaned.push('\x1f');
            i += 1;
            while i < chars.len() && chars[i] != ']' {
                i += 1;
            }
            i += 1;
            continue;
        }
        cleaned.push(ch.to_ascii_lowercase());
        i += 1;
    }

    if cleaned.contains("general")
        || cleaned.contains('#')
        || cleaned.contains('?')
        || cleaned.contains('@')
    {
        return false;
    }

    // Reject numeric '0' placeholders except fractional seconds immediately after ":s." / ":ss.".
    let bytes = cleaned.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'0' {
            let mut j = idx;
            while j > 0 && bytes[j - 1] == b'0' {
                j -= 1;
            }
            let is_frac_sec = j >= 3
                && bytes[j - 1] == b'.'
                && bytes[j - 2] == b's'
                && (bytes[j - 3] == b':'
                    || (j >= 4 && bytes[j - 3] == b's' && bytes[j - 4] == b':'));
            if !is_frac_sec {
                return false;
            }
        }
    }

    // Remove AM/PM and A/P markers so their '/' does not act as a date separator.
    let without_ampm = cleaned.replace("am/pm", "\x1f").replace("a/p", "\x1f");
    let has_date_sep = without_ampm
        .chars()
        .any(|c| matches!(c, '/' | '-' | '.' | ' ' | ','));

    let mut has_year = false;
    let mut has_compact_date = false;
    let mut has_multi_d = false;
    let mut has_single_d = false;
    let mut has_month = false;

    for tok in without_ampm.split(|c: char| !c.is_ascii_alphabetic()) {
        if tok.is_empty() {
            continue;
        }
        match tok {
            "yy" | "yyyy" => has_year = true,
            "yyyymmdd" | "ddmmyyyy" | "mmddyyyy" | "yymmdd" | "ddmmyy" | "mmddyy" | "yyyymm" => {
                has_compact_date = true;
            }
            "dd" | "ddd" | "dddd" => has_multi_d = true,
            "d" => has_single_d = true,
            "m" | "mm" | "mmm" | "mmmm" | "mmmmm" => has_month = true,
            _ => {}
        }
    }

    has_year || has_compact_date || has_multi_d || (has_single_d && (has_month || has_date_sep))
}

fn parse_xlsx_styles(
    styles_bytes: &[u8],
    date_1904: bool,
) -> Result<XlsxStyleInfo, ConnectorError> {
    let xml_str = check_xml_safe(styles_bytes, "xl/styles.xml")?;
    let mut reader = XmlReader::from_str(&xml_str);
    let mut custom_fmts: HashMap<u32, String> = HashMap::new();
    let mut raw_xfs: Vec<(u32, bool)> = Vec::new();
    let mut in_cell_xfs = false;

    loop {
        match reader.read_event() {
            Ok(ev @ (Event::Start(_) | Event::Empty(_))) => {
                let (e, is_empty) = match ev {
                    Event::Start(e) => (e, false),
                    Event::Empty(e) => (e, true),
                    _ => unreachable!(),
                };
                let qname = e.name();
                let name = local_xml_name(qname.as_ref());
                if name == b"numFmt" {
                    let mut id_opt: Option<u32> = None;
                    let mut code_opt: Option<String> = None;
                    for attr in e.attributes().flatten() {
                        match local_xml_name(attr.key.as_ref()) {
                            b"numFmtId" => {
                                if let Ok(v) =
                                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                {
                                    id_opt = v.trim().parse::<u32>().ok();
                                }
                            }
                            b"formatCode" => {
                                if let Ok(v) =
                                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                {
                                    code_opt = Some(v.into_owned());
                                }
                            }
                            _ => {}
                        }
                    }
                    if let (Some(id), Some(code)) = (id_opt, code_opt) {
                        custom_fmts.insert(id, code);
                    }
                } else if name == b"cellXfs" {
                    if !is_empty {
                        in_cell_xfs = true;
                    }
                } else if in_cell_xfs && name == b"xf" {
                    let mut fmt_id: u32 = 0;
                    let mut apply_num_fmt = true;
                    for attr in e.attributes().flatten() {
                        match local_xml_name(attr.key.as_ref()) {
                            b"numFmtId" => {
                                if let Ok(v) =
                                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                {
                                    fmt_id = v.trim().parse::<u32>().unwrap_or(0);
                                }
                            }
                            b"applyNumberFormat" => {
                                if let Ok(v) =
                                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                {
                                    let t = v.trim();
                                    apply_num_fmt = !matches!(t, "0" | "false" | "FALSE");
                                }
                            }
                            _ => {}
                        }
                    }
                    raw_xfs.push((fmt_id, apply_num_fmt));
                }
            }
            Ok(Event::End(e)) => {
                if local_xml_name(e.name().as_ref()) == b"cellXfs" {
                    in_cell_xfs = false;
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(ConnectorError::Parse(format!(
                    "Malformed XML in xl/styles.xml: {err}"
                )));
            }
        }
    }

    let xf_is_date = raw_xfs
        .into_iter()
        .map(|(fmt_id, apply)| {
            if !apply {
                return false;
            }
            if is_builtin_excel_date_fmt_id(fmt_id) {
                return true;
            }
            custom_fmts
                .get(&fmt_id)
                .is_some_and(|code| is_excel_date_format_code(code))
        })
        .collect();

    Ok(XlsxStyleInfo {
        xf_is_date,
        date_1904,
    })
}

/// Preserve time-of-day for tender windows. Round to a millisecond before
/// splitting date and time to avoid losing a second to floating-point noise.
fn excel_serial_to_iso_date(serial: f64, date_1904: bool) -> Option<String> {
    const DAY_MS: u64 = 86_400_000;
    if !(0.0..2_958_466.0).contains(&serial) {
        return None;
    }
    let millis = (serial * DAY_MS as f64).round() as u64;
    let days = millis / DAY_MS;
    let time = millis % DAY_MS;
    let base = match (date_1904, days) {
        (true, _) => chrono::NaiveDate::from_ymd_opt(1904, 1, 1)?,
        // Excel's fictitious 1900-02-29 has no corresponding calendar date.
        (false, 0 | 60) => return None,
        (false, 1..=59) => chrono::NaiveDate::from_ymd_opt(1899, 12, 31)?,
        _ => chrono::NaiveDate::from_ymd_opt(1899, 12, 30)?,
    };
    let date = base.checked_add_days(chrono::Days::new(days))?;
    if date > chrono::NaiveDate::from_ymd_opt(9999, 12, 31)? {
        return None;
    }
    if time == 0 {
        return Some(date.format("%Y-%m-%d").to_string());
    }
    let stamp = date
        .and_hms_opt(0, 0, 0)?
        .checked_add_signed(chrono::TimeDelta::milliseconds(time as i64))?;
    Some(stamp.format("%Y-%m-%dT%H:%M:%S%.f").to_string())
}

fn xlsx_row_number(raw: &str, sheet: &str) -> Result<usize, ConnectorError> {
    let raw = raw.trim();
    raw.parse::<usize>()
        .ok()
        .filter(|n| *n > 0 && raw.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| ConnectorError::Parse(format!("Invalid XLSX row number in '{sheet}'.")))
}

/// Resolve both coordinates together. Collecting all letters would turn
/// malformed references like B2C into an unrelated column BC.
fn xlsx_cell_position(raw: &str, sheet: &str) -> Result<(usize, usize), ConnectorError> {
    let reference = raw.trim().strip_prefix('$').unwrap_or(raw.trim());
    let len = reference
        .bytes()
        .take_while(u8::is_ascii_alphabetic)
        .count();
    let (letters, number) = reference.split_at(len);
    Ok((
        col_letters_to_index(letters)?,
        xlsx_row_number(number.strip_prefix('$').unwrap_or(number), sheet)?,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn read_xlsx_sheet<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    sheet_path: &str,
    shared_strings: &[String],
    styles: Option<&XlsxStyleInfo>,
    remaining_bytes: usize,
    max_ratio: f64,
    max_parse_rows: usize,
    budget: Option<&mut DecompressionBudget>,
    materialized_bytes: &mut usize,
    max_materialized_bytes: usize,
    materialized_cells: &mut usize,
) -> Result<(Vec<Map<String, Value>>, usize), ConnectorError> {
    let xml_bytes =
        read_zip_member_by_name_bounded(archive, sheet_path, remaining_bytes, max_ratio, budget)?;
    let used_bytes = xml_bytes.len();
    let xml_str = check_xml_safe(&xml_bytes, sheet_path)?;

    let mut reader = XmlReader::from_str(&xml_str);
    // Process <row/> and <c/> through the same coordinate checks as
    // explicit start/end pairs. Empty rows still advance the sheet position.
    reader.config_mut().expand_empty_elements = true;
    let mut headers_by_col: BTreeMap<usize, String> = BTreeMap::new();
    let mut pending_single_rows: Vec<(usize, String, usize)> = Vec::new();
    let mut records: Vec<Map<String, Value>> = Vec::new();

    let mut in_sheet_data = false;
    let mut in_row = false;
    let mut excel_row_num: Option<usize> = None;
    let mut previous_row = 0usize;
    let mut row_vals: BTreeMap<usize, String> = BTreeMap::new();
    let mut next_col_idx: usize = 0;

    let mut in_cell = false;
    let mut cell_col_idx: usize = 0;
    let mut cell_type = String::new();
    let mut cell_style_idx: Option<usize> = None;
    let mut in_v = false;
    let mut in_is = false;
    let mut in_t = false;
    let mut in_rph = false;
    let mut cell_v = String::new();
    let mut cell_is = String::new();
    let mut has_v = false;
    let mut has_is = false;

    let finalize_cell = |row_vals: &mut BTreeMap<usize, String>,
                         cell_col_idx: usize,
                         cell_type: &str,
                         cell_style_idx: Option<usize>,
                         has_v: bool,
                         cell_v: &str,
                         has_is: bool,
                         cell_is: &str,
                         materialized_bytes: &mut usize|
     -> Result<(), ConnectorError> {
        if row_vals.contains_key(&cell_col_idx) {
            return Err(ConnectorError::Parse(format!(
                "XLSX sheet '{sheet_path}' has duplicate cells at the same position."
            )));
        }
        if row_vals.len() >= MAX_XLSX_COLS_PER_ROW {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "XLSX sheet '{sheet_path}' row exceeds maximum column cap ({MAX_XLSX_COLS_PER_ROW} columns)."
            )));
        }
        let mut val = if cell_type == "s" && has_v && !cell_v.trim().is_empty() {
            cell_v
                .trim()
                .parse::<usize>()
                .ok()
                .and_then(|idx| shared_strings.get(idx))
                .cloned()
                .ok_or_else(|| {
                    ConnectorError::Parse(format!(
                        "XLSX sheet '{sheet_path}' refers to an unavailable shared string."
                    ))
                })?
        } else if cell_type == "b" && has_v {
            match cell_v.trim() {
                "1" | "true" | "TRUE" => "true".to_string(),
                "0" | "false" | "FALSE" => "false".to_string(),
                other => other.to_string(),
            }
        } else if cell_type == "e" {
            // Formula error cells (e.g. #DIV/0!, #N/A, #REF!) do not carry valid data values.
            String::new()
        } else if cell_type == "inlineStr" && has_is {
            cell_is.to_string()
        } else if has_v {
            cell_v.to_string()
        } else if has_is {
            cell_is.to_string()
        } else {
            String::new()
        };
        if has_v
            && (cell_type.is_empty() || cell_type == "n")
            && styles.is_some_and(|st| st.is_date_xf(cell_style_idx))
        {
            if let Ok(serial) = val.trim().parse::<f64>() {
                // Leave unrepresentable dates empty so the serial cannot become numeric evidence.
                val = excel_serial_to_iso_date(serial, styles.is_some_and(|st| st.date_1904))
                    .unwrap_or_default();
            }
        }
        let trimmed = val.trim().to_string();
        *materialized_bytes = materialized_bytes.saturating_add(trimmed.len());
        if *materialized_bytes > max_materialized_bytes {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "XLSX sheet '{sheet_path}' materialized cell text exceeds maximum cap ({max_materialized_bytes} bytes)."
            )));
        }
        row_vals.insert(cell_col_idx, trimmed);
        Ok(())
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let qname = e.name();
                let name = local_xml_name(qname.as_ref());
                if name == b"sheetData" {
                    in_sheet_data = true;
                } else if in_sheet_data && name == b"row" {
                    if in_row {
                        return Err(ConnectorError::Parse(format!(
                            "Nested rows in XLSX sheet '{sheet_path}'."
                        )));
                    }
                    in_row = true;
                    excel_row_num = None;
                    row_vals.clear();
                    next_col_idx = 0;
                    for attr in e.attributes().flatten() {
                        if local_xml_name(attr.key.as_ref()) == b"r" {
                            if let Ok(v) = attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                            {
                                excel_row_num = Some(xlsx_row_number(&v, sheet_path)?);
                            }
                        }
                    }
                } else if in_row && name == b"c" {
                    in_cell = true;
                    cell_type.clear();
                    cell_style_idx = None;
                    cell_v.clear();
                    cell_is.clear();
                    has_v = false;
                    has_is = false;
                    in_v = false;
                    in_is = false;
                    in_t = false;
                    in_rph = false;

                    let mut ref_attr = None;
                    for attr in e.attributes().flatten() {
                        match local_xml_name(attr.key.as_ref()) {
                            b"r" => {
                                if let Ok(v) =
                                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                {
                                    ref_attr = Some(v.into_owned());
                                }
                            }
                            b"t" => {
                                if let Ok(v) =
                                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                {
                                    cell_type = v.into_owned();
                                }
                            }
                            b"s" => {
                                if let Ok(v) =
                                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                {
                                    cell_style_idx = v.trim().parse::<usize>().ok();
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(reference) = ref_attr {
                        let (idx, row) = xlsx_cell_position(&reference, sheet_path)?;
                        if excel_row_num.is_some_and(|expected| expected != row) {
                            return Err(ConnectorError::Parse(format!(
                                "XLSX cell is assigned to a different row in '{sheet_path}'."
                            )));
                        }
                        excel_row_num = Some(row);
                        next_col_idx = idx.saturating_add(1);
                        cell_col_idx = idx;
                    } else {
                        if next_col_idx > MAX_XLSX_COL_INDEX {
                            return Err(ConnectorError::Parse(format!(
                                "XLSX sheet '{sheet_path}' sequential column index exceeds maximum OOXML column cap."
                            )));
                        }
                        cell_col_idx = next_col_idx;
                        next_col_idx = next_col_idx.saturating_add(1);
                    }
                } else if in_cell && name == b"v" {
                    in_v = true;
                    has_v = true;
                } else if in_cell && name == b"is" {
                    in_is = true;
                    has_is = true;
                } else if in_cell && in_is && name == b"rPh" {
                    in_rph = true;
                } else if in_cell && in_is && !in_rph && name == b"t" {
                    in_t = true;
                }
            }
            Ok(Event::Text(e)) if in_cell => {
                if let Ok(txt) = e.decode() {
                    if in_v {
                        cell_v.push_str(&txt);
                    } else if in_is && !in_rph && in_t {
                        cell_is.push_str(&txt);
                    }
                }
            }
            Ok(Event::GeneralRef(e)) if in_cell => {
                let mut push_s = |s: &str| {
                    if in_v {
                        cell_v.push_str(s);
                    } else if in_is && !in_rph && in_t {
                        cell_is.push_str(s);
                    }
                };
                if let Ok(Some(ch)) = e.resolve_char_ref() {
                    let mut buf = [0u8; 4];
                    push_s(ch.encode_utf8(&mut buf));
                } else if let Ok(name) = e.decode() {
                    if let Some(s) = quick_xml::escape::resolve_xml_entity(&name) {
                        push_s(s);
                    }
                }
            }
            Ok(Event::CData(e)) if in_cell => {
                let txt = String::from_utf8_lossy(e.as_ref());
                if in_v {
                    cell_v.push_str(&txt);
                } else if in_is && !in_rph && in_t {
                    cell_is.push_str(&txt);
                }
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let name = local_xml_name(qname.as_ref());
                if name == b"sheetData" {
                    if in_row {
                        return Err(ConnectorError::Parse(format!(
                            "Incomplete row in XLSX sheet '{sheet_path}'."
                        )));
                    }
                    in_sheet_data = false;
                } else if name == b"rPh" {
                    in_rph = false;
                } else if name == b"t" {
                    in_t = false;
                } else if name == b"is" {
                    in_is = false;
                    in_t = false;
                    in_rph = false;
                } else if name == b"v" {
                    in_v = false;
                } else if name == b"c" && in_cell {
                    finalize_cell(
                        &mut row_vals,
                        cell_col_idx,
                        &cell_type,
                        cell_style_idx,
                        has_v,
                        &cell_v,
                        has_is,
                        &cell_is,
                        materialized_bytes,
                    )?;
                    in_cell = false;
                } else if name == b"row" && in_row {
                    in_row = false;
                    let row_num = excel_row_num
                        .or_else(|| previous_row.checked_add(1))
                        .filter(|row| *row > previous_row)
                        .ok_or_else(|| {
                            ConnectorError::Parse(format!(
                                "Non-increasing or invalid row in XLSX sheet '{sheet_path}'."
                            ))
                        })?;
                    previous_row = row_num;
                    let non_empty: Vec<(usize, String)> = row_vals
                        .iter()
                        .filter(|(_, v)| !v.is_empty())
                        .map(|(&col, v)| (col, v.clone()))
                        .collect();
                    if headers_by_col.is_empty() {
                        if !non_empty.is_empty() {
                            if non_empty.len() >= 2 {
                                // Multi-column header row supersedes any buffered single-cell
                                // title/subtitle banner rows.
                                pending_single_rows.clear();
                                let raw_names: Vec<String> =
                                    non_empty.iter().map(|(_, h)| h.clone()).collect();
                                let deduped = deduplicate_headers(&raw_names);
                                headers_by_col = non_empty
                                    .into_iter()
                                    .zip(deduped)
                                    .map(|((col, _), h)| (col, h))
                                    .collect();
                            } else if pending_single_rows.len() < MAX_XLSX_BANNER_LOOKAHEAD {
                                // Buffer consecutive single-cell rows (e.g. Ministry title,
                                // table subtitle, unit notes) until a multi-column header arrives
                                // or lookahead is exhausted.
                                let (col, val) = non_empty.into_iter().next().unwrap();
                                pending_single_rows.push((col, val, row_num));
                            } else {
                                // Bounded lookahead exhausted with only single-cell rows:
                                // promote the first buffered row as a single-column header and
                                // flush the remaining buffered rows plus the current row.
                                let (cur_col, cur_val) = non_empty.into_iter().next().unwrap();
                                pending_single_rows.push((cur_col, cur_val, row_num));
                                let mut drained = pending_single_rows.drain(..);
                                if let Some((bcol, bhdr, _)) = drained.next() {
                                    headers_by_col.insert(bcol, bhdr.clone());
                                    for (rcol, rval, row_num) in drained {
                                        if rcol != bcol || rval.is_empty() {
                                            continue;
                                        }
                                        if records.len() >= max_parse_rows {
                                            return Err(ConnectorError::RowLimitExceeded(format!(
                                                "XLSX sheet '{sheet_path}' exceeds maximum allowed row cap ({max_parse_rows} rows)."
                                            )));
                                        }
                                        *materialized_cells = materialized_cells.saturating_add(1);
                                        if *materialized_cells > MAX_MATERIALIZED_CELLS {
                                            return Err(ConnectorError::SizeLimitExceeded(format!(
                                                "XLSX sheet '{sheet_path}' materialized cell count exceeds maximum cap ({MAX_MATERIALIZED_CELLS} cells)."
                                            )));
                                        }
                                        *materialized_bytes = materialized_bytes
                                            .saturating_add(MATERIALIZED_ENTRY_OVERHEAD_BYTES)
                                            .saturating_add(bhdr.len())
                                            .saturating_add(rval.len());
                                        if *materialized_bytes > max_materialized_bytes {
                                            return Err(ConnectorError::SizeLimitExceeded(format!(
                                                "XLSX sheet '{sheet_path}' materialized record text exceeds maximum cap ({max_materialized_bytes} bytes)."
                                            )));
                                        }
                                        let mut rec = Map::new();
                                        rec.insert(bhdr.clone(), Value::String(rval));
                                        rec.insert(
                                            "source_row_index".into(),
                                            Value::Number((row_num as u64).into()),
                                        );
                                        records.push(rec);
                                    }
                                }
                            }
                        }
                    } else {
                        let any_val = headers_by_col
                            .keys()
                            .any(|col_idx| row_vals.get(col_idx).is_some_and(|v| !v.is_empty()));
                        if any_val {
                            if records.len() >= max_parse_rows {
                                return Err(ConnectorError::RowLimitExceeded(format!(
                                    "XLSX sheet '{sheet_path}' exceeds maximum allowed row cap ({max_parse_rows} rows)."
                                )));
                            }
                            let mut rec = Map::new();
                            for (col_idx, hdr) in &headers_by_col {
                                let val = row_vals.get(col_idx).cloned().unwrap_or_default();
                                *materialized_cells = materialized_cells.saturating_add(1);
                                if *materialized_cells > MAX_MATERIALIZED_CELLS {
                                    return Err(ConnectorError::SizeLimitExceeded(format!(
                                        "XLSX sheet '{sheet_path}' materialized cell count exceeds maximum cap ({MAX_MATERIALIZED_CELLS} cells)."
                                    )));
                                }
                                *materialized_bytes = materialized_bytes
                                    .saturating_add(MATERIALIZED_ENTRY_OVERHEAD_BYTES)
                                    .saturating_add(hdr.len())
                                    .saturating_add(val.len());
                                if *materialized_bytes > max_materialized_bytes {
                                    return Err(ConnectorError::SizeLimitExceeded(format!(
                                        "XLSX sheet '{sheet_path}' materialized record text exceeds maximum cap ({max_materialized_bytes} bytes)."
                                    )));
                                }
                                rec.insert(hdr.clone(), Value::String(val));
                            }
                            rec.insert(
                                "source_row_index".into(),
                                Value::Number((row_num as u64).into()),
                            );
                            records.push(rec);
                        }
                    }
                    row_vals.clear();
                }
            }
            Ok(Event::Eof) if in_row => {
                return Err(ConnectorError::Parse(format!(
                    "Incomplete row in XLSX sheet '{sheet_path}'."
                )))
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(ConnectorError::Parse(format!(
                    "Malformed XML in worksheet '{sheet_path}': {err}"
                )));
            }
        }
    }

    if headers_by_col.is_empty() && pending_single_rows.len() >= 2 {
        let mut drained = pending_single_rows.into_iter();
        if let Some((bcol, bhdr, _)) = drained.next() {
            for (rcol, rval, row_num) in drained {
                if rcol != bcol || rval.is_empty() {
                    continue;
                }
                if records.len() >= max_parse_rows {
                    return Err(ConnectorError::RowLimitExceeded(format!(
                        "XLSX sheet '{sheet_path}' exceeds maximum allowed row cap ({max_parse_rows} rows)."
                    )));
                }
                *materialized_cells = materialized_cells.saturating_add(1);
                if *materialized_cells > MAX_MATERIALIZED_CELLS {
                    return Err(ConnectorError::SizeLimitExceeded(format!(
                        "XLSX sheet '{sheet_path}' materialized cell count exceeds maximum cap ({MAX_MATERIALIZED_CELLS} cells)."
                    )));
                }
                *materialized_bytes = materialized_bytes
                    .saturating_add(MATERIALIZED_ENTRY_OVERHEAD_BYTES)
                    .saturating_add(bhdr.len())
                    .saturating_add(rval.len());
                if *materialized_bytes > max_materialized_bytes {
                    return Err(ConnectorError::SizeLimitExceeded(format!(
                        "XLSX sheet '{sheet_path}' materialized record text exceeds maximum cap ({max_materialized_bytes} bytes)."
                    )));
                }
                let mut rec = Map::new();
                rec.insert(bhdr.clone(), Value::String(rval));
                rec.insert(
                    "source_row_index".into(),
                    Value::Number((row_num as u64).into()),
                );
                records.push(rec);
            }
        }
    }

    Ok((records, used_bytes))
}

pub(crate) fn parse_xlsx_rels(
    rels_bytes: &[u8],
) -> Result<HashMap<String, String>, ConnectorError> {
    let xml_str = check_xml_safe(rels_bytes, "xl/_rels/workbook.xml.rels")?;
    let mut reader = XmlReader::from_str(&xml_str);
    let mut rid_to_target = HashMap::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                if local_xml_name(e.name().as_ref()) == b"Relationship" {
                    let mut rid = String::new();
                    let mut target = String::new();
                    for attr in e.attributes().flatten() {
                        match local_xml_name(attr.key.as_ref()) {
                            b"Id" => {
                                if let Ok(v) =
                                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                {
                                    rid = v.into_owned();
                                }
                            }
                            b"Target" => {
                                if let Ok(v) =
                                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                {
                                    target = v.into_owned();
                                }
                            }
                            _ => {}
                        }
                    }
                    if !rid.is_empty() && !target.is_empty() {
                        if let Some(norm) = resolve_xlsx_rel_target(&target) {
                            rid_to_target.insert(rid, norm);
                        }
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(ConnectorError::Parse(format!(
                    "Malformed XML in xl/_rels/workbook.xml.rels: {err}"
                )));
            }
        }
    }
    Ok(rid_to_target)
}

pub(crate) fn parse_xlsx_workbook_sheets(
    wb_bytes: &[u8],
    rid_to_target: &HashMap<String, String>,
    member_names: &HashSet<String>,
) -> Result<(Vec<(String, String)>, bool), ConnectorError> {
    let xml_str = check_xml_safe(wb_bytes, "xl/workbook.xml")?;
    let mut reader = XmlReader::from_str(&xml_str);
    let mut sheets = Vec::new();
    let mut date_1904 = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                let qname = e.name();
                let lname_tag = local_xml_name(qname.as_ref());
                if lname_tag == b"workbookPr" {
                    for attr in e.attributes().flatten() {
                        if local_xml_name(attr.key.as_ref()) == b"date1904" {
                            if let Ok(v) = attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                            {
                                let t = v.trim();
                                date_1904 = matches!(t, "1" | "true" | "TRUE");
                            }
                        }
                    }
                } else if lname_tag == b"sheet" {
                    let mut sname = String::new();
                    let mut rid = String::new();
                    for attr in e.attributes().flatten() {
                        let key = attr.key.as_ref();
                        let lname = local_xml_name(key);
                        if lname == b"name" {
                            if let Ok(v) = attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                            {
                                sname = v.into_owned();
                            }
                        } else if lname == b"id" && (key.contains(&b':') || rid.is_empty()) {
                            if let Ok(v) = attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                            {
                                rid = v.into_owned();
                            }
                        }
                    }
                    if let Some(target) = rid_to_target.get(&rid) {
                        if member_names.contains(target) {
                            sheets.push((sname, target.clone()));
                        }
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(ConnectorError::Parse(format!(
                    "Malformed XML in xl/workbook.xml: {err}"
                )));
            }
        }
    }
    Ok((sheets, date_1904))
}

fn split_flat_award_key(k: &str) -> Option<(usize, &str)> {
    let rest = k.strip_prefix("awards/")?;
    let slash = rest.find('/')?;
    let idx = rest[..slash].parse::<usize>().ok()?;
    let suffix = &rest[slash + 1..];
    if suffix.is_empty() {
        return None;
    }
    Some((idx, suffix))
}

fn json_value_byte_len(v: &Value) -> usize {
    match v {
        Value::Null | Value::Bool(_) => 8,
        Value::Number(_) => 16,
        Value::String(s) => s.len(),
        Value::Array(arr) => arr
            .iter()
            .fold(MATERIALIZED_ENTRY_OVERHEAD_BYTES, |acc, item| {
                acc.saturating_add(json_value_byte_len(item))
            }),
        Value::Object(map) => {
            map.iter()
                .fold(MATERIALIZED_ENTRY_OVERHEAD_BYTES, |acc, (k, val)| {
                    acc.saturating_add(MATERIALIZED_ENTRY_OVERHEAD_BYTES)
                        .saturating_add(k.len())
                        .saturating_add(json_value_byte_len(val))
                })
        }
    }
}

fn charge_xlsx_join_entry(
    total_join_entries: &mut usize,
    join_materialized_bytes: &mut usize,
    max_materialized_bytes: usize,
    key_len: usize,
    val: &Value,
) -> Result<(), ConnectorError> {
    *total_join_entries = total_join_entries.saturating_add(1);
    if *total_join_entries > MAX_XLSX_JOIN_TOTAL_ENTRIES {
        return Err(ConnectorError::SizeLimitExceeded(format!(
            "XLSX tenders+awards join exceeded maximum total map entries cap ({MAX_XLSX_JOIN_TOTAL_ENTRIES})."
        )));
    }
    let entry_bytes = MATERIALIZED_ENTRY_OVERHEAD_BYTES
        .saturating_add(key_len)
        .saturating_add(json_value_byte_len(val));
    *join_materialized_bytes = join_materialized_bytes.saturating_add(entry_bytes);
    if *join_materialized_bytes > max_materialized_bytes {
        return Err(ConnectorError::SizeLimitExceeded(format!(
            "XLSX tenders+awards join materialized bytes exceeded maximum cap ({max_materialized_bytes} bytes)."
        )));
    }
    Ok(())
}

fn charge_xlsx_join_map(
    map: &Map<String, Value>,
    total_join_entries: &mut usize,
    join_materialized_bytes: &mut usize,
    max_materialized_bytes: usize,
) -> Result<(), ConnectorError> {
    for (k, v) in map {
        charge_xlsx_join_entry(
            total_join_entries,
            join_materialized_bytes,
            max_materialized_bytes,
            k.len(),
            v,
        )?;
    }
    Ok(())
}

fn split_flat_supplier_suffix(suffix: &str) -> Option<(usize, &str)> {
    let rest = suffix.strip_prefix("suppliers/")?;
    let slash = rest.find('/')?;
    let idx = rest[..slash].parse::<usize>().ok()?;
    let field = &rest[slash + 1..];
    if field.is_empty() {
        return None;
    }
    Some((idx, field))
}

fn award_values_equivalent(suffix: &str, prior: &str, incoming: &str) -> bool {
    let a = prior.trim();
    let b = incoming.trim();
    if a == b {
        return true;
    }
    if suffix == "id" || suffix.ends_with("/id") {
        return false;
    }
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    if suffix == "currency" || suffix.ends_with("/currency") {
        let ca = normalize_currency(Some(&Value::String(a.to_string())));
        let cb = normalize_currency(Some(&Value::String(b.to_string())));
        if !ca.is_empty() && ca == cb {
            return true;
        }
    }
    if let (Some(fa), Some(fb)) = (parse_decimal(a), parse_decimal(b)) {
        return (fa - fb).abs() <= 1e-9 * fa.abs().max(fb.abs()).max(1.0);
    }
    false
}

fn base_award_prior_values(base: &Map<String, Value>, slot: usize, suffix: &str) -> Vec<String> {
    let mut priors = Vec::new();
    let primary = val_to_str(base.get(&format!("awards/{slot}/{suffix}")));
    if !primary.is_empty() {
        priors.push(primary);
    }
    if slot == 0 {
        match suffix {
            "status" => {
                for alias in ["award_status", "award/status"] {
                    let val = val_to_str(base.get(alias));
                    if !val.is_empty() {
                        priors.push(val);
                    }
                }
            }
            "date" => {
                let val = val_to_str(base.get("award/date"));
                if !val.is_empty() {
                    priors.push(val);
                }
            }
            _ => {}
        }
    }
    priors
}

fn merge_award_rows_into_base(
    base: &mut Map<String, Value>,
    aw_rows: &[&Map<String, Value>],
    total_join_entries: &mut usize,
    join_materialized_bytes: &mut usize,
    max_materialized_bytes: usize,
) -> Result<(), ConnectorError> {
    if aw_rows.len() > MAX_XLSX_AWARDS_PER_OCID {
        return Err(ConnectorError::SizeLimitExceeded(format!(
            "XLSX tenders+awards join exceeded maximum of {MAX_XLSX_AWARDS_PER_OCID} awards per single ocid (got {}).",
            aw_rows.len()
        )));
    }
    // The tender itself can already contain awards, and the second
    // sheet can repeat a row or contribute more fields to an existing ID.
    // Scope IDs to this procurement. Equal amounts alone never identify an award.
    let mut used = HashSet::new();
    let mut by_id = HashMap::new();
    let mut suppliers_by_slot: HashMap<usize, BTreeMap<usize, (String, String)>> = HashMap::new();
    for (key, value) in base.iter() {
        let Some((slot, suffix)) = split_flat_award_key(key) else {
            continue;
        };
        let text = val_to_str(Some(value));
        if text.is_empty() {
            continue;
        }
        used.insert(slot);
        if suffix == "id" && by_id.insert(text.clone(), slot).is_some() {
            return Err(ConnectorError::Parse(
                "Duplicated award ID in one tender row.".into(),
            ));
        }
        if let Some((sidx, field)) = split_flat_supplier_suffix(suffix) {
            let entry = suppliers_by_slot
                .entry(slot)
                .or_default()
                .entry(sidx)
                .or_default();
            if field == "id" {
                entry.0 = text;
            } else if field == "name" {
                entry.1 = text;
            }
        }
    }
    // Check base alias consistency (`awards/0/status` vs `award_status` / `award/status`,
    // and `awards/0/date` vs `award/date`).
    for (suffix, priors) in [
        ("status", base_award_prior_values(base, 0, "status")),
        ("date", base_award_prior_values(base, 0, "date")),
    ] {
        if let Some(first) = priors.first() {
            if priors
                .iter()
                .skip(1)
                .any(|other| !award_values_equivalent(suffix, first, other))
            {
                return Err(ConnectorError::Parse(
                    "Conflicting values for the same award in the XLSX tenders and awards join."
                        .into(),
                ));
            }
        }
    }
    if used.len() > MAX_XLSX_AWARDS_PER_OCID {
        return Err(ConnectorError::SizeLimitExceeded(format!(
            "XLSX tender exceeds {MAX_XLSX_AWARDS_PER_OCID} awards per ocid."
        )));
    }
    let mut next_slot = 0;
    for aw in aw_rows {
        let mut slots = BTreeMap::new();
        let mut ids = HashMap::new();
        let mut seen_aw_ids = HashSet::new();
        let mut aliases = false;
        for (key, value) in *aw {
            let text = val_to_str(Some(value));
            if text.is_empty() {
                continue;
            }
            if let Some((idx, suffix)) = split_flat_award_key(key) {
                slots.insert(idx, 0usize);
                if suffix == "id" {
                    if !seen_aw_ids.insert(text.clone()) {
                        return Err(ConnectorError::Parse(
                            "Duplicated award ID in one awards row.".into(),
                        ));
                    }
                    ids.insert(idx, text);
                }
            } else if matches!(key.as_str(), "award/date" | "award/status" | "award_status") {
                aliases = true;
            }
        }
        if slots.is_empty() && aliases {
            slots.insert(0, 0);
        }
        for (index, slot) in &mut slots {
            let id = ids.remove(index).unwrap_or_default();
            if let Some(existing) = by_id.get(&id) {
                *slot = *existing;
                continue;
            }
            if used.len() >= MAX_XLSX_AWARDS_PER_OCID {
                return Err(ConnectorError::SizeLimitExceeded(format!(
                    "XLSX join exceeds {MAX_XLSX_AWARDS_PER_OCID} awards per ocid."
                )));
            }
            while used.contains(&next_slot) {
                next_slot += 1;
            }
            *slot = next_slot;
            used.insert(next_slot);
            if !id.is_empty() {
                by_id.insert(id, next_slot);
            }
        }
        let mut incoming_suppliers: BTreeMap<(usize, usize), Vec<(&str, &Value)>> = BTreeMap::new();
        for (k, v) in *aw {
            let text = val_to_str(Some(v));
            if k == "source_row_index" || text.is_empty() {
                continue;
            }
            let target = if let Some((idx, suffix)) = split_flat_award_key(k) {
                let slot = slots[&idx];
                if let Some((aw_sidx, field)) = split_flat_supplier_suffix(suffix) {
                    incoming_suppliers
                        .entry((slot, aw_sidx))
                        .or_default()
                        .push((field, v));
                    continue;
                }
                Some((slot, suffix))
            } else {
                match k.as_str() {
                    "award/date" => slots.values().next().map(|&idx| (idx, "date")),
                    "award/status" | "award_status" => {
                        slots.values().next().map(|&idx| (idx, "status"))
                    }
                    _ => None,
                }
            };
            if let Some((slot, suffix)) = target {
                let out_key = format!("awards/{slot}/{suffix}");
                let priors = base_award_prior_values(base, slot, suffix);
                if !priors.is_empty() {
                    if priors
                        .iter()
                        .all(|prior| award_values_equivalent(suffix, prior, &text))
                    {
                        if val_to_str(base.get(&out_key)).is_empty() {
                            charge_xlsx_join_entry(
                                total_join_entries,
                                join_materialized_bytes,
                                max_materialized_bytes,
                                out_key.len(),
                                v,
                            )?;
                            base.insert(out_key, v.clone());
                        }
                        continue;
                    }
                    return Err(ConnectorError::Parse(
                        "Conflicting values for the same award in the XLSX tenders and awards join."
                            .into(),
                    ));
                }
                charge_xlsx_join_entry(
                    total_join_entries,
                    join_materialized_bytes,
                    max_materialized_bytes,
                    out_key.len(),
                    v,
                )?;
                base.insert(out_key, v.clone());
                continue;
            }
            let base_empty = base
                .get(k)
                .map(|bv| val_to_str(Some(bv)).is_empty())
                .unwrap_or(true);
            if k == "ocid" || base_empty {
                if k.starts_with("parties/") && !base_empty {
                    continue;
                }
                charge_xlsx_join_entry(
                    total_join_entries,
                    join_materialized_bytes,
                    max_materialized_bytes,
                    k.len(),
                    v,
                )?;
                base.insert(k.clone(), v.clone());
            }
        }
        for ((slot, aw_sidx), fields) in incoming_suppliers {
            let inc_id = fields
                .iter()
                .find(|(f, _)| *f == "id")
                .map(|(_, v)| val_to_str(Some(v)))
                .unwrap_or_default();
            let inc_name = fields
                .iter()
                .find(|(f, _)| *f == "name")
                .map(|(_, v)| val_to_str(Some(v)))
                .unwrap_or_default();
            let slot_sups = suppliers_by_slot.entry(slot).or_default();
            let target_sidx = if inc_id.is_empty() && inc_name.is_empty() {
                aw_sidx
            } else if let Some(existing) = slot_sups.iter().find_map(|(&b_sidx, (bid, bname))| {
                let id_match = !inc_id.is_empty() && !bid.is_empty() && inc_id == *bid;
                let id_conflict = !inc_id.is_empty() && !bid.is_empty() && inc_id != *bid;
                let name_match = !inc_name.is_empty()
                    && !bname.is_empty()
                    && inc_name.eq_ignore_ascii_case(bname);
                if id_match || (name_match && !id_conflict) {
                    Some(b_sidx)
                } else {
                    None
                }
            }) {
                existing
            } else {
                let mut next_sidx = 0usize;
                while slot_sups.contains_key(&next_sidx) {
                    next_sidx += 1;
                }
                if slot_sups.len() >= MAX_XLSX_AWARDS_PER_OCID {
                    return Err(ConnectorError::SizeLimitExceeded(format!(
                        "XLSX join exceeds {MAX_XLSX_AWARDS_PER_OCID} suppliers per award."
                    )));
                }
                next_sidx
            };
            let entry = slot_sups.entry(target_sidx).or_default();
            if entry.0.is_empty() && !inc_id.is_empty() {
                entry.0 = inc_id;
            }
            if entry.1.is_empty() && !inc_name.is_empty() {
                entry.1 = inc_name;
            }
            for (field, v) in fields {
                let text = val_to_str(Some(v));
                let out_key = format!("awards/{slot}/suppliers/{target_sidx}/{field}");
                let prior = val_to_str(base.get(&out_key));
                if !prior.is_empty() {
                    if award_values_equivalent(field, &prior, &text) {
                        continue;
                    }
                    return Err(ConnectorError::Parse(
                        "Conflicting values for the same award in the XLSX tenders and awards join."
                            .into(),
                    ));
                }
                charge_xlsx_join_entry(
                    total_join_entries,
                    join_materialized_bytes,
                    max_materialized_bytes,
                    out_key.len(),
                    v,
                )?;
                base.insert(out_key, v.clone());
            }
        }
    }
    Ok(())
}

/// Pure-Rust streaming `.xlsx` reader with bounded decompression, DTD/XXE safety, missing-`r`
/// sequential column tracking, normalized `../` relationship targets, and OCDS `tenders`+`awards` auto-join.
#[allow(clippy::too_many_arguments)]
pub fn parse_xlsx_bytes(
    raw_bytes: &[u8],
    source_ref: &str,
    max_decompressed_bytes: usize,
    max_compression_ratio: f64,
    max_zip_members: usize,
    max_parse_rows: usize,
    budget: Option<&mut DecompressionBudget>,
) -> Result<ParsedXlsx, ConnectorError> {
    parse_xlsx_bytes_with_opts(
        raw_bytes,
        source_ref,
        max_decompressed_bytes,
        max_compression_ratio,
        max_zip_members,
        max_parse_rows,
        budget,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_xlsx_bytes_with_opts(
    raw_bytes: &[u8],
    source_ref: &str,
    max_decompressed_bytes: usize,
    max_compression_ratio: f64,
    max_zip_members: usize,
    max_parse_rows: usize,
    budget: Option<&mut DecompressionBudget>,
    assume_currency_inr: bool,
) -> Result<ParsedXlsx, ConnectorError> {
    let mut archive = ZipArchive::new(Cursor::new(raw_bytes))
        .map_err(|e| ConnectorError::Parse(format!("Invalid XLSX ZIP archive: {e}")))?;

    if archive.has_duplicate_names() {
        return Err(ConnectorError::UnsafeArchivePath(
            "XLSX archive contains duplicate member names.".to_string(),
        ));
    }

    if archive.len() > max_zip_members {
        return Err(ConnectorError::SizeLimitExceeded(format!(
            "XLSX archive has {} members, exceeding cap of {max_zip_members}.",
            archive.len()
        )));
    }

    let mut names: HashSet<String> = HashSet::with_capacity(archive.len());
    let mut norm_names: HashSet<String> = HashSet::with_capacity(archive.len());
    for i in 0..archive.len() {
        let Some(Ok(n)) = archive.name_for_index(i) else {
            return Err(ConnectorError::UnsafeArchivePath(
                "XLSX archive contains unreadable member name.".to_string(),
            ));
        };
        let owned = n.into_owned();
        let norm = owned
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_string();
        if !names.insert(owned) || !norm_names.insert(norm) {
            return Err(ConnectorError::UnsafeArchivePath(
                "XLSX archive contains duplicate or shadowing member names.".to_string(),
            ));
        }
    }

    let mut local_budget = DecompressionBudget::new(
        raw_bytes.len(),
        max_decompressed_bytes,
        max_compression_ratio,
    );
    let active_budget: &mut DecompressionBudget = match budget {
        Some(b) => b,
        None => &mut local_budget,
    };
    let mut remaining = active_budget.remaining_bytes().min(max_decompressed_bytes);

    let mut shared_strings = Vec::new();
    if names.contains("xl/sharedStrings.xml") {
        let sst_bytes = read_zip_member_by_name_bounded(
            &mut archive,
            "xl/sharedStrings.xml",
            remaining,
            max_compression_ratio,
            Some(&mut *active_budget),
        )?;
        remaining = remaining.saturating_sub(sst_bytes.len());
        shared_strings = parse_xlsx_shared_strings(&sst_bytes)?;
    }

    let wb_bytes = read_zip_member_by_name_bounded(
        &mut archive,
        "xl/workbook.xml",
        remaining,
        max_compression_ratio,
        Some(&mut *active_budget),
    )?;
    remaining = remaining.saturating_sub(wb_bytes.len());

    let rels_bytes = read_zip_member_by_name_bounded(
        &mut archive,
        "xl/_rels/workbook.xml.rels",
        remaining,
        max_compression_ratio,
        Some(&mut *active_budget),
    )?;
    remaining = remaining.saturating_sub(rels_bytes.len());

    let rid_to_target = parse_xlsx_rels(&rels_bytes)?;
    let (sheets, date_1904) = parse_xlsx_workbook_sheets(&wb_bytes, &rid_to_target, &names)?;

    let mut style_info = XlsxStyleInfo {
        xf_is_date: Vec::new(),
        date_1904,
    };
    if names.contains("xl/styles.xml") {
        let styles_bytes = read_zip_member_by_name_bounded(
            &mut archive,
            "xl/styles.xml",
            remaining,
            max_compression_ratio,
            Some(&mut *active_budget),
        )?;
        remaining = remaining.saturating_sub(styles_bytes.len());
        style_info = parse_xlsx_styles(&styles_bytes, date_1904)?;
    }

    let sheet_map: HashMap<String, String> = sheets
        .iter()
        .map(|(n, p)| (n.trim().to_ascii_lowercase(), p.clone()))
        .collect();

    let mut materialized_bytes: usize = 0;
    let mut materialized_cells: usize = 0;
    let max_materialized_bytes = DEFAULT_MAX_XLSX_MATERIALIZED_BYTES;

    // Auto-join tenders + awards sheets on ocid (one record per tender, grouped awards[])
    if let (Some(tenders_path), Some(awards_path)) =
        (sheet_map.get("tenders"), sheet_map.get("awards"))
    {
        let (tenders, used_t) = read_xlsx_sheet(
            &mut archive,
            tenders_path,
            &shared_strings,
            Some(&style_info),
            remaining,
            max_compression_ratio,
            max_parse_rows,
            Some(&mut *active_budget),
            &mut materialized_bytes,
            max_materialized_bytes,
            &mut materialized_cells,
        )?;
        remaining = remaining.saturating_sub(used_t);

        let (awards, _) = read_xlsx_sheet(
            &mut archive,
            awards_path,
            &shared_strings,
            Some(&style_info),
            remaining,
            max_compression_ratio,
            max_parse_rows,
            Some(&mut *active_budget),
            &mut materialized_bytes,
            max_materialized_bytes,
            &mut materialized_cells,
        )?;

        // A procurement can occur on several rows. None means that
        // this key alone no longer identifies a single tender.
        let mut tender_by_ocid = HashMap::new();
        let mut tender_by_id = HashMap::new();
        let mut tender_ids_all: HashMap<String, HashSet<usize>> = HashMap::new();
        for (i, t) in tenders.iter().enumerate() {
            let ocid = val_to_str(t.get("ocid"));
            let id = val_to_str(t.get("tender/id"));
            if !id.is_empty() {
                tender_ids_all.entry(id.clone()).or_default().insert(i);
            }
            if ocid.is_empty() {
                continue;
            }
            tender_by_ocid
                .entry(ocid.clone())
                .and_modify(|v| *v = None)
                .or_insert(Some(i));
            if !id.is_empty() {
                tender_by_id
                    .entry((ocid, id))
                    .and_modify(|v| *v = None)
                    .or_insert(Some(i));
            }
        }

        let mut awards_by_tender: HashMap<usize, Vec<&Map<String, Value>>> = HashMap::new();
        let mut tender_attached_id: HashMap<usize, String> = HashMap::new();
        let mut orphan_key_order: Vec<(String, String)> = Vec::new();
        let mut orphan_awards_by_key: HashMap<(String, String), Vec<&Map<String, Value>>> =
            HashMap::new();
        let mut orphan_tender_ids_by_ocid: HashMap<String, HashSet<String>> = HashMap::new();
        let mut orphan_has_empty_id: HashSet<String> = HashSet::new();
        let mut unkeyed_awards: Vec<&Map<String, Value>> = Vec::new();

        for aw in &awards {
            let ocid = val_to_str(aw.get("ocid"));
            if ocid.is_empty() {
                unkeyed_awards.push(aw);
            } else if let Some(unique) = tender_by_ocid.get(&ocid) {
                let id = val_to_str(aw.get("tender/id"));
                let index = match unique {
                    Some(i) => {
                        let tender_id = val_to_str(tenders[*i].get("tender/id"));
                        if !id.is_empty() && !tender_id.is_empty() && id != tender_id {
                            return Err(ConnectorError::Parse(
                                "XLSX award and tender reference different tender IDs.".into(),
                            ));
                        }
                        if !id.is_empty() && tender_id.is_empty() {
                            if tender_ids_all
                                .get(&id)
                                .is_some_and(|owners| owners.iter().any(|&owner| owner != *i))
                            {
                                return Err(ConnectorError::Parse(
                                    "XLSX award references a tender ID belonging to another tender."
                                        .into(),
                                ));
                            }
                            if let Some(prev_id) = tender_attached_id.get(i) {
                                if prev_id != &id {
                                    return Err(ConnectorError::Parse(
                                        "XLSX awards attached to one tender reference conflicting tender IDs."
                                            .into(),
                                    ));
                                }
                            } else {
                                tender_attached_id.insert(*i, id.clone());
                            }
                        }
                        *i
                    }
                    None => tender_by_id
                        .get(&(ocid, id))
                        .copied()
                        .flatten()
                        .ok_or_else(|| {
                            ConnectorError::Parse(
                                "Ambiguous XLSX award join: shared OCID requires one matching tender ID."
                                    .into(),
                            )
                        })?,
                };
                awards_by_tender.entry(index).or_default().push(aw);
            } else {
                let id = val_to_str(aw.get("tender/id"));
                if id.is_empty() {
                    orphan_has_empty_id.insert(ocid.clone());
                } else {
                    orphan_tender_ids_by_ocid
                        .entry(ocid.clone())
                        .or_default()
                        .insert(id.clone());
                }
                let key = (ocid, id);
                if !orphan_awards_by_key.contains_key(&key) {
                    orphan_key_order.push(key.clone());
                }
                orphan_awards_by_key.entry(key).or_default().push(aw);
            }
        }
        for ocid in &orphan_has_empty_id {
            if orphan_tender_ids_by_ocid
                .get(ocid)
                .is_some_and(|ids| ids.len() > 1)
            {
                return Err(ConnectorError::Parse(
                    "Ambiguous orphan XLSX awards: shared OCID has multiple tender IDs and an award without tender ID."
                        .into(),
                ));
            }
        }

        let mut total_join_entries: usize = 0;
        let mut join_materialized_bytes: usize = 0;
        let mut joined: Vec<Map<String, Value>> = Vec::with_capacity(tenders.len());
        for (i, t) in tenders.iter().enumerate() {
            if joined.len() >= max_parse_rows {
                return Err(ConnectorError::RowLimitExceeded(format!(
                    "XLSX tenders+awards join exceeded maximum allowed row cap ({max_parse_rows} rows)."
                )));
            }
            charge_xlsx_join_map(
                t,
                &mut total_join_entries,
                &mut join_materialized_bytes,
                max_materialized_bytes,
            )?;
            let mut base = t.clone();
            if let Some(matching) = awards_by_tender.get(&i) {
                merge_award_rows_into_base(
                    &mut base,
                    matching,
                    &mut total_join_entries,
                    &mut join_materialized_bytes,
                    max_materialized_bytes,
                )?;
            }
            if assume_currency_inr {
                base.entry("assume_currency_inr".to_string())
                    .or_insert(Value::Bool(true));
            }
            let ridx = to_int_opt(t.get("source_row_index"))
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(i + 1);
            joined.push(normalize_ocds_flat_row(&base, source_ref, ridx));
        }

        for orphan_key in orphan_key_order {
            if let Some(aws) = orphan_awards_by_key.get(&orphan_key) {
                if joined.len() >= max_parse_rows {
                    return Err(ConnectorError::RowLimitExceeded(format!(
                        "XLSX tenders+awards join exceeded maximum allowed row cap ({max_parse_rows} rows)."
                    )));
                }
                let mut base = Map::new();
                merge_award_rows_into_base(
                    &mut base,
                    aws,
                    &mut total_join_entries,
                    &mut join_materialized_bytes,
                    max_materialized_bytes,
                )?;
                if assume_currency_inr {
                    base.entry("assume_currency_inr".to_string())
                        .or_insert(Value::Bool(true));
                }
                let ridx = aws
                    .first()
                    .and_then(|a| to_int_opt(a.get("source_row_index")))
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(joined.len() + 1);
                joined.push(normalize_ocds_flat_row(&base, source_ref, ridx));
            }
        }

        for aw in unkeyed_awards {
            if joined.len() >= max_parse_rows {
                return Err(ConnectorError::RowLimitExceeded(format!(
                    "XLSX tenders+awards join exceeded maximum allowed row cap ({max_parse_rows} rows)."
                )));
            }
            charge_xlsx_join_map(
                aw,
                &mut total_join_entries,
                &mut join_materialized_bytes,
                max_materialized_bytes,
            )?;
            let mut base = aw.clone();
            if assume_currency_inr {
                base.entry("assume_currency_inr".to_string())
                    .or_insert(Value::Bool(true));
            }
            let ridx = to_int_opt(aw.get("source_row_index"))
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(joined.len() + 1);
            joined.push(normalize_ocds_flat_row(&base, source_ref, ridx));
        }

        return Ok(ParsedXlsx {
            preview: format!(
                "XLSX OCDS workbook: {} tenders, {} awards, {} joined rows",
                tenders.len(),
                awards.len(),
                joined.len()
            ),
            records: joined,
            format: "xlsx_ocds".to_string(),
            source_locator: "sheets=tenders+awards".to_string(),
        });
    }

    // Single-sheet or primary non-empty sheet
    let mut records: Vec<Map<String, Value>> = Vec::new();
    let mut chosen_sheet = String::new();
    for (sname, spath) in &sheets {
        let (rows, used_s) = read_xlsx_sheet(
            &mut archive,
            spath,
            &shared_strings,
            Some(&style_info),
            remaining,
            max_compression_ratio,
            max_parse_rows,
            Some(&mut *active_budget),
            &mut materialized_bytes,
            max_materialized_bytes,
            &mut materialized_cells,
        )?;
        remaining = remaining.saturating_sub(used_s);
        if !rows.is_empty() {
            records = rows;
            chosen_sheet = sname.clone();
            break;
        }
    }

    if let Some(first) = records.first() {
        let headers: HashSet<String> = first.keys().cloned().collect();
        if is_ocds_flat_row(&headers) {
            let norm: Vec<Map<String, Value>> = records
                .into_iter()
                .enumerate()
                .map(|(i, mut r)| {
                    if assume_currency_inr {
                        r.entry("assume_currency_inr".to_string())
                            .or_insert(Value::Bool(true));
                    }
                    let ridx = to_int_opt(r.get("source_row_index"))
                        .and_then(|n| usize::try_from(n).ok())
                        .unwrap_or(i + 1);
                    normalize_ocds_flat_row(&r, source_ref, ridx)
                })
                .collect();
            return Ok(ParsedXlsx {
                preview: format!("XLSX OCDS sheet '{chosen_sheet}': {} rows", norm.len()),
                records: norm,
                format: "xlsx_ocds".to_string(),
                source_locator: format!("sheet={chosen_sheet}"),
            });
        }
        if is_http_url(source_ref) {
            for r in &mut records {
                r.entry("source_url".to_string())
                    .or_insert_with(|| Value::String(source_ref.to_string()));
            }
        }
    }

    Ok(ParsedXlsx {
        preview: format!("XLSX sheet '{chosen_sheet}': {} rows", records.len()),
        records,
        format: "xlsx".to_string(),
        source_locator: format!("sheet={chosen_sheet}"),
    })
}

// ============================================================================
// 5. JSON / JSONL + World Bank STEP procnotices parsers
// ============================================================================

fn build_package_meta(
    source_ref: &str,
    jurisdiction: Option<String>,
    fiscal_year: Option<String>,
    source_url: Option<String>,
    assume_currency_inr: bool,
) -> Map<String, Value> {
    let mut m = Map::new();
    if let Some(j) = jurisdiction.filter(|s| !s.is_empty()) {
        m.insert("jurisdiction".into(), Value::String(j));
    }
    if let Some(fy) = fiscal_year.filter(|s| !s.is_empty()) {
        m.insert("fiscal_year".into(), Value::String(fy));
    }
    if let Some(u) = source_url.filter(|s| !s.is_empty()) {
        m.insert("source_url".into(), Value::String(u));
    } else if is_http_url(source_ref) {
        m.insert("source_url".into(), Value::String(source_ref.to_string()));
    } else if !source_ref.trim().is_empty() {
        m.insert("source_ref".into(), Value::String(source_ref.to_string()));
    }
    if assume_currency_inr {
        m.insert("assume_currency_inr".into(), Value::Bool(true));
    }
    m
}

/// A record is one procurement with a compiled version or a history. A
/// release package can contain many procurements, so only interpret a
/// history as such in a record slot or when the parent supplies an OCID,
/// and require OCDS identity (`ocid` or `looks_like_ocds_release`) even in
/// a record slot so non-OCDS fund-release tables are never wiped.
fn record_snapshot(record: &Map<String, Value>, record_slot: bool) -> Option<&Map<String, Value>> {
    let has_ocid = !val_to_str(record.get("ocid")).is_empty();
    if let Some(compiled) = record.get("compiledRelease").and_then(Value::as_object) {
        return (has_ocid || looks_like_ocds_release(compiled)).then_some(compiled);
    }
    if !record_slot && !has_ocid {
        return None;
    }
    let history = record.get("releases")?.as_array()?;
    // Preserve the record package's final-entry fallback for undated
    // histories. Use the actual latest release when every entry has a date.
    let versions = history.iter().filter_map(Value::as_object);
    let last = versions.clone().next_back()?;
    let mut latest = None;
    let chosen = 'pick: {
        for version in versions {
            let Some(date) = version
                .get("date")
                .and_then(Value::as_str)
                .and_then(parse_datetime_flex)
            else {
                break 'pick last;
            };
            if latest.is_none_or(|(prior, _)| date >= prior) {
                latest = Some((date, version));
            }
        }
        latest.map(|(_, version)| version)?
    };
    (has_ocid || looks_like_ocds_release(chosen)).then_some(chosen)
}

fn is_empty_record_package_envelope(obj: &Map<String, Value>) -> bool {
    obj.keys().all(|k| {
        matches!(
            k.as_str(),
            "records"
                | "version"
                | "uri"
                | "publishedDate"
                | "publisher"
                | "license"
                | "publicationPolicy"
                | "extensions"
                | "packages"
                | "jurisdiction"
                | "fiscal_year"
                | "source_url"
                | "assume_currency_inr"
        )
    })
}

fn flatten_record_snapshot(
    record: &Map<String, Value>,
    snapshot: &Map<String, Value>,
    meta: &Map<String, Value>,
    index: usize,
) -> Result<Map<String, Value>, ConnectorError> {
    let outer = val_to_str(record.get("ocid"));
    let inner = val_to_str(snapshot.get("ocid"));
    if !outer.is_empty() && !inner.is_empty() && outer != inner {
        return Err(ConnectorError::Parse(format!(
            "OCDS record at row {index} has a conflicting release ocid."
        )));
    }
    let mut release = snapshot.clone();
    for key in [
        "ocid",
        "jurisdiction",
        "fiscal_year",
        "source_url",
        "assume_currency_inr",
    ] {
        if val_to_str(release.get(key)).is_empty() {
            if let Some(v) = record.get(key) {
                release.insert(key.into(), v.clone());
            }
        }
    }
    Ok(flatten_ocds_release(&release, meta, index))
}

/// Return false for ordinary tabular containers. Mixed record packages keep
/// their ordinary rows as well as one normalized row per OCDS record.
fn append_ocds_records(
    rows: &[Value],
    record_slots: bool,
    meta: &Map<String, Value>,
    source_ref: &str,
    limit: usize,
    index_cursor: &mut usize,
    out: &mut Vec<Map<String, Value>>,
) -> Result<bool, ConnectorError> {
    if !rows
        .iter()
        .filter_map(Value::as_object)
        .any(|item| looks_like_ocds_release(item) || record_snapshot(item, record_slots).is_some())
    {
        return Ok(false);
    }
    if rows.len() > limit.saturating_sub(out.len()) {
        return Err(ConnectorError::RowLimitExceeded(format!(
            "OCDS record package exceeds maximum allowed row cap ({limit})."
        )));
    }
    let base_offset = *index_cursor;
    for (i, value) in rows.iter().enumerate() {
        let Some(item) = value.as_object() else {
            continue;
        };
        let index = base_offset + i + 1;
        let row = if let Some(snapshot) = record_snapshot(item, record_slots) {
            flatten_record_snapshot(item, snapshot, meta, index)?
        } else if looks_like_ocds_release(item) {
            flatten_ocds_release(item, meta, index)
        } else {
            let mut row = item.clone();
            row.entry("source_row_index".to_string())
                .or_insert_with(|| Value::from(index));
            if is_http_url(source_ref) {
                row.entry("source_url".to_string())
                    .or_insert_with(|| Value::String(source_ref.to_string()));
            }
            row
        };
        out.push(row);
    }
    *index_cursor = base_offset + rows.len();
    Ok(true)
}

fn ocds_package_metadata(
    obj: &Map<String, Value>,
    source_ref: &str,
    assume_currency_inr: bool,
) -> Map<String, Value> {
    let uri = val_to_str(obj.get("uri"));
    let su = val_to_str(obj.get("source_url"));
    let meta_url = if !uri.is_empty() {
        Some(uri)
    } else if !su.is_empty() {
        Some(su)
    } else {
        None
    };
    let explicit_jur = val_to_str(obj.get("jurisdiction"));
    let jur = if !explicit_jur.is_empty() {
        explicit_jur
    } else {
        let from_source = infer_ocds_jurisdiction(source_ref, None);
        if from_source != "Union of India" {
            from_source
        } else if let Some(ref mu) = meta_url {
            infer_ocds_jurisdiction(mu, None)
        } else {
            from_source
        }
    };
    build_package_meta(
        source_ref,
        Some(jur),
        Some(val_to_str(obj.get("fiscal_year"))),
        meta_url,
        assume_currency_inr || obj.get("assume_currency_inr") == Some(&Value::Bool(true)),
    )
}

/// Only reject recognizable CKAN failures. An ordinary record can have a
/// false `success` field. Do not echo error text from the publisher.
fn check_ckan_response(obj: &Map<String, Value>) -> Result<(), ConnectorError> {
    if obj.get("success") == Some(&Value::Bool(false))
        && obj
            .get("error")
            .and_then(Value::as_object)
            .is_some_and(|error| {
                error.contains_key("__type") || obj.get("help").is_some_and(Value::is_string)
            })
    {
        return Err(ConnectorError::Parse(
            "CKAN reported a failed request instead of dataset rows.".into(),
        ));
    }
    Ok(())
}

/// Keep the one-based position in the published array, even when a null
/// placeholder between two records is skipped.
fn tabular_json_rows(rows: &[Value]) -> Vec<Map<String, Value>> {
    rows.iter()
        .enumerate()
        .filter_map(|(i, raw)| {
            let mut row = raw.as_object()?.clone();
            row.entry("source_row_index".to_owned())
                .or_insert_with(|| Value::from(i + 1));
            Some(row)
        })
        .collect()
}

/// Parse newline-delimited JSON (`.jsonl` / `.ndjson`), flattening OCDS releases automatically.
pub fn parse_jsonl_bytes(
    raw_bytes: &[u8],
    source_ref: &str,
    max_parse_rows: usize,
) -> Result<ParsedFormatTuple, ConnectorError> {
    parse_jsonl_bytes_with_opts(raw_bytes, source_ref, max_parse_rows, false)
}

pub(crate) fn parse_jsonl_bytes_with_opts(
    raw_bytes: &[u8],
    source_ref: &str,
    max_parse_rows: usize,
    assume_currency_inr: bool,
) -> Result<ParsedFormatTuple, ConnectorError> {
    let text = decode_utf8_sig_lossy(raw_bytes);
    let preview = truncate_chars(&text, 8192);
    let mut records: Vec<Map<String, Value>> = Vec::new();
    let mut detected_format = "jsonl".to_string();
    let default_meta = build_package_meta(
        source_ref,
        Some(infer_ocds_jurisdiction(source_ref, None)),
        None,
        None,
        assume_currency_inr,
    );
    let source_is_url = is_http_url(source_ref);

    let mut row_index_cursor: usize = 0;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line).map_err(|e| {
            ConnectorError::Parse(format!(
                "Invalid JSONL at line {line_no} in {source_ref}: {e}"
            ))
        })?;
        let Some(obj) = val.as_object() else {
            continue;
        };

        row_index_cursor = row_index_cursor.max(idx);
        check_ckan_response(obj)?;
        if let Some(snapshot) = record_snapshot(obj, false) {
            if records.len() >= max_parse_rows {
                return Err(ConnectorError::RowLimitExceeded(format!(
                    "JSONL dataset {source_ref} exceeds maximum allowed row cap ({max_parse_rows})."
                )));
            }
            detected_format = "ocds_jsonl".into();
            let meta = ocds_package_metadata(obj, source_ref, assume_currency_inr);
            row_index_cursor += 1;
            records.push(flatten_record_snapshot(
                obj,
                snapshot,
                &meta,
                row_index_cursor,
            )?);
            continue;
        }
        if let Some(Value::Array(rows)) = obj.get("records") {
            if rows.is_empty() && is_empty_record_package_envelope(obj) {
                continue;
            }
            let meta = ocds_package_metadata(obj, source_ref, assume_currency_inr);
            if append_ocds_records(
                rows,
                true,
                &meta,
                source_ref,
                max_parse_rows,
                &mut row_index_cursor,
                &mut records,
            )? {
                detected_format = "ocds_jsonl".into();
                continue;
            }
        }
        if let Some(Value::Array(releases)) = obj.get("releases") {
            detected_format = "ocds_jsonl".to_string();
            let pkg_meta = ocds_package_metadata(obj, source_ref, assume_currency_inr);
            let base_offset = row_index_cursor;
            for (i, rel) in releases.iter().enumerate() {
                let Some(rel_obj) = rel.as_object() else {
                    continue;
                };
                if records.len() >= max_parse_rows {
                    return Err(ConnectorError::RowLimitExceeded(format!(
                        "JSONL dataset {source_ref} exceeds maximum allowed row cap ({max_parse_rows})."
                    )));
                }
                records.push(flatten_ocds_release(
                    rel_obj,
                    &pkg_meta,
                    base_offset + i + 1,
                ));
            }
            row_index_cursor = base_offset + releases.len();
            continue;
        }

        if records.len() >= max_parse_rows {
            return Err(ConnectorError::RowLimitExceeded(format!(
                "JSONL dataset {source_ref} exceeds maximum allowed row cap ({max_parse_rows})."
            )));
        }

        row_index_cursor += 1;
        if looks_like_ocds_release(obj) {
            detected_format = "ocds_jsonl".to_string();
            records.push(flatten_ocds_release(obj, &default_meta, row_index_cursor));
        } else {
            let mut row = obj.clone();
            row.entry("source_row_index".to_string())
                .or_insert_with(|| Value::Number((row_index_cursor as u64).into()));
            if source_is_url {
                row.entry("source_url".to_string())
                    .or_insert_with(|| Value::String(source_ref.to_string()));
            }
            records.push(row);
        }
    }

    Ok((records, preview, detected_format))
}

/// Parse JSON bytes (arrays, OCDS packages, CKAN responses, World Bank `procnotices`,
/// wrapped `{records|rows|data|items|paras|tenders}` objects, or NDJSON fallback).
pub fn parse_json_bytes(
    raw_bytes: &[u8],
    source_ref: &str,
    max_parse_rows: usize,
) -> Result<ParsedJson, ConnectorError> {
    parse_json_bytes_with_opts(raw_bytes, source_ref, max_parse_rows, false)
}

pub(crate) fn parse_json_bytes_with_opts(
    raw_bytes: &[u8],
    source_ref: &str,
    max_parse_rows: usize,
    assume_currency_inr: bool,
) -> Result<ParsedJson, ConnectorError> {
    let text = decode_utf8_sig_lossy(raw_bytes);
    let payload: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(first_err) => {
            // Transparently fall back to JSONL when NDJSON is served with a .json suffix.
            let non_empty: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|ln| !ln.is_empty())
                .collect();
            if non_empty.len() >= 2
                && non_empty
                    .iter()
                    .take(3)
                    .all(|ln| ln.starts_with('{') && ln.ends_with('}'))
            {
                let (recs, preview, fmt) = parse_jsonl_bytes_with_opts(
                    raw_bytes,
                    source_ref,
                    max_parse_rows,
                    assume_currency_inr,
                )?;
                return Ok(ParsedJson {
                    records: recs,
                    preview,
                    payload: None,
                    format: fmt,
                });
            }
            return Err(ConnectorError::Parse(format!(
                "Invalid JSON in {source_ref}: {first_err}"
            )));
        }
    };

    let preview = truncate_chars(&text, 8192);

    if let Value::Array(ref arr) = payload {
        if arr.len() > max_parse_rows {
            return Err(ConnectorError::RowLimitExceeded(format!(
                "JSON array exceeds maximum allowed row cap ({max_parse_rows})."
            )));
        }
        let pkg_meta = build_package_meta(
            source_ref,
            Some(infer_ocds_jurisdiction(source_ref, None)),
            None,
            None,
            assume_currency_inr,
        );
        let mut flattened = Vec::new();
        let mut index_cursor = 0usize;
        if append_ocds_records(
            arr,
            false,
            &pkg_meta,
            source_ref,
            max_parse_rows,
            &mut index_cursor,
            &mut flattened,
        )? {
            return Ok(ParsedJson {
                records: flattened,
                preview,
                payload: Some(payload),
                format: "ocds_json".to_string(),
            });
        }
        let records = tabular_json_rows(arr);
        return Ok(ParsedJson {
            records,
            preview,
            payload: Some(payload),
            format: "json".to_string(),
        });
    }

    if let Value::Object(ref obj) = payload {
        let obj_assume_inr =
            assume_currency_inr || obj.get("assume_currency_inr") == Some(&Value::Bool(true));

        check_ckan_response(obj)?;
        if let Some(snapshot) = record_snapshot(obj, false) {
            if max_parse_rows == 0 {
                return Err(ConnectorError::RowLimitExceeded(
                    "OCDS record exceeds row cap (0).".into(),
                ));
            }
            let meta = ocds_package_metadata(obj, source_ref, assume_currency_inr);
            let row = flatten_record_snapshot(obj, snapshot, &meta, 1)?;
            return Ok(ParsedJson {
                records: vec![row],
                preview,
                payload: Some(payload),
                format: "ocds_json".into(),
            });
        }

        // OCDS release package
        if let Some(Value::Array(releases)) = obj.get("releases") {
            if releases.len() > max_parse_rows {
                return Err(ConnectorError::RowLimitExceeded(format!(
                    "OCDS release package exceeds maximum allowed row cap ({max_parse_rows})."
                )));
            }
            let package_meta = ocds_package_metadata(obj, source_ref, assume_currency_inr);
            let records: Vec<Map<String, Value>> = releases
                .iter()
                .enumerate()
                .filter_map(|(i, rel)| {
                    rel.as_object()
                        .map(|r| flatten_ocds_release(r, &package_meta, i + 1))
                })
                .collect();
            return Ok(ParsedJson {
                records,
                preview,
                payload: Some(payload),
                format: "ocds_json".to_string(),
            });
        }

        // OCDS record package (scan ALL elements in `records`, supporting mixed OCDS/plain entries)
        if let Some(Value::Array(ocds_records)) = obj.get("records") {
            let meta = ocds_package_metadata(obj, source_ref, assume_currency_inr);
            let mut records = Vec::new();
            let mut index_cursor = 0usize;
            if append_ocds_records(
                ocds_records,
                true,
                &meta,
                source_ref,
                max_parse_rows,
                &mut index_cursor,
                &mut records,
            )? {
                return Ok(ParsedJson {
                    records,
                    preview,
                    payload: Some(payload),
                    format: "ocds_json".to_string(),
                });
            }
        }

        // CKAN API response
        if obj.get("success") == Some(&Value::Bool(true)) {
            if let Some(Value::Object(result_obj)) = obj.get("result") {
                for key in ["records", "results"] {
                    if let Some(Value::Array(rows)) = result_obj.get(key) {
                        if rows.len() > max_parse_rows {
                            return Err(ConnectorError::RowLimitExceeded(format!(
                                "CKAN dataset exceeds maximum allowed row cap ({max_parse_rows})."
                            )));
                        }
                        let records = tabular_json_rows(rows);
                        return Ok(ParsedJson {
                            records,
                            preview,
                            payload: Some(payload),
                            format: "ckan_json".to_string(),
                        });
                    }
                }
            }
        }

        // World Bank STEP procnotices
        if let Some(Value::Array(notices)) = obj.get("procnotices") {
            if notices.len() > max_parse_rows {
                return Err(ConnectorError::RowLimitExceeded(format!(
                    "World Bank procnotices exceeds maximum allowed row cap ({max_parse_rows})."
                )));
            }
            let records = parse_worldbank_procnotices(notices, source_ref);
            return Ok(ParsedJson {
                records,
                preview,
                payload: Some(payload),
                format: "worldbank_procnotices_json".to_string(),
            });
        }

        // Standard array containers
        for key in ["records", "data", "items", "paras", "tenders", "rows"] {
            if let Some(Value::Array(rows)) = obj.get(key) {
                if rows.len() > max_parse_rows {
                    return Err(ConnectorError::RowLimitExceeded(format!(
                        "JSON dataset '{key}' exceeds maximum allowed row cap ({max_parse_rows})."
                    )));
                }
                let records = tabular_json_rows(rows);
                return Ok(ParsedJson {
                    records,
                    preview,
                    payload: Some(payload),
                    format: "json".to_string(),
                });
            }
        }

        if max_parse_rows == 0 {
            return Err(ConnectorError::RowLimitExceeded(
                "JSON object exceeds maximum allowed row cap (0).".into(),
            ));
        }

        // Single OCDS release
        if looks_like_ocds_release(obj) {
            let explicit_jur = val_to_str(obj.get("jurisdiction"));
            let jur = if !explicit_jur.is_empty() {
                explicit_jur
            } else {
                infer_ocds_jurisdiction(source_ref, None)
            };
            let su = val_to_str(obj.get("source_url"));
            let pkg_meta = build_package_meta(
                source_ref,
                Some(jur),
                Some(val_to_str(obj.get("fiscal_year"))),
                (!su.is_empty()).then_some(su),
                obj_assume_inr,
            );
            let rec = flatten_ocds_release(obj, &pkg_meta, 1);
            return Ok(ParsedJson {
                records: vec![rec],
                preview,
                payload: Some(payload),
                format: "ocds_json".to_string(),
            });
        }

        let single = obj.clone();
        return Ok(ParsedJson {
            records: vec![single],
            preview,
            payload: Some(payload),
            format: "json".to_string(),
        });
    }

    Ok(ParsedJson {
        records: Vec::new(),
        preview,
        payload: Some(payload),
        format: "json".to_string(),
    })
}

fn wb_norm_bidder_name(name: &str) -> String {
    collapse_ws(name).to_ascii_lowercase()
}

fn dedupe_wb_bidders(
    bidders: &[(String, String)],
    exclude_ids: &HashSet<String>,
    exclude_names: &HashSet<String>,
) -> Vec<(String, String)> {
    let mut seen_ids = exclude_ids.clone();
    let mut seen_names = exclude_names.clone();
    let mut out = Vec::new();
    for (name, sid) in bidders {
        let norm_id = sid.trim().to_string();
        let norm_name = wb_norm_bidder_name(name);
        if norm_id.is_empty() && norm_name.is_empty() {
            continue;
        }
        if (!norm_id.is_empty() && seen_ids.contains(&norm_id))
            || (!norm_name.is_empty() && seen_names.contains(&norm_name))
        {
            continue;
        }
        if !norm_id.is_empty() {
            seen_ids.insert(norm_id);
        }
        if !norm_name.is_empty() {
            seen_names.insert(norm_name);
        }
        out.push((name.clone(), sid.clone()));
    }
    out
}

fn extract_wb_bidders(section_lines: &[String]) -> Vec<(String, String)> {
    let mut bidders = Vec::new();
    for ln in section_lines {
        if let Some(caps) = WB_NAME_LINE_RE.captures(ln) {
            let cand = caps[1].trim_matches(|c: char| c.is_whitespace() || c == '|');
            if !cand.is_empty() && !WB_META_PREFIX_RE.is_match(cand) {
                if let Some(id_caps) = WB_SUPPLIER_ID_RE.captures(cand) {
                    bidders.push((id_caps[1].trim().to_string(), id_caps[2].trim().to_string()));
                } else {
                    bidders.push((cand.to_string(), String::new()));
                }
            }
        }
    }
    let empty = HashSet::new();
    if !bidders.is_empty() {
        return dedupe_wb_bidders(&bidders, &empty, &empty);
    }

    for ln in section_lines {
        if WB_META_PREFIX_RE.is_match(ln) {
            continue;
        }
        let first_cell = ln.split(" | ").next().unwrap_or(ln).trim();
        if let Some(id_caps) = WB_SUPPLIER_ID_RE.captures(first_cell) {
            let nm = id_caps[1].trim();
            if !nm.is_empty() {
                bidders.push((nm.to_string(), id_caps[2].trim().to_string()));
            }
        }
    }
    dedupe_wb_bidders(&bidders, &empty, &empty)
}

fn wb_scale_multiplier(unit: Option<&str>) -> f64 {
    match unit.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("crore" | "crores" | "cr" | "crs") => 1e7,
        Some("lakh" | "lakhs" | "lac" | "lacs") => 1e5,
        Some("million" | "millions" | "mn") => 1e6,
        Some("billion" | "billions" | "bn") => 1e9,
        Some("thousand" | "thousands" | "k") => 1e3,
        _ => 1.0,
    }
}

fn parse_worldbank_procnotices(notices: &[Value], source_ref: &str) -> Vec<Map<String, Value>> {
    let mut records = Vec::new();
    for (idx, item_val) in notices.iter().enumerate() {
        let Some(item) = item_val.as_object() else {
            continue;
        };
        let notice_id = val_to_str(item.get("id"));
        let bid_ref = val_to_str(item.get("bid_reference_no"));
        let raw_html = val_to_str(item.get("notice_text"));

        let visible = extract_html_visible_text(raw_html.as_bytes(), DEFAULT_MAX_PDF_CHARS);
        let lines: Vec<String> = visible
            .lines()
            .map(|ln| {
                collapse_ws(ln)
                    .trim_matches(|c: char| c == ' ' || c == '|')
                    .to_string()
            })
            .filter(|ln| !ln.is_empty())
            .collect();
        let plain_text = lines.join("\n");
        if plain_text.trim().is_empty() {
            continue;
        }
        if !bid_ref.is_empty()
            && !collapse_ws(&plain_text)
                .to_ascii_lowercase()
                .contains(&collapse_ws(&bid_ref).to_ascii_lowercase())
        {
            continue;
        }

        let mut sec_awarded: Vec<String> = Vec::new();
        let mut sec_evaluated: Vec<String> = Vec::new();
        let mut sec_rejected: Vec<String> = Vec::new();
        let mut has_evaluated_section = false;
        let mut has_rejected_section = false;
        let mut active_sec: Option<&'static str> = None;

        for ln in &lines {
            if let Some(m) = WB_AWARDED_HEAD_RE.find(ln) {
                active_sec = Some("awarded");
                let rem = ln[m.end()..]
                    .trim_matches(|c: char| c.is_whitespace() || matches!(c, ':' | '|' | '-'));
                if !rem.is_empty() {
                    sec_awarded.push(rem.to_string());
                }
                continue;
            }
            if let Some(m) = WB_EVALUATED_HEAD_RE.find(ln) {
                active_sec = Some("evaluated");
                has_evaluated_section = true;
                let rem = ln[m.end()..]
                    .trim_matches(|c: char| c.is_whitespace() || matches!(c, ':' | '|' | '-'));
                if !rem.is_empty() {
                    sec_evaluated.push(rem.to_string());
                }
                continue;
            }
            if let Some(m) = WB_REJECTED_HEAD_RE.find(ln) {
                active_sec = Some("rejected");
                has_rejected_section = true;
                let rem = ln[m.end()..]
                    .trim_matches(|c: char| c.is_whitespace() || matches!(c, ':' | '|' | '-'));
                if !rem.is_empty() {
                    sec_rejected.push(rem.to_string());
                }
                continue;
            }
            if WB_STOP_HEAD_RE.is_match(ln) {
                active_sec = None;
                continue;
            }
            match active_sec {
                Some("awarded") => sec_awarded.push(ln.clone()),
                Some("evaluated") => sec_evaluated.push(ln.clone()),
                Some("rejected") => sec_rejected.push(ln.clone()),
                _ => {}
            }
        }

        let awarded_bidders = extract_wb_bidders(&sec_awarded);
        let raw_evaluated = extract_wb_bidders(&sec_evaluated);
        let raw_rejected = extract_wb_bidders(&sec_rejected);

        let awarded_ids: HashSet<String> = awarded_bidders
            .iter()
            .filter(|(_, sid)| !sid.trim().is_empty())
            .map(|(_, sid)| sid.trim().to_string())
            .collect();
        let awarded_names: HashSet<String> = awarded_bidders
            .iter()
            .filter_map(|(n, _)| {
                let nn = wb_norm_bidder_name(n);
                (!nn.is_empty()).then_some(nn)
            })
            .collect();
        let evaluated_bidders = dedupe_wb_bidders(&raw_evaluated, &awarded_ids, &awarded_names);

        let mut seen_eval_ids = awarded_ids.clone();
        for (_, sid) in &evaluated_bidders {
            if !sid.trim().is_empty() {
                seen_eval_ids.insert(sid.trim().to_string());
            }
        }
        let mut seen_eval_names = awarded_names.clone();
        for (n, _) in &evaluated_bidders {
            let nn = wb_norm_bidder_name(n);
            if !nn.is_empty() {
                seen_eval_names.insert(nn);
            }
        }
        let rejected_bidders = dedupe_wb_bidders(&raw_rejected, &seen_eval_ids, &seen_eval_names);

        let winner_name = awarded_bidders
            .first()
            .map(|(n, _)| n.clone())
            .unwrap_or_default();
        let vendor_id = awarded_bidders
            .first()
            .map(|(_, i)| i.clone())
            .unwrap_or_default();

        let awarded_text = sec_awarded.join("\n");
        let mut award_value_inr: Option<f64> = None;
        for blob in [awarded_text.as_str(), plain_text.as_str()] {
            if blob.is_empty() {
                continue;
            }
            for rx in [&*WB_SIGNED_INR_RE_1, &*WB_SIGNED_INR_RE_2] {
                if let Some(caps) = rx.captures(blob) {
                    let base_v = to_float_safe(Some(&Value::String(caps[1].to_string())), 0.0);
                    let mult = wb_scale_multiplier(caps.get(2).map(|m| m.as_str()));
                    let parsed_v = base_v * mult;
                    if parsed_v.is_finite() && parsed_v > 0.0 {
                        award_value_inr = Some(parsed_v);
                        break;
                    }
                }
            }
            if award_value_inr.is_some() {
                break;
            }
        }

        let mut award_date = String::new();
        for k in ["award_date", "contract_signature_date", "date_of_award"] {
            let raw_d = val_to_str(item.get(k));
            if !raw_d.is_empty() {
                if let Some(dt) = parse_datetime_flex(&raw_d) {
                    award_date = dt.date().format("%Y-%m-%d").to_string();
                    break;
                }
            }
        }
        if award_date.is_empty() {
            if let Some(caps) = WB_AWARD_DATE_RE.captures(&plain_text) {
                if let Some(dt) = parse_datetime_flex(caps[1].trim()) {
                    award_date = dt.date().format("%Y-%m-%d").to_string();
                }
            }
        }
        let publish_date = val_to_str(item.get("noticedate"));
        let submission_date = val_to_str(item.get("submission_date"));
        let noticedate = if !publish_date.is_empty() {
            publish_date.clone()
        } else {
            submission_date.clone()
        };

        let method_code = val_to_str(item.get("procurement_method_code")).to_ascii_uppercase();
        let method_name = val_to_str(item.get("procurement_method_name"));
        let method_lower = method_name.to_ascii_lowercase();
        let is_direct = matches!(method_code.as_str(), "DC" | "DIR" | "CDS" | "SSS")
            || method_lower.contains("direct selection")
            || method_lower.contains("single source")
            || method_lower.contains("direct contracting")
            || method_lower.contains("sole source");
        let is_limited = method_code == "LIB" || method_lower.contains("limited");
        let is_open = matches!(
            method_code.as_str(),
            "RFB"
                | "ICB"
                | "NCB"
                | "LCB"
                | "RFP"
                | "RFQ"
                | "QCBS"
                | "QBS"
                | "FBS"
                | "LCS"
                | "CQS"
                | "OPEN"
        ) || method_lower.contains("request for bids")
            || method_lower.contains("request for proposals")
            || method_lower.contains("request for quotations")
            || method_lower.contains("competitive bidding")
            || method_lower == "open";
        let resolved_method: String = if is_direct {
            "direct".to_string()
        } else if is_limited {
            "limited".to_string()
        } else if is_open {
            "open".to_string()
        } else if !method_code.is_empty() {
            normalize_procurement_method(&method_code)
        } else {
            normalize_procurement_method(&method_name)
        };

        let n_awd = awarded_bidders.len();
        let raw_n_eval = raw_evaluated.len();
        let raw_n_rej = raw_rejected.len();
        let n_eval = evaluated_bidders.len();
        let n_rej = rejected_bidders.len();

        let (proc_method, bid_count, qualified_bid_count) = if is_direct {
            if !awarded_bidders.is_empty() {
                let base = n_awd.max(1);
                (
                    resolved_method,
                    Some((base + n_eval + n_rej) as i64),
                    Some((base + n_eval) as i64),
                )
            } else {
                (resolved_method, None, None)
            }
        } else if (has_evaluated_section && raw_n_eval == 0) || (n_awd == 0 && n_eval == 0) {
            (resolved_method, None, None)
        } else if (has_evaluated_section || has_rejected_section) && (raw_n_eval + raw_n_rej) > 0 {
            (
                resolved_method,
                Some((n_awd + n_eval + n_rej) as i64),
                Some((n_awd + n_eval) as i64),
            )
        } else {
            (resolved_method, None, None)
        };

        let method_details = if !method_code.is_empty() && !method_name.is_empty() {
            format!("{method_code} ({method_name})")
        } else if !method_code.is_empty() {
            method_code
        } else {
            method_name
        };

        let buyer_name = [
            "agency_name",
            "contact_organization",
            "implementing_agency",
            "borrower",
            "project_name",
        ]
        .into_iter()
        .map(|k| val_to_str(item.get(k)))
        .find(|s| !s.is_empty())
        .unwrap_or_default();

        let title = [
            "bid_description",
            "noticetitle",
            "notice_description",
            "project_name",
        ]
        .into_iter()
        .map(|k| val_to_str(item.get(k)))
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if !bid_ref.is_empty() {
                bid_ref.clone()
            } else {
                notice_id.clone()
            }
        });

        let category = {
            let c1 = val_to_str(item.get("procurement_group_desc"));
            if !c1.is_empty() {
                c1
            } else {
                let c2 = val_to_str(item.get("procurement_group"));
                if !c2.is_empty() {
                    c2
                } else {
                    "Public Procurement".to_string()
                }
            }
        };

        let detail_url = if is_http_url(source_ref) {
            if !notice_id.is_empty() {
                let encoded_id = utf8_percent_encode(&notice_id, WB_NOTICE_ID_ENCODE_SET);
                format!(
                    "https://projects.worldbank.org/en/projects-operations/procurement-detail/{encoded_id}"
                )
            } else {
                source_ref.to_string()
            }
        } else {
            let item_url = val_to_str(item.get("source_url"));
            if is_http_url(&item_url) {
                item_url
            } else {
                String::new()
            }
        };

        let explicit_fy = val_to_str(item.get("fiscal_year"));
        let fy_fb = if !award_date.is_empty() {
            award_date.as_str()
        } else {
            noticedate.as_str()
        };
        let fiscal_year = normalize_fy(
            (!explicit_fy.is_empty()).then_some(explicit_fy.as_str()),
            fy_fb,
        );
        let project_name = val_to_str(item.get("project_name"));
        let jur_hint = format!("{buyer_name} {project_name}");

        let mut rec = Map::new();
        rec.insert("id".into(), Value::String(notice_id.clone()));
        rec.insert("ocid".into(), Value::String(notice_id.clone()));
        rec.insert(
            "tender_id".into(),
            Value::String(if !bid_ref.is_empty() {
                bid_ref.clone()
            } else {
                notice_id.clone()
            }),
        );
        rec.insert("bid_reference_no".into(), Value::String(bid_ref));
        rec.insert(
            "project_id".into(),
            Value::String(val_to_str(item.get("project_id"))),
        );
        rec.insert("project_name".into(), Value::String(project_name));
        rec.insert("tender_title".into(), Value::String(title));
        rec.insert("buyer_name".into(), Value::String(buyer_name));
        rec.insert("vendor_name".into(), Value::String(winner_name.clone()));
        rec.insert("vendor_id".into(), Value::String(vendor_id));
        rec.insert("procurement_method".into(), Value::String(proc_method));
        rec.insert(
            "procurement_method_details".into(),
            Value::String(method_details),
        );
        rec.insert("exemption_reason".into(), Value::String(String::new()));
        rec.insert(
            "bid_count".into(),
            bid_count
                .map(|n| Value::Number(n.into()))
                .unwrap_or(Value::Null),
        );
        rec.insert(
            "qualified_bid_count".into(),
            qualified_bid_count
                .map(|n| Value::Number(n.into()))
                .unwrap_or(Value::Null),
        );
        rec.insert(
            "evaluated_bidder_count".into(),
            Value::Number((n_eval as u64).into()),
        );
        rec.insert(
            "rejected_bidder_count".into(),
            Value::Number((n_rej as u64).into()),
        );
        rec.insert(
            "has_award".into(),
            Value::Bool(award_value_inr.is_some() || !winner_name.is_empty()),
        );
        let aw_val = award_value_inr
            .and_then(Number::from_f64)
            .map(Value::Number)
            .unwrap_or(Value::Null);
        rec.insert("award_value_inr".into(), aw_val.clone());
        rec.insert("award_amount_inr".into(), aw_val);
        rec.insert(
            "tender_estimate_inr".into(),
            Number::from_f64(0.0)
                .map(Value::Number)
                .unwrap_or(Value::Null),
        );
        rec.insert(
            "tender_value_inr".into(),
            Number::from_f64(0.0)
                .map(Value::Number)
                .unwrap_or(Value::Null),
        );
        rec.insert(
            "amount_type".into(),
            Value::String(if award_value_inr.is_some() {
                "award_value".to_string()
            } else {
                "unrecorded".to_string()
            }),
        );
        rec.insert("award_date".into(), Value::String(award_date));
        rec.insert("release_date".into(), Value::String(noticedate));
        rec.insert("publish_date".into(), Value::String(publish_date));
        rec.insert("submission_date".into(), Value::String(submission_date));
        rec.insert("tender_published_date".into(), Value::String(String::new()));
        rec.insert("bid_window_days".into(), Value::Null);
        rec.insert("item_category".into(), Value::String(category));
        rec.insert(
            "jurisdiction".into(),
            Value::String(infer_ocds_jurisdiction(&jur_hint, None)),
        );
        rec.insert("fiscal_year".into(), Value::String(fiscal_year));
        if !detail_url.is_empty() {
            rec.insert("source_url".into(), Value::String(detail_url.clone()));
            rec.insert("record_url".into(), Value::String(detail_url));
        }
        rec.insert(
            "source_row_index".into(),
            Value::Number(((idx + 1) as u64).into()),
        );
        records.push(rec);
    }
    records
}

// ============================================================================
// 6. HTML visible text, table parser, and narrowed Access Denied WAF heuristic
// ============================================================================

fn is_skip_html_tag(tag: &str) -> bool {
    matches!(tag, "script" | "style" | "noscript" | "svg" | "template")
}

fn is_break_html_tag(tag: &str) -> bool {
    matches!(
        tag,
        "br" | "p"
            | "div"
            | "li"
            | "tr"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "section"
            | "article"
            | "header"
            | "footer"
            | "hr"
            | "dd"
            | "dt"
    )
}

fn walk_visible_element(root: ElementRef<'_>, out: &mut String, max_chars: usize) {
    enum WalkEvent<'a> {
        Enter(ElementRef<'a>, usize),
        Text(&'a str),
        ExitBreak,
        ExitCell,
    }

    let mut stack: Vec<WalkEvent<'_>> = Vec::with_capacity(64);
    stack.push(WalkEvent::Enter(root, 0));
    let mut visited = 0usize;

    while let Some(ev) = stack.pop() {
        if out.len() >= max_chars || visited >= MAX_HTML_DOM_NODES {
            break;
        }
        match ev {
            WalkEvent::ExitBreak => {
                if out.len() < max_chars {
                    out.push('\n');
                }
            }
            WalkEvent::ExitCell => {
                if out.len() < max_chars {
                    let rem = max_chars - out.len();
                    out.push_str(&" | "[..rem.min(3)]);
                }
            }
            WalkEvent::Text(s) => {
                visited += 1;
                let rem = max_chars.saturating_sub(out.len());
                if rem > 0 {
                    if s.len() <= rem {
                        out.push_str(s);
                    } else {
                        for ch in s.chars() {
                            if out.len() + ch.len_utf8() > max_chars {
                                break;
                            }
                            out.push(ch);
                        }
                    }
                }
            }
            WalkEvent::Enter(el_ref, depth) => {
                visited += 1;
                if depth > MAX_HTML_DOM_DEPTH {
                    continue;
                }
                let tag = el_ref.value().name().to_ascii_lowercase();
                if is_skip_html_tag(&tag) {
                    continue;
                }
                if is_break_html_tag(&tag) {
                    if out.len() < max_chars {
                        out.push('\n');
                    }
                    stack.push(WalkEvent::ExitBreak);
                } else if matches!(tag.as_str(), "td" | "th") {
                    stack.push(WalkEvent::ExitCell);
                }
                let children: Vec<_> = el_ref.children().collect();
                for child in children.into_iter().rev() {
                    match child.value() {
                        Node::Element(_) => {
                            if let Some(child_el) = ElementRef::wrap(child) {
                                stack.push(WalkEvent::Enter(child_el, depth + 1));
                            }
                        }
                        Node::Text(txt) => {
                            stack.push(WalkEvent::Text(txt.as_ref()));
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

/// Extract clean visible text from an HTML page using `scraper`, skipping `<script>`/`<style>`/`<svg>`.
pub fn extract_html_visible_text(raw_bytes: &[u8], max_chars: usize) -> String {
    let html_str = decode_text_bytes(raw_bytes);
    let document = Html::parse_document(&html_str);
    let mut raw_out = String::new();
    walk_visible_element(document.root_element(), &mut raw_out, max_chars);

    let normalized = raw_out.replace('\u{00a0}', " ");
    normalized
        .lines()
        .map(collapse_ws)
        .filter(|ln| !ln.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Narrow heuristic for HTTP/WAF "Access Denied" block pages that avoids false positives on
/// legitimate court/RTI public documents discussing "access denied" in body prose.
pub fn is_access_denied_block_page(raw_bytes: &[u8], snippet_lower: &str) -> bool {
    if !snippet_lower.contains("access denied") {
        return false;
    }
    if ACCESS_DENIED_TITLE_H1_RE.is_match(snippet_lower) {
        return true;
    }
    if raw_bytes.len() <= 4096 {
        if ACCESS_DENIED_WAF_CUES
            .iter()
            .any(|cue| snippet_lower.contains(cue))
        {
            return true;
        }
        let visible = extract_html_visible_text(raw_bytes, 2048);
        if visible.chars().count() <= 400 && visible.to_ascii_lowercase().contains("access denied")
        {
            return true;
        }
    }
    false
}

// A missing date can still support an observed overrun. Contradictory
// dates cannot support comparing the amounts in the first place.
#[derive(Clone)]
struct CgaPeriod {
    fy_start: Option<u32>,
    fiscal_year: String,
    months_elapsed: Option<u32>,
    report_label: Option<String>,
}

fn cga_cell_fy_start(text: &str) -> Option<u32> {
    if let Some(c) = CGA_FY_RE.captures(text) {
        let start = c[1].parse::<u32>().ok()?;
        let end = c[2].parse::<u32>().ok()?;
        let expected = if c[2].len() == 2 {
            (start + 1) % 100
        } else {
            start + 1
        };
        if end == expected {
            return Some(start);
        }
    }
    if let Some(c) = CGA_UPTO_RE.captures(text) {
        let name = if c[1].eq_ignore_ascii_case("Sept") {
            "Sep"
        } else {
            &c[1]
        };
        let month = name.parse::<chrono::Month>().ok()?;
        let year = c[2].parse::<u32>().ok()?;
        let calendar_month = month.number_from_month();
        return Some(if calendar_month >= 4 { year } else { year - 1 });
    }
    None
}

fn cga_period(header: &str) -> Result<CgaPeriod, ConnectorError> {
    let mut fy_starts: BTreeSet<u32> = BTreeSet::new();
    for c in CGA_FY_RE.captures_iter(header) {
        let start = c[1].parse::<u32>().expect("four ASCII digits");
        let end = c[2].parse::<u32>().expect("two or four ASCII digits");
        let expected = if c[2].len() == 2 {
            (start + 1) % 100
        } else {
            start + 1
        };
        if end != expected {
            return Err(ConnectorError::Parse(
                "Inconsistent CGA budget years in one table".into(),
            ));
        }
        fy_starts.insert(start);
    }
    if fy_starts.len() > 2
        || (fy_starts.len() == 2
            && *fy_starts.iter().next_back().unwrap() != *fy_starts.iter().next().unwrap() + 1)
    {
        return Err(ConnectorError::Parse(
            "Inconsistent CGA budget years in one table".into(),
        ));
    }

    let mut upto_by_fy: BTreeMap<u32, (u32, String)> = BTreeMap::new();
    for c in CGA_UPTO_RE.captures_iter(header) {
        let name = if c[1].eq_ignore_ascii_case("Sept") {
            "Sep"
        } else {
            &c[1]
        };
        let Ok(month) = name.parse::<chrono::Month>() else {
            continue;
        };
        let year = c[2].parse::<u32>().expect("four ASCII digits");
        let calendar_month = month.number_from_month();
        let start = if calendar_month >= 4 { year } else { year - 1 };
        let elapsed = (calendar_month + 8) % 12 + 1;
        let label = format!("{} {year}", month.name());
        if let Some((prev_elapsed, _)) = upto_by_fy.get(&start) {
            if *prev_elapsed != elapsed {
                return Err(ConnectorError::Parse(
                    "Inconsistent CGA reporting periods in one table".into(),
                ));
            }
        } else {
            upto_by_fy.insert(start, (elapsed, label));
        }
    }

    if upto_by_fy.len() > 2 {
        return Err(ConnectorError::Parse(
            "Inconsistent CGA reporting periods in one table".into(),
        ));
    }
    if upto_by_fy.len() == 2 {
        let mut iter = upto_by_fy.iter();
        let (&fy1, (e1, _)) = iter.next().unwrap();
        let (&fy2, (e2, _)) = iter.next().unwrap();
        if fy2 != fy1 + 1 || e1 != e2 {
            return Err(ConnectorError::Parse(
                "Inconsistent CGA reporting periods in one table".into(),
            ));
        }
    }

    let chosen_fy = if let Some(&latest_upto_fy) = upto_by_fy.keys().next_back() {
        if let Some(&latest_fy) = fy_starts.iter().next_back() {
            if latest_upto_fy != latest_fy {
                return Err(ConnectorError::Parse(
                    "Inconsistent CGA reporting periods in one table".into(),
                ));
            }
        }
        Some(latest_upto_fy)
    } else {
        fy_starts.iter().next_back().copied()
    };

    let (months_elapsed, report_label) = chosen_fy
        .and_then(|fy| upto_by_fy.get(&fy))
        .map(|(elapsed, label)| (Some(*elapsed), Some(label.clone())))
        .unwrap_or((None, None));

    Ok(CgaPeriod {
        fy_start: chosen_fy,
        fiscal_year: chosen_fy
            .map(|start| format!("FY {start}-{:02}", (start + 1) % 100))
            .unwrap_or_else(|| "Unspecified".to_string()),
        months_elapsed,
        report_label,
    })
}

fn cga_header_has_token(lower: &str, token: &str) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word == token)
}

fn cga_header_mentions_be(lower: &str) -> bool {
    lower.contains("budget estimate") || lower.contains("b.e.") || cga_header_has_token(lower, "be")
}

fn cga_header_mentions_re(lower: &str) -> bool {
    lower.contains("revised estimate")
        || lower.contains("r.e.")
        || cga_header_has_token(lower, "re")
}

fn parse_cga_decimal(raw: &str) -> Option<f64> {
    let cleaned = raw.trim().trim_end_matches(['*', '†', '‡', '#']).trim();
    parse_decimal(cleaned)
}

#[derive(Clone)]
struct CgaColumnMap {
    be_rel: usize,
    re_rel: Option<usize>,
    actual_rel: usize,
    coppy_rel: Option<usize>,
    header_value_cols: usize,
    header_rows: usize,
    header_empty_cols: HashSet<usize>,
}

impl CgaColumnMap {
    fn default_layout() -> Self {
        Self {
            be_rel: 0,
            re_rel: None,
            actual_rel: 1,
            coppy_rel: Some(3),
            header_value_cols: 4,
            header_rows: 0,
            header_empty_cols: HashSet::new(),
        }
    }
}

fn row_looks_like_cga_header(row: &HtmlTableRow) -> bool {
    if row.all_th || row.in_thead {
        return true;
    }
    let numeric_cells = row
        .cells
        .iter()
        .filter(|c| parse_cga_decimal(c).is_some())
        .count();
    if numeric_cells >= 2 {
        return false;
    }
    let joined = row.cells.join(" ").to_ascii_lowercase();
    cga_header_mentions_be(&joined)
        || cga_header_mentions_re(&joined)
        || joined.contains("actual")
        || joined.contains("coppy")
        || joined.contains("rs.")
        || joined.contains("crore")
        || joined.contains('%')
}

fn detect_cga_columns(
    table: &[HtmlTableRow],
    target_fy_start: Option<u32>,
) -> Option<CgaColumnMap> {
    let mut header_rows = 0usize;
    for row in table.iter().take(6) {
        if row_looks_like_cga_header(row) {
            header_rows += 1;
        } else {
            break;
        }
    }
    if header_rows == 0 {
        return None;
    }
    let max_cols = table[..header_rows]
        .iter()
        .map(|r| r.cells.len())
        .max()
        .unwrap_or(0);
    if max_cols < 2 {
        return None;
    }
    let mut combined = vec![String::new(); max_cols];
    for row in &table[..header_rows] {
        for (c, cell) in row.cells.iter().enumerate() {
            let trimmed = cell.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !combined[c].is_empty() {
                combined[c].push(' ');
            }
            combined[c].push_str(trimmed);
        }
    }

    let mut be_candidates: Vec<(usize, Option<u32>)> = Vec::new();
    let mut re_candidates: Vec<(usize, Option<u32>)> = Vec::new();
    let mut actual_candidates: Vec<(usize, Option<u32>)> = Vec::new();
    let mut pct_candidates: Vec<usize> = Vec::new();
    let mut coppy_candidates: Vec<(usize, Option<u32>)> = Vec::new();
    let mut header_empty_cols: HashSet<usize> = HashSet::new();

    for (c, text) in combined.iter().enumerate() {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            header_empty_cols.insert(c);
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        let fy = cga_cell_fy_start(trimmed);
        if low.contains("coppy")
            || low.contains("corresponding")
            || low.contains("previous year")
            || low.contains("prior year")
        {
            coppy_candidates.push((c, fy));
        } else if low.contains('%') || low.contains("percent") {
            pct_candidates.push(c);
        } else if cga_header_mentions_re(&low) {
            re_candidates.push((c, fy));
        } else if cga_header_mentions_be(&low) {
            be_candidates.push((c, fy));
        } else if low.contains("actual") {
            actual_candidates.push((c, fy));
        }
    }

    let pick_col = |candidates: &[(usize, Option<u32>)]| -> Option<usize> {
        if let Some(target) = target_fy_start {
            if let Some((c, _)) = candidates.iter().find(|(_, fy)| *fy == Some(target)) {
                return Some(*c);
            }
        }
        candidates.first().map(|(c, _)| *c)
    };

    let be_col = pick_col(&be_candidates)?;
    let actual_col = pick_col(&actual_candidates)?;
    if be_col == actual_col {
        return None;
    }
    let re_col = pick_col(&re_candidates).filter(|&c| c != be_col && c != actual_col);
    let coppy_col = pick_col(&coppy_candidates);

    let first_val_col = be_candidates
        .iter()
        .map(|(c, _)| *c)
        .chain(re_candidates.iter().map(|(c, _)| *c))
        .chain(actual_candidates.iter().map(|(c, _)| *c))
        .chain(pct_candidates.iter().copied())
        .chain(coppy_candidates.iter().map(|(c, _)| *c))
        .min()?;

    let be_rel = be_col.checked_sub(first_val_col)?;
    let actual_rel = actual_col.checked_sub(first_val_col)?;
    let re_rel = re_col.and_then(|c| c.checked_sub(first_val_col));
    let coppy_rel = coppy_col
        .and_then(|c| c.checked_sub(first_val_col))
        .or(Some(actual_rel + 2));
    let header_value_cols = max_cols.saturating_sub(first_val_col);

    Some(CgaColumnMap {
        be_rel,
        re_rel,
        actual_rel,
        coppy_rel,
        header_value_cols,
        header_rows,
        header_empty_cols,
    })
}

fn find_cga_row_desc(cells: &[String]) -> Option<(usize, String)> {
    if cells.len() < 4 {
        return None;
    }
    for (ci, cell) in cells.iter().take(3).enumerate() {
        let low = cell.to_ascii_lowercase();
        if ALPHA3_RE.is_match(cell)
            && !matches!(low.as_str(), "(details)" | "rs." | "current" | "coppy**")
        {
            if low.starts_with("budget estimates")
                || low.starts_with("revised estimates")
                || low.starts_with("actuals")
            {
                return None;
            }
            return Some((ci, cell.clone()));
        }
    }
    None
}

fn extract_cga_rows_from_table(
    table: &[HtmlTableRow],
    first_row: usize,
    period: &CgaPeriod,
    col_map: &CgaColumnMap,
    source_url: &str,
    out: &mut Vec<Map<String, Value>>,
) -> bool {
    let start_idx = col_map.header_rows.min(table.len());
    let data_candidates: Vec<(usize, usize, String)> = table
        .iter()
        .enumerate()
        .skip(start_idx)
        .filter_map(|(local_idx, row)| {
            let (di, desc) = find_cga_row_desc(&row.cells)?;
            Some((local_idx, di, desc))
        })
        .collect();
    if data_candidates.is_empty() {
        return false;
    }

    // Identify columns that are empty across every data row in this table so
    // persistent blank layout/spacer `<td></td>` cells can be skipped without
    // shifting genuinely missing BE cells on individual rows.
    let max_data_cols = data_candidates
        .iter()
        .map(|(li, _, _)| table[*li].cells.len())
        .max()
        .unwrap_or(0);
    let mut table_wide_empty_cols: HashSet<usize> = HashSet::new();
    for col in 0..max_data_cols {
        if data_candidates.iter().all(|(li, _, _)| {
            table[*li]
                .cells
                .get(col)
                .map(|c| c.trim().is_empty())
                .unwrap_or(true)
        }) {
            table_wide_empty_cols.insert(col);
        }
    }

    for (local_idx, di, desc) in data_candidates {
        let idx = first_row + local_idx;
        let cells = &table[local_idx].cells;
        let raw_after: Vec<(usize, &str)> = cells
            .iter()
            .enumerate()
            .skip(di + 1)
            .map(|(c, cell)| (c, cell.trim()))
            .filter(|(_, s)| !s.eq_ignore_ascii_case("(details)"))
            .collect();

        // Skip leading layout spacer cells right after the description column:
        // either explicitly empty in the header row, or empty across all data
        // rows when the row carries more cells than the header value columns.
        let mut lead_skip = 0usize;
        while lead_skip < raw_after.len() {
            let (col_idx, text) = raw_after[lead_skip];
            if !text.is_empty() {
                break;
            }
            let remaining_after_skip = raw_after.len() - lead_skip - 1;
            let header_spacer = col_map.header_empty_cols.contains(&col_idx);
            let extra_table_spacer = table_wide_empty_cols.contains(&col_idx)
                && raw_after.len() - lead_skip > col_map.header_value_cols
                && remaining_after_skip > col_map.actual_rel;
            if header_spacer || extra_table_spacer {
                lead_skip += 1;
            } else {
                break;
            }
        }
        let values: Vec<&str> = raw_after[lead_skip..].iter().map(|(_, s)| *s).collect();
        let (Some(be_cr), Some(actual_cr)) = (
            values
                .get(col_map.be_rel)
                .and_then(|s| parse_cga_decimal(s)),
            values
                .get(col_map.actual_rel)
                .and_then(|s| parse_cga_decimal(s)),
        ) else {
            continue;
        };
        let re_cr = col_map
            .re_rel
            .and_then(|rel| values.get(rel))
            .and_then(|s| parse_cga_decimal(s));
        let actual_pct = (be_cr > 0.0)
            .then(|| actual_cr / be_cr * 100.0)
            .filter(|pct| pct.is_finite());
        let coppy_pct = col_map
            .coppy_rel
            .and_then(|rel| values.get(rel))
            .and_then(|s| {
                let value = s
                    .strip_prefix('(')
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or(s);
                value.trim().strip_suffix('%').and_then(parse_cga_decimal)
            });

        let demand_suffix = if !cells[0].is_empty() && cells[0] != "." {
            cells[0].clone()
        } else {
            (idx + 1).to_string()
        };

        let mut rec = Map::new();
        rec.insert(
            "record_type".into(),
            Value::String("cga_monthly_account".into()),
        );
        rec.insert(
            "demand_no".into(),
            Value::String(format!("CGA-{demand_suffix}")),
        );
        rec.insert("ministry_name".into(), Value::String(desc.clone()));
        rec.insert("entity_name".into(), Value::String(desc));
        rec.insert(
            "be_crore".into(),
            Number::from_f64(be_cr)
                .map(Value::Number)
                .unwrap_or(Value::Null),
        );
        rec.insert(
            "re_crore".into(),
            re_cr
                .and_then(Number::from_f64)
                .map(Value::Number)
                .unwrap_or(Value::Null),
        );
        rec.insert(
            "actual_crore".into(),
            Number::from_f64(actual_cr)
                .map(Value::Number)
                .unwrap_or(Value::Null),
        );
        rec.insert(
            "actual_to_be_pct".into(),
            actual_pct
                .and_then(|pct| Number::from_f64((pct * 100.0).round() / 100.0))
                .map(Value::Number)
                .unwrap_or(Value::Null),
        );
        rec.insert(
            "coppy_pct".into(),
            coppy_pct
                .and_then(|v| Number::from_f64((v * 100.0).round() / 100.0))
                .map(Value::Number)
                .unwrap_or(Value::Null),
        );
        rec.insert(
            "months_elapsed_fy".into(),
            period
                .months_elapsed
                .map(|m| Value::Number(m.into()))
                .unwrap_or(Value::Null),
        );
        rec.insert(
            "report_period".into(),
            period
                .report_label
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        rec.insert(
            "fiscal_year".into(),
            Value::String(period.fiscal_year.clone()),
        );
        rec.insert(
            "jurisdiction".into(),
            Value::String("Union of India".into()),
        );
        if !source_url.is_empty() {
            rec.insert("source_url".into(), Value::String(source_url.to_string()));
        }
        rec.insert(
            "source_row_index".into(),
            Value::Number(((idx + 1) as u64).into()),
        );
        out.push(rec);
    }
    true
}

struct HtmlTableRow {
    cells: Vec<String>,
    all_th: bool,
    in_thead: bool,
}

fn is_html_table_header_row(row: &HtmlTableRow) -> bool {
    if row.cells.len() < 2 {
        return false;
    }
    let alpha_cells = row
        .cells
        .iter()
        .filter(|c| c.chars().any(char::is_alphabetic))
        .count();
    if row.all_th || row.in_thead {
        alpha_cells >= 1
    } else {
        alpha_cells >= 2
    }
}

/// Collect visible text inside an HTML table cell iteratively without descending into nested
/// `<table>` elements (preventing stack overflow and nested-table text pollution).
fn extract_table_cell_text(cell_el: ElementRef<'_>, max_chars: usize) -> String {
    enum CellItem<'a> {
        El(ElementRef<'a>, usize),
        Txt(&'a str),
    }
    let mut raw = String::new();
    let mut work: Vec<CellItem<'_>> = Vec::with_capacity(32);
    let children: Vec<_> = cell_el.children().collect();
    for ch in children.into_iter().rev() {
        match ch.value() {
            Node::Text(t) => work.push(CellItem::Txt(t.as_ref())),
            Node::Element(_) => {
                if let Some(el) = ElementRef::wrap(ch) {
                    work.push(CellItem::El(el, 1));
                }
            }
            _ => {}
        }
    }
    let mut visited = 0usize;
    while let Some(item) = work.pop() {
        if raw.len() >= max_chars || visited >= 32_768 {
            break;
        }
        match item {
            CellItem::Txt(s) => {
                visited += 1;
                let rem = max_chars.saturating_sub(raw.len());
                if s.len() <= rem {
                    raw.push_str(s);
                } else {
                    for ch in s.chars() {
                        if raw.len() + ch.len_utf8() > max_chars {
                            break;
                        }
                        raw.push(ch);
                    }
                }
            }
            CellItem::El(el, depth) => {
                visited += 1;
                let tag = el.value().name();
                if tag.eq_ignore_ascii_case("table")
                    || tag.eq_ignore_ascii_case("script")
                    || tag.eq_ignore_ascii_case("style")
                    || depth > MAX_HTML_DOM_DEPTH
                {
                    continue;
                }
                let sub: Vec<_> = el.children().collect();
                for ch in sub.into_iter().rev() {
                    match ch.value() {
                        Node::Text(t) => work.push(CellItem::Txt(t.as_ref())),
                        Node::Element(_) => {
                            if let Some(sub_el) = ElementRef::wrap(ch) {
                                work.push(CellItem::El(sub_el, depth + 1));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    collapse_ws(&raw)
}

fn parse_html_span_attr(el: &scraper::node::Element, attr: &str) -> usize {
    el.attr(attr)
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(1)
        .min(64)
}

fn extract_tables_scraper(
    html_str: &str,
    max_rows: usize,
    source_ref: &str,
) -> Result<Vec<Vec<HtmlTableRow>>, ConnectorError> {
    const MAX_CELL_CHARS: usize = 8192;
    const MAX_TABLE_COLS: usize = 512;

    struct TableAcc {
        rows: Vec<HtmlTableRow>,
        /// Active rowspans occupying column index -> `(remaining_rows, cell_text, is_th)`.
        active_rowspans: HashMap<usize, (usize, String, bool)>,
    }

    enum DomItem<'a> {
        Enter(ElementRef<'a>, usize),
        ExitTable,
    }

    let doc = Html::parse_document(html_str);
    let mut tables: Vec<Vec<HtmlTableRow>> = Vec::new();
    let mut table_stack: Vec<TableAcc> = Vec::new();
    let mut total_rows: usize = 0;
    let mut total_tr_visited: usize = 0;
    let max_tr_visits = max_rows.saturating_mul(4).max(10_000);
    let mut visited_nodes: usize = 0;
    let mut materialized_bytes: usize = 0;
    let mut materialized_cells: usize = 0;

    let mut work: Vec<DomItem<'_>> = Vec::with_capacity(128);
    work.push(DomItem::Enter(doc.root_element(), 0));

    while let Some(item) = work.pop() {
        if visited_nodes >= MAX_HTML_DOM_NODES {
            break;
        }
        match item {
            DomItem::ExitTable => {
                if let Some(acc) = table_stack.pop() {
                    if !acc.rows.is_empty() {
                        tables.push(acc.rows);
                    }
                }
            }
            DomItem::Enter(el_ref, depth) => {
                visited_nodes += 1;
                if depth > MAX_HTML_DOM_DEPTH {
                    continue;
                }
                let tag = el_ref.value().name();
                if tag.eq_ignore_ascii_case("script")
                    || tag.eq_ignore_ascii_case("style")
                    || tag.eq_ignore_ascii_case("svg")
                {
                    continue;
                }
                if tag.eq_ignore_ascii_case("table") {
                    table_stack.push(TableAcc {
                        rows: Vec::new(),
                        active_rowspans: HashMap::new(),
                    });
                    work.push(DomItem::ExitTable);
                } else if tag.eq_ignore_ascii_case("tr") {
                    total_tr_visited += 1;
                    if total_tr_visited > max_tr_visits {
                        return Err(ConnectorError::RowLimitExceeded(format!(
                            "HTML document in {source_ref} exceeds maximum <tr> inspection cap ({max_tr_visits})."
                        )));
                    }
                    if let Some(acc) = table_stack.last_mut() {
                        let in_thead = el_ref
                            .parent()
                            .and_then(ElementRef::wrap)
                            .is_some_and(|p| p.value().name().eq_ignore_ascii_case("thead"));

                        let mut row_cells: BTreeMap<usize, (String, bool)> = BTreeMap::new();
                        let mut next_active: HashMap<usize, (usize, String, bool)> = HashMap::new();
                        for (col_idx, (rem, text, is_th)) in acc.active_rowspans.drain() {
                            materialized_cells = materialized_cells.saturating_add(1);
                            if materialized_cells > MAX_MATERIALIZED_CELLS {
                                return Err(ConnectorError::SizeLimitExceeded(format!(
                                    "HTML table in {source_ref} materialized cell count exceeds maximum cap ({MAX_MATERIALIZED_CELLS} cells)."
                                )));
                            }
                            materialized_bytes = materialized_bytes
                                .saturating_add(MATERIALIZED_ENTRY_OVERHEAD_BYTES)
                                .saturating_add(text.len());
                            if materialized_bytes > DEFAULT_MAX_HTML_MATERIALIZED_BYTES {
                                return Err(ConnectorError::SizeLimitExceeded(format!(
                                    "HTML table in {source_ref} materialized cell text exceeds maximum cap ({DEFAULT_MAX_HTML_MATERIALIZED_BYTES} bytes)."
                                )));
                            }
                            row_cells.insert(col_idx, (text.clone(), is_th));
                            if rem > 1 {
                                next_active.insert(col_idx, (rem - 1, text, is_th));
                            }
                        }

                        let mut col_cursor = 0usize;
                        for child in el_ref.children() {
                            let Some(cell_el) = ElementRef::wrap(child) else {
                                continue;
                            };
                            let ctag = cell_el.value().name();
                            let is_th = ctag.eq_ignore_ascii_case("th");
                            let is_td = ctag.eq_ignore_ascii_case("td");
                            if !is_td && !is_th {
                                continue;
                            }
                            while row_cells.contains_key(&col_cursor) && col_cursor < MAX_TABLE_COLS
                            {
                                col_cursor += 1;
                            }
                            if col_cursor >= MAX_TABLE_COLS {
                                break;
                            }
                            let colspan = parse_html_span_attr(cell_el.value(), "colspan");
                            let rowspan = parse_html_span_attr(cell_el.value(), "rowspan");
                            let text = extract_table_cell_text(cell_el, MAX_CELL_CHARS);
                            for offset in 0..colspan {
                                let target_col = col_cursor + offset;
                                if target_col >= MAX_TABLE_COLS {
                                    break;
                                }
                                // Put text in the first column of a colspan and repeat only for
                                // header rows or keep subsequent spanned slots aligned.
                                let slot_text = if offset == 0 || is_th || in_thead {
                                    text.clone()
                                } else {
                                    String::new()
                                };
                                materialized_cells = materialized_cells.saturating_add(1);
                                if materialized_cells > MAX_MATERIALIZED_CELLS {
                                    return Err(ConnectorError::SizeLimitExceeded(format!(
                                        "HTML table in {source_ref} materialized cell count exceeds maximum cap ({MAX_MATERIALIZED_CELLS} cells)."
                                    )));
                                }
                                materialized_bytes = materialized_bytes
                                    .saturating_add(MATERIALIZED_ENTRY_OVERHEAD_BYTES)
                                    .saturating_add(slot_text.len());
                                if materialized_bytes > DEFAULT_MAX_HTML_MATERIALIZED_BYTES {
                                    return Err(ConnectorError::SizeLimitExceeded(format!(
                                        "HTML table in {source_ref} materialized cell text exceeds maximum cap ({DEFAULT_MAX_HTML_MATERIALIZED_BYTES} bytes)."
                                    )));
                                }
                                row_cells.insert(target_col, (slot_text.clone(), is_th));
                                if rowspan > 1 {
                                    next_active.insert(target_col, (rowspan - 1, slot_text, is_th));
                                }
                            }
                            col_cursor = col_cursor.saturating_add(colspan);
                        }
                        acc.active_rowspans = next_active;

                        let max_col = row_cells.keys().next_back().copied();
                        let mut cells: Vec<String> = Vec::new();
                        let mut th_count = 0usize;
                        if let Some(last_col) = max_col {
                            for c in 0..=last_col {
                                if let Some((txt, is_th)) = row_cells.remove(&c) {
                                    if is_th {
                                        th_count += 1;
                                    }
                                    cells.push(txt);
                                } else {
                                    materialized_cells = materialized_cells.saturating_add(1);
                                    if materialized_cells > MAX_MATERIALIZED_CELLS {
                                        return Err(ConnectorError::SizeLimitExceeded(format!(
                                            "HTML table in {source_ref} materialized cell count exceeds maximum cap ({MAX_MATERIALIZED_CELLS} cells)."
                                        )));
                                    }
                                    materialized_bytes = materialized_bytes
                                        .saturating_add(MATERIALIZED_ENTRY_OVERHEAD_BYTES);
                                    if materialized_bytes > DEFAULT_MAX_HTML_MATERIALIZED_BYTES {
                                        return Err(ConnectorError::SizeLimitExceeded(format!(
                                            "HTML table in {source_ref} materialized cell text exceeds maximum cap ({DEFAULT_MAX_HTML_MATERIALIZED_BYTES} bytes)."
                                        )));
                                    }
                                    cells.push(String::new());
                                }
                            }
                        }

                        if cells.iter().any(|c| !c.is_empty()) {
                            if total_rows >= max_rows {
                                return Err(ConnectorError::RowLimitExceeded(format!(
                                    "HTML table in {source_ref} exceeds maximum row cap ({max_rows})."
                                )));
                            }
                            total_rows += 1;
                            let all_th = !cells.is_empty() && th_count == cells.len();
                            acc.rows.push(HtmlTableRow {
                                cells,
                                all_th,
                                in_thead,
                            });
                        }
                    }
                }

                // Push element children in reverse order to visit in document order.
                let children: Vec<_> = el_ref.children().collect();
                for child in children.into_iter().rev() {
                    if let Some(child_el) = ElementRef::wrap(child) {
                        work.push(DomItem::Enter(child_el, depth + 1));
                    }
                }
            }
        }
    }

    Ok(tables)
}

/// Extract structured tables (CGA monthly accounts or generic HTML tables) from official HTML pages.
pub fn parse_html_bytes(
    raw_bytes: &[u8],
    source_ref: &str,
    max_parse_rows: usize,
) -> Result<ParsedFormatTuple, ConnectorError> {
    let text = decode_text_bytes(raw_bytes);
    let preview = truncate_chars(&text, 8192);
    let tables = extract_tables_scraper(&text, max_parse_rows, source_ref)?;
    let cga_host = Url::parse(source_ref.trim()).ok().is_some_and(|url| {
        url.host_str()
            .is_some_and(|host| host == "cga.nic.in" || host.ends_with(".cga.nic.in"))
    });
    let source_url = if is_http_url(source_ref) {
        source_ref
    } else {
        ""
    };
    let mut cga_records = Vec::new();
    let mut row_offset = 0;
    let mut has_cga_data_table = false;
    let mut pending_banner: Option<(CgaPeriod, Option<CgaColumnMap>)> = None;
    for table in &tables {
        let first_row = row_offset;
        row_offset += table.len();
        let header = table
            .iter()
            .take(25)
            .map(|row| row.cells.join(" "))
            .collect::<Vec<_>>()
            .join(" ");
        let lower = header.to_ascii_lowercase();
        let has_budget = cga_header_mentions_be(&lower);
        let accounts_table = cga_host
            || lower.contains("coppy")
            || (CGA_FY_RE.is_match(&header) && lower.contains("revenue expenditure"));
        if accounts_table && has_budget && lower.contains("actuals") {
            let mut period = cga_period(&header)?;
            if period.fiscal_year == "Unspecified" && period.months_elapsed.is_none() {
                if let Some((ref banner_period, _)) = pending_banner {
                    period = banner_period.clone();
                }
            }
            let col_map = detect_cga_columns(table, period.fy_start)
                .unwrap_or_else(CgaColumnMap::default_layout);
            let saw_data = extract_cga_rows_from_table(
                table,
                first_row,
                &period,
                &col_map,
                source_url,
                &mut cga_records,
            );
            if saw_data {
                has_cga_data_table = true;
                pending_banner = None;
            } else {
                // Header/banner-only table with no data rows: retain its period
                // and column map so a following split data table can use them
                // without failing the entire page.
                let mut banner_cols = detect_cga_columns(table, period.fy_start);
                if let Some(ref mut cm) = banner_cols {
                    cm.header_rows = 0;
                }
                pending_banner = Some((period, banner_cols));
            }
            continue;
        }
        if let Some((ref banner_period, ref banner_cols)) = pending_banner {
            let local_cols = detect_cga_columns(table, banner_period.fy_start);
            let col_map = local_cols
                .or_else(|| banner_cols.clone())
                .unwrap_or_else(CgaColumnMap::default_layout);
            let before = cga_records.len();
            let _ = extract_cga_rows_from_table(
                table,
                first_row,
                banner_period,
                &col_map,
                source_url,
                &mut cga_records,
            );
            if cga_records.len() > before {
                has_cga_data_table = true;
                pending_banner = None;
            }
        }
    }
    if !cga_records.is_empty() {
        return Ok((cga_records, preview, "html_table".to_string()));
    }
    if has_cga_data_table {
        return Err(ConnectorError::Parse(
            "CGA tables contain no complete budget and spending pairs".into(),
        ));
    }

    let mut generic_records = Vec::new();
    let mut global_row_no: usize = 0;
    let mut record_materialized_bytes: usize = 0;
    let mut record_materialized_cells: usize = 0;
    for table_rows in &tables {
        let mut headers: Vec<String> = Vec::new();
        for row in table_rows {
            global_row_no += 1;
            let cells = &row.cells;
            if headers.is_empty() && is_html_table_header_row(row) {
                let raw_headers: Vec<String> = cells
                    .iter()
                    .enumerate()
                    .map(|(i, c)| {
                        if c.is_empty() {
                            format!("col_{i}")
                        } else {
                            c.clone()
                        }
                    })
                    .collect();
                headers = deduplicate_headers(&raw_headers);
                continue;
            }
            if !headers.is_empty() && cells.len() == headers.len() {
                let mut row_map = Map::new();
                for (h, c) in headers.iter().zip(cells.iter()) {
                    record_materialized_cells = record_materialized_cells.saturating_add(1);
                    if record_materialized_cells > MAX_MATERIALIZED_CELLS {
                        return Err(ConnectorError::SizeLimitExceeded(format!(
                            "HTML table in {source_ref} materialized cell count exceeds maximum cap ({MAX_MATERIALIZED_CELLS} cells)."
                        )));
                    }
                    record_materialized_bytes = record_materialized_bytes
                        .saturating_add(MATERIALIZED_ENTRY_OVERHEAD_BYTES)
                        .saturating_add(h.len())
                        .saturating_add(c.len());
                    if record_materialized_bytes > DEFAULT_MAX_HTML_MATERIALIZED_BYTES {
                        return Err(ConnectorError::SizeLimitExceeded(format!(
                            "HTML table in {source_ref} materialized record text exceeds maximum cap ({DEFAULT_MAX_HTML_MATERIALIZED_BYTES} bytes)."
                        )));
                    }
                    row_map.insert(h.clone(), Value::String(c.clone()));
                }
                if !source_url.is_empty() {
                    row_map
                        .entry("source_url".to_string())
                        .or_insert_with(|| Value::String(source_url.to_string()));
                }
                row_map
                    .entry("source_row_index".to_string())
                    .or_insert_with(|| Value::Number((global_row_no as u64).into()));
                generic_records.push(row_map);
            }
        }
    }

    Ok((generic_records, preview, "html_table".to_string()))
}

// ============================================================================
// 7. PDF text extraction (pure Rust `lopdf` + optional `pdftotext` fallback)
// ============================================================================

/// Pure-Rust page-by-page PDF text extractor using `lopdf` with cumulative decompression cap
/// and explicit error propagation.
pub fn extract_pdf_pages_pure_rust(
    raw_bytes: &[u8],
    source_ref: &str,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
) -> Result<Vec<PdfPage>, ConnectorError> {
    extract_pdf_pages_pure_rust_with_decompress_cap(
        raw_bytes,
        source_ref,
        max_pdf_pages,
        max_pdf_chars,
        MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES,
    )
}

const AW_DEFERRED_OBJSTM_TYPE: &[u8] = b"AW_DeferredObjStm";

fn defer_objstm_filter(id: PdfObjectId, obj: &mut PdfObject) -> Option<(PdfObjectId, PdfObject)> {
    if let PdfObject::Stream(stream) = obj {
        if stream.dict.has_type(b"ObjStm") {
            stream
                .dict
                .set("Type", PdfObject::Name(AW_DEFERRED_OBJSTM_TYPE.to_vec()));
        }
    }
    Some((id, PdfObject::Null))
}

fn noop_keep_filter(id: PdfObjectId, _obj: &mut PdfObject) -> Option<(PdfObjectId, PdfObject)> {
    Some((id, PdfObject::Null))
}

fn find_subslice(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || start >= haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|rel| start + rel)
}

fn is_pdf_ws(b: u8) -> bool {
    matches!(b, b'\0' | b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

fn is_pdf_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn skip_pdf_ws_and_comments(slice: &[u8], mut i: usize) -> usize {
    while i < slice.len() {
        if is_pdf_ws(slice[i]) {
            i += 1;
        } else if slice[i] == b'%' {
            while i < slice.len() && !matches!(slice[i], b'\r' | b'\n') {
                i += 1;
            }
        } else {
            break;
        }
    }
    i
}

fn skip_pdf_hex_string(slice: &[u8], start_lt: usize) -> Option<usize> {
    if slice.get(start_lt) != Some(&b'<') || slice.get(start_lt + 1) == Some(&b'<') {
        return None;
    }
    let mut i = start_lt + 1;
    while i < slice.len() {
        let b = slice[i];
        if b == b'>' {
            return Some(i + 1);
        }
        if !(b.is_ascii_hexdigit() || is_pdf_ws(b)) {
            return None;
        }
        i += 1;
    }
    None
}

fn parse_obj_header_with_id_at(slice: &[u8], start: usize) -> Option<(PdfObjectId, usize)> {
    if start > 0 && !is_pdf_ws(slice[start - 1]) && !is_pdf_delimiter(slice[start - 1]) {
        return None;
    }
    let mut i = start;
    let num_start = i;
    let mut obj_num: u32 = 0;
    while i < slice.len() && slice[i].is_ascii_digit() {
        if i - num_start >= 10 {
            return None;
        }
        obj_num = obj_num
            .checked_mul(10)?
            .checked_add(u32::from(slice[i] - b'0'))?;
        i += 1;
    }
    if i == num_start {
        return None;
    }
    let ws1_start = i;
    while i < slice.len() && is_pdf_ws(slice[i]) {
        i += 1;
    }
    if i == ws1_start {
        return None;
    }
    let gen_start = i;
    let mut gen_num: u16 = 0;
    while i < slice.len() && slice[i].is_ascii_digit() {
        if i - gen_start >= 5 {
            return None;
        }
        gen_num = gen_num
            .checked_mul(10)?
            .checked_add(u16::from(slice[i] - b'0'))?;
        i += 1;
    }
    if i == gen_start {
        return None;
    }
    let ws2_start = i;
    while i < slice.len() && is_pdf_ws(slice[i]) {
        i += 1;
    }
    if i == ws2_start {
        return None;
    }
    if !slice.get(i..).is_some_and(|r| r.starts_with(b"obj")) {
        return None;
    }
    let after_obj = i + 3;
    if slice
        .get(after_obj)
        .is_some_and(|b| !is_pdf_ws(*b) && !is_pdf_delimiter(*b))
    {
        return None;
    }
    Some(((obj_num, gen_num), after_obj))
}

fn stream_data_start(pdf: &[u8], pos: usize) -> Option<usize> {
    if pos == 0
        || !(is_pdf_ws(pdf[pos - 1]) || pdf[pos - 1] == b'>')
        || pdf[..pos].ends_with(b"end")
        || !pdf.get(pos..).is_some_and(|r| r.starts_with(b"stream"))
    {
        return None;
    }
    let mut after_kw = pos + 6;
    while after_kw < pdf.len()
        && is_pdf_ws(pdf[after_kw])
        && !matches!(pdf[after_kw], b'\r' | b'\n')
    {
        after_kw += 1;
    }
    match pdf.get(after_kw) {
        Some(b'\r') => Some(if pdf.get(after_kw + 1) == Some(&b'\n') {
            after_kw + 2
        } else {
            after_kw + 1
        }),
        Some(b'\n') => Some(after_kw + 1),
        _ => None,
    }
}

fn find_endstream(pdf: &[u8], mut start: usize) -> Option<usize> {
    while let Some(pos) = find_subslice(pdf, start, b"endstream") {
        if pdf
            .get(pos + b"endstream".len())
            .is_none_or(|b| is_pdf_ws(*b) || is_pdf_delimiter(*b))
        {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

fn trim_stream_eol(pdf: &[u8], data_start: usize, es_pos: usize) -> usize {
    if es_pos >= data_start + 2 && &pdf[es_pos - 2..es_pos] == b"\r\n" {
        es_pos - 2
    } else if es_pos > data_start && matches!(pdf[es_pos - 1], b'\n' | b'\r') {
        es_pos - 1
    } else {
        es_pos
    }
}

fn match_endstream_at_length(pdf: &[u8], data_start: usize, len: usize) -> Option<(usize, usize)> {
    let cand_end = data_start.checked_add(len)?;
    let rest = pdf.get(cand_end..)?;
    let eol_len = if rest.starts_with(b"\r\n") {
        2
    } else if rest.starts_with(b"\n") || rest.starts_with(b"\r") {
        1
    } else {
        0
    };
    let es_slice = rest.get(eol_len..)?;
    if es_slice.starts_with(b"endstream")
        && es_slice
            .get(b"endstream".len())
            .is_none_or(|b| is_pdf_ws(*b) || is_pdf_delimiter(*b))
    {
        let stream_end = cand_end + eol_len + b"endstream".len();
        Some((cand_end, stream_end))
    } else {
        None
    }
}

fn normalize_pdf_filter_name(name: &[u8]) -> Vec<u8> {
    match name {
        b"Fl" => b"FlateDecode".to_vec(),
        b"LZW" => b"LZWDecode".to_vec(),
        b"A85" => b"ASCII85Decode".to_vec(),
        b"AHx" => b"ASCIIHexDecode".to_vec(),
        b"RL" => b"RunLengthDecode".to_vec(),
        b"CCF" => b"CCITTFaxDecode".to_vec(),
        b"DCT" => b"DCTDecode".to_vec(),
        other => other.to_vec(),
    }
}

fn deref_pdf_obj_bounded<'a>(
    mut obj: &'a PdfObject,
    doc: &'a PdfDocument,
) -> Result<&'a PdfObject, String> {
    const MAX_DEREF_HOPS: usize = 32;
    let mut visited = HashSet::new();
    while let PdfObject::Reference(id) = obj {
        if !visited.insert(*id) {
            return Err(format!("cyclic indirect reference {id:?}"));
        }
        if visited.len() > MAX_DEREF_HOPS {
            return Err(format!(
                "indirect reference chain exceeded {MAX_DEREF_HOPS} hops"
            ));
        }
        obj = doc
            .get_object(*id)
            .map_err(|e| format!("unresolved indirect reference {id:?}: {e}"))?;
    }
    Ok(obj)
}

fn resolve_decode_parms_dict(
    dp_dict: &PdfDictionary,
    doc: Option<&PdfDocument>,
) -> Result<PdfDictionary, String> {
    let mut out = dp_dict.clone();
    if let Some(d) = doc {
        for (key, val) in dp_dict.iter() {
            if matches!(val, PdfObject::Reference(_)) {
                let resolved = deref_pdf_obj_bounded(val, d)?;
                out.set(key.clone(), resolved.clone());
            }
        }
    }
    Ok(out)
}

/// Resolve indirect `/Filter` and `/DecodeParms` references (including inside arrays) against `doc`
/// when provided, and normalize ISO 32000-1 abbreviated filter names (`/Fl`, `/LZW`, `/A85`,
/// `/AHx`, `/RL`, `/CCF`, `/DCT`) to full names supported by `lopdf`.
fn resolve_and_normalize_stream_dict(
    dict: &PdfDictionary,
    doc: Option<&PdfDocument>,
) -> Result<(PdfDictionary, Vec<Vec<u8>>), String> {
    let mut norm_dict = dict.clone();
    let Ok(raw_filter) = dict.get(b"Filter") else {
        return Ok((norm_dict, Vec::new()));
    };

    let resolved_filter = match doc {
        Some(d) => deref_pdf_obj_bounded(raw_filter, d)?,
        None => raw_filter,
    };

    let filter_names: Vec<Vec<u8>> = match resolved_filter {
        PdfObject::Name(name) => vec![normalize_pdf_filter_name(name)],
        PdfObject::Array(arr) => {
            if arr.len() > PdfStream::MAX_FILTERS {
                return Err(format!(
                    "filter chain length {} exceeds max {}",
                    arr.len(),
                    PdfStream::MAX_FILTERS
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let resolved_item = match doc {
                    Some(d) => deref_pdf_obj_bounded(item, d)?,
                    None => item,
                };
                match resolved_item {
                    PdfObject::Name(n) => out.push(normalize_pdf_filter_name(n)),
                    other => {
                        return Err(format!(
                            "unexpected non-Name element in /Filter array: {other:?}"
                        ));
                    }
                }
            }
            out
        }
        PdfObject::Null => Vec::new(),
        other => {
            return Err(format!("invalid or unresolvable /Filter value: {other:?}"));
        }
    };

    if filter_names.is_empty() {
        norm_dict.remove(b"Filter");
    } else if filter_names.len() == 1 {
        norm_dict.set("Filter", PdfObject::Name(filter_names[0].clone()));
    } else {
        norm_dict.set(
            "Filter",
            PdfObject::Array(filter_names.iter().cloned().map(PdfObject::Name).collect()),
        );
    }

    if let Ok(raw_dp) = dict.get(b"DecodeParms") {
        let resolved_dp = match doc {
            Some(d) => deref_pdf_obj_bounded(raw_dp, d)?,
            None => raw_dp,
        };
        match resolved_dp {
            PdfObject::Null => {
                norm_dict.remove(b"DecodeParms");
            }
            PdfObject::Dictionary(dp_dict) => {
                let resolved = resolve_decode_parms_dict(dp_dict, doc)?;
                norm_dict.set("DecodeParms", PdfObject::Dictionary(resolved));
            }
            PdfObject::Array(arr) => {
                let mut resolved_arr = Vec::with_capacity(arr.len());
                for item in arr {
                    let ri = match doc {
                        Some(d) => deref_pdf_obj_bounded(item, d)?,
                        None => item,
                    };
                    match ri {
                        PdfObject::Null => resolved_arr.push(PdfObject::Null),
                        PdfObject::Dictionary(dp_dict) => {
                            resolved_arr.push(PdfObject::Dictionary(resolve_decode_parms_dict(
                                dp_dict, doc,
                            )?));
                        }
                        other => {
                            return Err(format!("invalid /DecodeParms array element: {other:?}"));
                        }
                    }
                }
                norm_dict.set("DecodeParms", PdfObject::Array(resolved_arr));
            }
            other => {
                return Err(format!(
                    "invalid or unresolvable /DecodeParms value: {other:?}"
                ));
            }
        }
    }

    Ok((norm_dict, filter_names))
}

fn is_image_stream(stream: &PdfStream, doc: &PdfDocument) -> bool {
    let Ok(raw_subtype) = stream.dict.get(b"Subtype") else {
        return false;
    };
    matches!(
        deref_pdf_obj_bounded(raw_subtype, doc),
        Ok(PdfObject::Name(n)) if n.as_slice() == b"Image"
    )
}

fn pdf_name_at_matches(after_slash: &[u8], target: &[u8]) -> bool {
    let mut i = 0usize;
    let mut t_idx = 0usize;
    while i < after_slash.len() {
        let b = after_slash[i];
        if is_pdf_ws(b) || is_pdf_delimiter(b) {
            break;
        }
        let decoded = if b == b'#' && i + 2 < after_slash.len() {
            let h1 = (after_slash[i + 1] as char).to_digit(16);
            let h2 = (after_slash[i + 2] as char).to_digit(16);
            if let (Some(d1), Some(d2)) = (h1, h2) {
                i += 3;
                ((d1 << 4) | d2) as u8
            } else {
                i += 1;
                b
            }
        } else {
            i += 1;
            b
        };
        if t_idx >= target.len() || target[t_idx] != decoded {
            return false;
        }
        t_idx += 1;
    }
    t_idx == target.len()
}

fn collect_xref_type2_containers(
    dict: &PdfDictionary,
    decoded: &[u8],
    out: &mut HashSet<u64>,
) -> bool {
    let Ok(w_arr) = dict.get(b"W").and_then(PdfObject::as_array) else {
        return false;
    };
    if w_arr.len() != 3 {
        return false;
    }
    let Some(w0) = w_arr[0].as_i64().ok().and_then(|v| usize::try_from(v).ok()) else {
        return false;
    };
    let Some(w1) = w_arr[1].as_i64().ok().and_then(|v| usize::try_from(v).ok()) else {
        return false;
    };
    let Some(w2) = w_arr[2].as_i64().ok().and_then(|v| usize::try_from(v).ok()) else {
        return false;
    };
    let row_len = match w0.checked_add(w1).and_then(|v| v.checked_add(w2)) {
        Some(n) if n > 0 && w0 <= 8 && w1 <= 8 && w2 <= 8 => n,
        _ => return false,
    };
    let read_be_u64 = |slice: &[u8]| -> u64 {
        let mut acc = 0u64;
        for &b in slice {
            acc = (acc << 8) | u64::from(b);
        }
        acc
    };
    for row in decoded.chunks_exact(row_len) {
        let entry_type = if w0 == 0 {
            1u64
        } else {
            read_be_u64(&row[..w0])
        };
        if entry_type == 2 {
            let container_id = read_be_u64(&row[w0..w0 + w1]);
            out.insert(container_id);
        }
    }
    true
}

fn is_flate_only_filter(dict: &PdfDictionary) -> bool {
    match dict.get(b"Filter") {
        Ok(PdfObject::Name(name)) => name.as_slice() == b"FlateDecode" || name.as_slice() == b"Fl",
        Ok(PdfObject::Array(arr)) => {
            arr.len() == 1
                && arr[0]
                    .as_name()
                    .is_ok_and(|n| n == b"FlateDecode" || n == b"Fl")
        }
        _ => false,
    }
}

fn drain_flate_capped<R: Read>(mut reader: R, limit: usize) -> Result<bool, PdfDecompressError> {
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                total = total.saturating_add(n);
                if total > limit {
                    return Err(PdfDecompressError::MemoryLimitExceeded { limit });
                }
            }
            Err(_) => return Ok(false),
        }
    }
}

fn flate_bytes_reach_clean_eof(input: &[u8], limit: usize) -> Result<bool, PdfDecompressError> {
    use flate2::read::{DeflateDecoder, ZlibDecoder};
    if input.is_empty() {
        return Ok(false);
    }
    if drain_flate_capped(ZlibDecoder::new(input), limit)? {
        return Ok(true);
    }
    if input.len() > 2 && drain_flate_capped(DeflateDecoder::new(&input[2..]), limit)? {
        return Ok(true);
    }
    Ok(false)
}

fn parse_pdf_dict_from_slice(dict_slice: &[u8]) -> Option<PdfDictionary> {
    let mut mini_pdf = Vec::with_capacity(128 + dict_slice.len());
    mini_pdf.extend_from_slice(b"%PDF-1.5\n");
    let obj_offset = mini_pdf.len();
    mini_pdf.extend_from_slice(b"1 0 obj\n");
    mini_pdf.extend_from_slice(dict_slice);
    mini_pdf.extend_from_slice(b"\nendobj\n");
    let xref_offset = mini_pdf.len();
    mini_pdf.extend_from_slice(
        format!(
            "xref\n0 2\n0000000000 65535 f \n{obj_offset:010} 00000 n \ntrailer\n<< /Size 2 >>\nstartxref\n{xref_offset}\n%%EOF\n"
        )
        .as_bytes(),
    );
    let opts = PdfLoadOptions::with_filter(noop_keep_filter);
    let mini_doc = PdfDocument::load_mem_with_options(&mini_pdf, opts).ok()?;
    match mini_doc.objects.get(&(1, 0)) {
        Some(PdfObject::Dictionary(dict)) => Some(dict.clone()),
        _ => None,
    }
}

struct RecentObjDict {
    d_start: usize,
    cursor: usize,
    dict_depth: usize,
    paren_depth: usize,
    escaped: bool,
    in_hex: bool,
    in_comment: bool,
    d_end: Option<usize>,
    dead: bool,
}

impl RecentObjDict {
    fn new(d_start: usize) -> Self {
        Self {
            d_start,
            cursor: d_start,
            dict_depth: 0,
            paren_depth: 0,
            escaped: false,
            in_hex: false,
            in_comment: false,
            d_end: None,
            dead: false,
        }
    }

    fn advance_to(&mut self, pdf: &[u8], target: usize) -> bool {
        if self.dead {
            return false;
        }
        while self.d_end.is_none() && self.cursor < target {
            let b = pdf[self.cursor];
            if self.in_comment {
                if matches!(b, b'\r' | b'\n') {
                    self.in_comment = false;
                }
                self.cursor += 1;
            } else if self.paren_depth > 0 {
                if self.escaped {
                    self.escaped = false;
                    self.cursor += 1;
                } else {
                    match b {
                        b'\\' => {
                            self.escaped = true;
                            self.cursor += 1;
                        }
                        b'(' => {
                            self.paren_depth += 1;
                            self.cursor += 1;
                        }
                        b')' => {
                            self.paren_depth -= 1;
                            self.cursor += 1;
                        }
                        _ => {
                            self.cursor += 1;
                        }
                    }
                }
            } else if self.in_hex {
                if b == b'>' {
                    self.in_hex = false;
                    self.cursor += 1;
                } else if b.is_ascii_hexdigit() || is_pdf_ws(b) {
                    self.cursor += 1;
                } else {
                    self.dead = true;
                    return false;
                }
            } else {
                match b {
                    b'<' if pdf.get(self.cursor + 1) == Some(&b'<') => {
                        self.dict_depth += 1;
                        self.cursor += 2;
                    }
                    b'>' if pdf.get(self.cursor + 1) == Some(&b'>') => {
                        if self.dict_depth == 0 {
                            self.dead = true;
                            return false;
                        }
                        self.dict_depth -= 1;
                        self.cursor += 2;
                        if self.dict_depth == 0 {
                            self.d_end = Some(self.cursor);
                            break;
                        }
                    }
                    b'<' => {
                        self.in_hex = true;
                        self.cursor += 1;
                    }
                    b'>' | b')' => {
                        self.dead = true;
                        return false;
                    }
                    b'(' => {
                        self.paren_depth = 1;
                        self.cursor += 1;
                    }
                    b'%' => {
                        self.in_comment = true;
                        self.cursor += 1;
                    }
                    _ => {
                        self.cursor += 1;
                    }
                }
            }
        }

        if self.d_end.is_some() {
            while self.cursor < target {
                let b = pdf[self.cursor];
                if self.in_comment {
                    if matches!(b, b'\r' | b'\n') {
                        self.in_comment = false;
                    }
                    self.cursor += 1;
                } else if is_pdf_ws(b) {
                    self.cursor += 1;
                } else if b == b'%' {
                    self.in_comment = true;
                    self.cursor += 1;
                } else {
                    self.dead = true;
                    return false;
                }
            }
        }

        self.d_end.is_some() && !self.in_comment && self.cursor == target
    }
}

struct IndirectLengthIndex {
    strict: HashMap<PdfObjectId, Vec<usize>>,
    relaxed: HashMap<PdfObjectId, Vec<usize>>,
}

impl IndirectLengthIndex {
    fn push_candidate(map: &mut HashMap<PdfObjectId, Vec<usize>>, id: PdfObjectId, val: usize) {
        let entry = map.entry(id).or_default();
        if !entry.contains(&val) {
            if entry.len() < 4 {
                entry.push(val);
            } else {
                entry[3] = val;
            }
        }
    }

    fn build(pdf: &[u8]) -> Self {
        let mut strict: HashMap<PdfObjectId, Vec<usize>> = HashMap::new();
        let mut relaxed: HashMap<PdfObjectId, Vec<usize>> = HashMap::new();
        let mut i = 0usize;
        let mut dict_depth = 0usize;
        let mut paren_depth = 0usize;
        let mut escaped = false;
        let mut no_endobj_remaining = false;

        while i < pdf.len() {
            if paren_depth > 0 {
                if escaped {
                    escaped = false;
                    i += 1;
                    continue;
                }
                match pdf[i] {
                    b'\\' => {
                        escaped = true;
                        i += 1;
                    }
                    b'(' => {
                        paren_depth += 1;
                        i += 1;
                    }
                    b')' => {
                        paren_depth -= 1;
                        i += 1;
                    }
                    b'0'..=b'9' => {
                        if let Some((obj_id, after_obj)) = parse_obj_header_with_id_at(pdf, i) {
                            let mut k = after_obj;
                            while k < pdf.len() && is_pdf_ws(pdf[k]) {
                                k += 1;
                            }
                            if pdf.get(k) == Some(&b'+') {
                                k += 1;
                            }
                            let digit_start = k;
                            let mut val: usize = 0;
                            let mut overflow = false;
                            while k < pdf.len() && pdf[k].is_ascii_digit() {
                                if let Some(next) = val
                                    .checked_mul(10)
                                    .and_then(|v| v.checked_add(usize::from(pdf[k] - b'0')))
                                {
                                    val = next;
                                } else {
                                    overflow = true;
                                }
                                k += 1;
                            }
                            if k > digit_start && !overflow {
                                let ws_start = k;
                                while k < pdf.len() && is_pdf_ws(pdf[k]) {
                                    k += 1;
                                }
                                if k > ws_start
                                    && pdf.get(k..).is_some_and(|r| {
                                        r.starts_with(b"endobj")
                                            && r.get(6).is_none_or(|b| {
                                                is_pdf_ws(*b) || is_pdf_delimiter(*b)
                                            })
                                    })
                                {
                                    Self::push_candidate(&mut relaxed, obj_id, val);
                                }
                            }
                            i = after_obj;
                        } else {
                            i += 1;
                        }
                    }
                    _ => {
                        i += 1;
                    }
                }
                continue;
            }

            if is_pdf_ws(pdf[i]) {
                i += 1;
                continue;
            }
            if pdf[i] == b'%' {
                while i < pdf.len() && !matches!(pdf[i], b'\r' | b'\n') {
                    i += 1;
                }
                continue;
            }
            match pdf[i] {
                b'(' => {
                    paren_depth = 1;
                    i += 1;
                }
                b'<' if pdf.get(i + 1) == Some(&b'<') => {
                    dict_depth += 1;
                    i += 2;
                }
                b'<' => {
                    if let Some(after) = skip_pdf_hex_string(pdf, i) {
                        i = after;
                    } else {
                        i += 1;
                    }
                }
                b'>' if pdf.get(i + 1) == Some(&b'>') => {
                    dict_depth = dict_depth.saturating_sub(1);
                    i += 2;
                }
                b's' if dict_depth == 0 => {
                    if let Some(data_start) = stream_data_start(pdf, i) {
                        let Some(first_es) = find_endstream(pdf, data_start) else {
                            break;
                        };
                        let mut es_pos = first_es;
                        if !no_endobj_remaining {
                            let mut search_from = first_es;
                            let mut found_anchored = None;
                            while let Some(cand) = find_endstream(pdf, search_from) {
                                let after_es = cand + b"endstream".len();
                                let next_tok = skip_pdf_ws_and_comments(pdf, after_es);
                                if pdf.get(next_tok..).is_some_and(|r| {
                                    r.starts_with(b"endobj")
                                        && r.get(6)
                                            .is_none_or(|b| is_pdf_ws(*b) || is_pdf_delimiter(*b))
                                }) {
                                    found_anchored = Some(cand);
                                    break;
                                }
                                search_from = cand + 1;
                            }
                            if let Some(anchored) = found_anchored {
                                es_pos = anchored;
                            } else {
                                no_endobj_remaining = true;
                            }
                        }
                        i = es_pos + b"endstream".len();
                    } else if pdf[i..].starts_with(b"stream") {
                        i += 6;
                    } else {
                        i += 1;
                    }
                }
                b'0'..=b'9' if dict_depth == 0 => {
                    if let Some((obj_id, after_obj)) = parse_obj_header_with_id_at(pdf, i) {
                        let mut k = skip_pdf_ws_and_comments(pdf, after_obj);
                        if pdf.get(k) == Some(&b'+') {
                            k += 1;
                        }
                        let digit_start = k;
                        let mut val: usize = 0;
                        let mut overflow = false;
                        while k < pdf.len() && pdf[k].is_ascii_digit() {
                            if let Some(next) = val
                                .checked_mul(10)
                                .and_then(|v| v.checked_add(usize::from(pdf[k] - b'0')))
                            {
                                val = next;
                            } else {
                                overflow = true;
                            }
                            k += 1;
                        }
                        if k > digit_start && !overflow {
                            let after_ws = skip_pdf_ws_and_comments(pdf, k);
                            if after_ws > k
                                && pdf.get(after_ws..).is_some_and(|r| {
                                    r.starts_with(b"endobj")
                                        && r.get(6)
                                            .is_none_or(|b| is_pdf_ws(*b) || is_pdf_delimiter(*b))
                                })
                            {
                                Self::push_candidate(&mut strict, obj_id, val);
                                i = after_ws + 6;
                                continue;
                            }
                        }
                        i = after_obj;
                    } else {
                        i += 1;
                    }
                }
                _ => {
                    i += 1;
                }
            }
        }

        Self { strict, relaxed }
    }

    fn candidates(&self, id: PdfObjectId) -> Vec<usize> {
        let mut out = Vec::new();
        if let Some(vals) = self.strict.get(&id) {
            for &v in vals.iter().rev() {
                if !out.contains(&v) {
                    out.push(v);
                }
            }
        }
        if let Some(vals) = self.relaxed.get(&id) {
            for &v in vals.iter().rev() {
                if !out.contains(&v) {
                    out.push(v);
                }
            }
        }
        out
    }
}

struct StreamBounds {
    data_end: usize,
    stream_end: usize,
    from_length: bool,
}

fn resolve_stream_bounds(
    pdf: &[u8],
    data_start: usize,
    dict: &PdfDictionary,
    indirect_lengths: &mut Option<IndirectLengthIndex>,
    unterminated: &mut bool,
    no_endobj_remaining: &mut bool,
) -> Option<StreamBounds> {
    if let Ok(len_obj) = dict.get(b"Length") {
        if let Ok(len) = len_obj.as_i64() {
            if let Ok(len_usize) = usize::try_from(len) {
                if let Some((data_end, stream_end)) =
                    match_endstream_at_length(pdf, data_start, len_usize)
                {
                    return Some(StreamBounds {
                        data_end,
                        stream_end,
                        from_length: true,
                    });
                }
            }
        } else if let Ok(obj_id) = len_obj.as_reference() {
            let index = indirect_lengths.get_or_insert_with(|| IndirectLengthIndex::build(pdf));
            for cand_len in index.candidates(obj_id) {
                if let Some((data_end, stream_end)) =
                    match_endstream_at_length(pdf, data_start, cand_len)
                {
                    return Some(StreamBounds {
                        data_end,
                        stream_end,
                        from_length: true,
                    });
                }
            }
        }
    }

    if *unterminated {
        return None;
    }

    let Some(first_es_pos) = find_endstream(pdf, data_start) else {
        *unterminated = true;
        return None;
    };

    let mut es_pos = first_es_pos;
    if !*no_endobj_remaining {
        let mut search_from = first_es_pos;
        let mut found_anchored = None;
        while let Some(cand) = find_endstream(pdf, search_from) {
            let after_es = cand + b"endstream".len();
            let next_tok = skip_pdf_ws_and_comments(pdf, after_es);
            if pdf.get(next_tok..).is_some_and(|r| {
                r.starts_with(b"endobj")
                    && r.get(6)
                        .is_none_or(|b| is_pdf_ws(*b) || is_pdf_delimiter(*b))
            }) {
                found_anchored = Some(cand);
                break;
            }
            search_from = cand + 1;
        }
        if let Some(anchored) = found_anchored {
            es_pos = anchored;
        } else {
            *no_endobj_remaining = true;
        }
    }

    let data_end = trim_stream_eol(pdf, data_start, es_pos);
    Some(StreamBounds {
        data_end,
        stream_end: es_pos + b"endstream".len(),
        from_length: false,
    })
}

/// Return `true` if `pdf[..pos]` immediately ends with a dictionary close `>>` (ignoring
/// intervening PDF whitespace and `%...` comments), bounded to a small backward window.
fn preceded_by_dict_close(pdf: &[u8], pos: usize) -> bool {
    const MAX_BACKSCAN: usize = 4096;
    let floor = pos.saturating_sub(MAX_BACKSCAN);
    let mut i = pos;
    loop {
        let mut crossed_eol = false;
        while i > floor && is_pdf_ws(pdf[i - 1]) {
            if matches!(pdf[i - 1], b'\r' | b'\n') {
                crossed_eol = true;
            }
            i -= 1;
        }
        if i >= 2 && &pdf[i - 2..i] == b">>" {
            return true;
        }
        if i == floor {
            return floor > 0;
        }
        if !crossed_eol {
            return false;
        }
        let line_end = i;
        let mut line_start = line_end;
        while line_start > floor && !matches!(pdf[line_start - 1], b'\r' | b'\n') {
            line_start -= 1;
        }
        let line = &pdf[line_start..line_end];
        if let Some(first_pct) = line.iter().position(|&b| b == b'%') {
            if line[..first_pct].iter().all(|&b| is_pdf_ws(b)) {
                i = line_start;
                continue;
            }
            let mut search = line.len();
            while let Some(pct) = line[..search].iter().rposition(|&b| b == b'%') {
                let mut k = pct;
                while k > 0 && is_pdf_ws(line[k - 1]) {
                    k -= 1;
                }
                if k >= 2 && &line[k - 2..k] == b">>" {
                    return true;
                }
                search = pct;
            }
            return false;
        }
        if line_start == floor && floor > 0 {
            return true;
        }
        return false;
    }
}

#[derive(Debug, Default)]
struct RawPdfAuditSummary {
    decompressed_bytes: usize,
    has_encrypt: bool,
    xref_type2_containers: usize,
    objstm_dict_count: usize,
    total_stream_count: usize,
    xref_w_unparsed: bool,
    has_indirect_length: bool,
}

#[cfg(test)]
fn audit_xref_streams_before_load(
    raw_bytes: &[u8],
    source_ref: &str,
    max_decompress_bytes: usize,
) -> Result<usize, ConnectorError> {
    audit_raw_pdf_streams_bounded_detailed(raw_bytes, source_ref, max_decompress_bytes, true)
        .map(|s| s.decompressed_bytes)
}

fn audit_raw_pdf_streams_bounded(
    raw_bytes: &[u8],
    source_ref: &str,
    max_decompress_bytes: usize,
    xref_only: bool,
) -> Result<usize, ConnectorError> {
    audit_raw_pdf_streams_bounded_detailed(raw_bytes, source_ref, max_decompress_bytes, xref_only)
        .map(|s| s.decompressed_bytes)
}

fn audit_raw_pdf_streams_bounded_detailed(
    raw_bytes: &[u8],
    source_ref: &str,
    max_decompress_bytes: usize,
    xref_only: bool,
) -> Result<RawPdfAuditSummary, ConnectorError> {
    const MAX_RECENT_OBJ_DICTS: usize = 16;
    const MAX_ENDSTREAM_PROBES_PER_STREAM: usize = 8;
    const MAX_ENDSTREAM_PROBES_TOTAL: usize = 32;

    let pdf_start = raw_bytes
        .windows(5)
        .position(|w| w == b"%PDF-")
        .unwrap_or(0);
    let pdf = &raw_bytes[pdf_start..];
    if xref_only {
        if !pdf.windows(4).any(|w| w == b"XRef")
            && !pdf.windows(7).any(|w| w == b"Encrypt")
            && !pdf.windows(6).any(|w| w == b"ObjStm")
            && !pdf.contains(&b'#')
        {
            return Ok(RawPdfAuditSummary::default());
        }
    } else if !pdf.windows(6).any(|w| w == b"stream") {
        return Ok(RawPdfAuditSummary::default());
    }
    let stream_kind_label = if xref_only { "XRef streams" } else { "streams" };

    let mut remaining = max_decompress_bytes;
    let mut indirect_lengths: Option<IndirectLengthIndex> = None;
    let mut unterminated = false;
    let mut no_endobj_remaining = false;
    let mut total_probes_used = 0usize;
    let mut has_encrypt = false;
    let mut xref_type2_containers: HashSet<u64> = HashSet::new();
    let mut objstm_dict_count = 0usize;
    let mut total_stream_count = 0usize;
    let mut xref_w_unparsed = false;
    let mut has_indirect_length = false;

    let mut pos = 0usize;
    let mut dict_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut escaped = false;
    let mut cur_dict_start: Option<usize> = None;
    let mut cur_dict_has_obj = false;
    let mut last_obj_end: Option<usize> = None;
    let mut last_stream_dict: Option<(usize, usize)> = None;
    let mut pending_obj_ws = false;
    let mut pending_obj_comment = false;
    let mut recent_obj_dicts: VecDeque<RecentObjDict> = VecDeque::new();

    let push_recent_obj_dict = |recent: &mut VecDeque<RecentObjDict>, pdf: &[u8], start: usize| {
        if recent.len() >= MAX_RECENT_OBJ_DICTS {
            for entry in recent.iter_mut() {
                let _ = entry.advance_to(pdf, start);
            }
            recent.retain(|e| !e.dead);
        }
        if recent.len() >= MAX_RECENT_OBJ_DICTS {
            // Retain both oldest active entries (protecting a real stream dict whose literal
            // string contains many fake `N G obj <<` substrings) and newest entries (protecting
            // a real stream dict following many fake unclosed object headers).
            recent.remove(MAX_RECENT_OBJ_DICTS / 2);
        }
        recent.push_back(RecentObjDict::new(start));
    };

    while pos < pdf.len() {
        // Detect `/Encrypt` (including `#XX`-escaped names) regardless of `paren_depth` or
        // `dict_depth`, so a stray unbalanced `(` before a hybrid/incremental `trailer << /Encrypt >>`
        // cannot disable encrypted `/ObjStm` scaling.
        if pdf[pos] == b'/' && !has_encrypt && pdf_name_at_matches(&pdf[pos + 1..], b"Encrypt") {
            has_encrypt = true;
        }
        if paren_depth > 0 {
            if escaped {
                escaped = false;
                pos += 1;
                continue;
            }
            match pdf[pos] {
                b'\\' => {
                    escaped = true;
                    pending_obj_ws = false;
                    pending_obj_comment = false;
                    pos += 1;
                    continue;
                }
                b'(' => {
                    paren_depth += 1;
                    pending_obj_ws = false;
                    pending_obj_comment = false;
                    pos += 1;
                    continue;
                }
                b')' => {
                    paren_depth -= 1;
                    pending_obj_ws = false;
                    pending_obj_comment = false;
                    pos += 1;
                    continue;
                }
                _ => {}
            }
            if pending_obj_comment {
                if matches!(pdf[pos], b'\r' | b'\n') {
                    pending_obj_comment = false;
                }
                pos += 1;
                continue;
            }
            if pending_obj_ws {
                if is_pdf_ws(pdf[pos]) {
                    pos += 1;
                    continue;
                }
                if pdf[pos] == b'%' {
                    pending_obj_comment = true;
                    pos += 1;
                    continue;
                }
                if pdf[pos..].starts_with(b"<<") {
                    push_recent_obj_dict(&mut recent_obj_dicts, pdf, pos);
                    pending_obj_ws = false;
                    pos += 2;
                    continue;
                }
                pending_obj_ws = false;
            }
        } else if dict_depth > 0 {
            if is_pdf_ws(pdf[pos]) {
                pos += 1;
                continue;
            }
            if pdf[pos] == b'%' {
                while pos < pdf.len() && !matches!(pdf[pos], b'\r' | b'\n') {
                    pos += 1;
                }
                continue;
            }
            match pdf[pos] {
                b'(' => {
                    paren_depth = 1;
                    pending_obj_ws = false;
                    pending_obj_comment = false;
                    pos += 1;
                    continue;
                }
                b'<' if pdf.get(pos + 1) == Some(&b'<') => {
                    if pending_obj_ws {
                        push_recent_obj_dict(&mut recent_obj_dicts, pdf, pos);
                        pending_obj_ws = false;
                    }
                    dict_depth += 1;
                    pos += 2;
                    continue;
                }
                b'<' => {
                    pending_obj_ws = false;
                    if let Some(after) = skip_pdf_hex_string(pdf, pos) {
                        pos = after;
                    } else {
                        pos += 1;
                    }
                    continue;
                }
                b'>' if pdf.get(pos + 1) == Some(&b'>') => {
                    pending_obj_ws = false;
                    dict_depth -= 1;
                    pos += 2;
                    if dict_depth == 0 {
                        if let Some(d_start) = cur_dict_start.take() {
                            last_stream_dict = cur_dict_has_obj.then_some((d_start, pos));
                        }
                        cur_dict_has_obj = false;
                        last_obj_end = None;
                    }
                    continue;
                }
                _ => {
                    pending_obj_ws = false;
                }
            }
        } else {
            // Top-level: dict_depth == 0 && paren_depth == 0
            if is_pdf_ws(pdf[pos]) {
                pos += 1;
                continue;
            }
            if pdf[pos] == b'%' {
                while pos < pdf.len() && !matches!(pdf[pos], b'\r' | b'\n') {
                    pos += 1;
                }
                continue;
            }
            match pdf[pos] {
                b'(' => {
                    paren_depth = 1;
                    last_obj_end = None;
                    last_stream_dict = None;
                    pending_obj_ws = false;
                    pending_obj_comment = false;
                    pos += 1;
                    continue;
                }
                b'<' if pdf.get(pos + 1) == Some(&b'<') => {
                    cur_dict_has_obj = last_obj_end.is_some();
                    cur_dict_start = Some(pos);
                    last_obj_end = None;
                    last_stream_dict = None;
                    pending_obj_ws = false;
                    dict_depth = 1;
                    pos += 2;
                    continue;
                }
                b'<' => {
                    last_obj_end = None;
                    last_stream_dict = None;
                    pending_obj_ws = false;
                    if let Some(after) = skip_pdf_hex_string(pdf, pos) {
                        pos = after;
                    } else {
                        pos += 1;
                    }
                    continue;
                }
                b'>' if pdf.get(pos + 1) == Some(&b'>') => {
                    last_obj_end = None;
                    last_stream_dict = None;
                    pending_obj_ws = false;
                    pos += 2;
                    continue;
                }
                _ => {}
            }
        }

        // Check for `stream` keyword candidate (either top-level or poisoned fallback).
        if pdf[pos] == b's' {
            if let Some(data_start) = stream_data_start(pdf, pos) {
                let parsed_dict = {
                    let primary = if dict_depth == 0 && paren_depth == 0 {
                        last_stream_dict
                            .take()
                            .and_then(|(ds, de)| parse_pdf_dict_from_slice(&pdf[ds..de]))
                    } else {
                        None
                    };
                    if primary.is_some() {
                        primary
                    } else {
                        let mut found = None;
                        for entry in recent_obj_dicts.iter_mut().rev() {
                            if entry.advance_to(pdf, pos) {
                                if let Some(d_end) = entry.d_end {
                                    if let Some(dict) =
                                        parse_pdf_dict_from_slice(&pdf[entry.d_start..d_end])
                                    {
                                        found = Some(dict);
                                        break;
                                    }
                                }
                            }
                        }
                        recent_obj_dicts.retain(|e| !e.dead);
                        found
                    }
                };

                if let Some(dict) = parsed_dict {
                    let Some(bounds) = resolve_stream_bounds(
                        pdf,
                        data_start,
                        &dict,
                        &mut indirect_lengths,
                        &mut unterminated,
                        &mut no_endobj_remaining,
                    ) else {
                        if !xref_only && dict.get(b"Filter").is_ok() {
                            return Err(ConnectorError::PdfLimitExceeded(format!(
                                "PDF document {source_ref} contains unterminated filtered stream; refusing unbounded pdftotext decompression."
                            )));
                        }
                        if xref_only {
                            total_stream_count = total_stream_count.saturating_add(1);
                            xref_w_unparsed = true;
                            has_indirect_length = true;
                        }
                        if unterminated {
                            break;
                        }
                        pos += 6;
                        continue;
                    };

                    total_stream_count = total_stream_count.saturating_add(1);
                    if dict.has(b"Encrypt") {
                        has_encrypt = true;
                    }
                    if dict.get(b"Length").is_ok_and(|o| o.as_reference().is_ok()) {
                        has_indirect_length = true;
                    }
                    if dict.has_type(b"ObjStm") || (dict.has(b"First") && dict.has(b"N")) {
                        objstm_dict_count = objstm_dict_count.saturating_add(1);
                    }

                    let mut stream_end = bounds.stream_end;
                    let is_xref_stream = dict.has_type(b"XRef");
                    let has_filter = dict.get(b"Filter").is_ok();
                    // In malformed-xref fallback (`!xref_only`), DO NOT skip `/Subtype /Image`
                    // streams because Poppler repairs malformed xrefs and may execute page
                    // `/Contents` spoofed with `/Subtype /Image`.
                    let should_audit_stream = if xref_only {
                        is_xref_stream && has_filter
                    } else {
                        has_filter
                    };

                    if xref_only && is_xref_stream && !has_filter {
                        let initial_slice = &pdf[data_start..bounds.data_end];
                        if !collect_xref_type2_containers(
                            &dict,
                            initial_slice,
                            &mut xref_type2_containers,
                        ) {
                            xref_w_unparsed = true;
                        }
                    }

                    if should_audit_stream {
                        let (norm_dict, norm_filters) =
                            resolve_and_normalize_stream_dict(&dict, None).map_err(|reason| {
                                ConnectorError::PdfLimitExceeded(format!(
                                    "PDF document {source_ref} {stream_kind_label} contains unresolvable or invalid filter ({reason}); refusing unbounded decompression."
                                ))
                            })?;
                        if !norm_filters.is_empty() {
                            let should_probe = !bounds.from_length
                                || dict.get(b"Length").is_ok_and(|o| o.as_reference().is_ok());
                            let check_flate_eof = should_probe && is_flate_only_filter(&norm_dict);
                            let initial_slice = &pdf[data_start..bounds.data_end];
                            let stream = PdfStream::new(norm_dict.clone(), initial_slice.to_vec());
                            let mut initial_decoded: Option<Vec<u8>> = None;
                            let mut resolved_decoded: Option<Vec<u8>> = None;
                            let mut needs_probe = false;
                            let mut initial_err: Option<PdfError> = None;

                            match stream.decompressed_content_with_limit(remaining) {
                                Ok(decoded) => {
                                    if decoded.len() > remaining {
                                        return Err(ConnectorError::PdfLimitExceeded(format!(
                                            "PDF document {source_ref} {stream_kind_label} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                                        )));
                                    }
                                    if check_flate_eof {
                                        match flate_bytes_reach_clean_eof(initial_slice, remaining)
                                        {
                                            Ok(true) => {
                                                remaining = remaining.saturating_sub(decoded.len());
                                                resolved_decoded = Some(decoded);
                                            }
                                            Ok(false) => {
                                                initial_decoded = Some(decoded);
                                                needs_probe = true;
                                            }
                                            Err(PdfDecompressError::MemoryLimitExceeded {
                                                ..
                                            }) => {
                                                return Err(ConnectorError::PdfLimitExceeded(
                                                    format!(
                                                        "PDF document {source_ref} {stream_kind_label} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                                                    ),
                                                ));
                                            }
                                            Err(_) => {
                                                initial_decoded = Some(decoded);
                                                needs_probe = true;
                                            }
                                        }
                                    } else {
                                        remaining = remaining.saturating_sub(decoded.len());
                                        resolved_decoded = Some(decoded);
                                    }
                                }
                                Err(PdfError::Decompress(
                                    PdfDecompressError::MemoryLimitExceeded { .. }
                                    | PdfDecompressError::TooManyFilters { .. },
                                )) => {
                                    return Err(ConnectorError::PdfLimitExceeded(format!(
                                        "PDF document {source_ref} {stream_kind_label} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                                    )));
                                }
                                Err(err) => {
                                    initial_err = Some(err);
                                    needs_probe = should_probe;
                                }
                            }

                            if needs_probe {
                                // Probe subsequent `endstream` candidates when indirect /Length
                                // could not be resolved cleanly (or lopdf swallowed a truncation
                                // error at a spoofed stored-block `\nendstream\nendobj\n`).
                                let mut probe_from = stream_end;
                                let mut probes_for_stream = 0usize;
                                let mut probe_resolved = false;
                                while probes_for_stream < MAX_ENDSTREAM_PROBES_PER_STREAM
                                    && total_probes_used < MAX_ENDSTREAM_PROBES_TOTAL
                                {
                                    let Some(next_es) = find_endstream(pdf, probe_from) else {
                                        break;
                                    };
                                    probes_for_stream += 1;
                                    total_probes_used += 1;
                                    let cand_data_end = trim_stream_eol(pdf, data_start, next_es);
                                    let cand_slice = &pdf[data_start..cand_data_end];
                                    let cand_stream =
                                        PdfStream::new(norm_dict.clone(), cand_slice.to_vec());
                                    match cand_stream.decompressed_content_with_limit(remaining) {
                                        Ok(decoded) => {
                                            if decoded.len() > remaining {
                                                return Err(ConnectorError::PdfLimitExceeded(
                                                    format!(
                                                        "PDF document {source_ref} {stream_kind_label} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                                                    ),
                                                ));
                                            }
                                            let complete = if check_flate_eof {
                                                match flate_bytes_reach_clean_eof(
                                                    cand_slice, remaining,
                                                ) {
                                                    Ok(v) => v,
                                                    Err(
                                                        PdfDecompressError::MemoryLimitExceeded {
                                                            ..
                                                        },
                                                    ) => {
                                                        return Err(
                                                            ConnectorError::PdfLimitExceeded(
                                                                format!(
                                                                    "PDF document {source_ref} {stream_kind_label} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                                                                ),
                                                            ),
                                                        );
                                                    }
                                                    Err(_) => false,
                                                }
                                            } else {
                                                true
                                            };
                                            if complete {
                                                remaining = remaining.saturating_sub(decoded.len());
                                                stream_end = next_es + b"endstream".len();
                                                resolved_decoded = Some(decoded);
                                                probe_resolved = true;
                                                break;
                                            }
                                            probe_from = next_es + b"endstream".len();
                                        }
                                        Err(PdfError::Decompress(
                                            PdfDecompressError::MemoryLimitExceeded { .. }
                                            | PdfDecompressError::TooManyFilters { .. },
                                        )) => {
                                            return Err(ConnectorError::PdfLimitExceeded(format!(
                                                "PDF document {source_ref} {stream_kind_label} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                                            )));
                                        }
                                        Err(_) => {
                                            probe_from = next_es + b"endstream".len();
                                        }
                                    }
                                }
                                if !probe_resolved {
                                    if let Some(decoded) = initial_decoded.take() {
                                        remaining = remaining.saturating_sub(decoded.len());
                                        resolved_decoded = Some(decoded);
                                    }
                                }
                            }

                            if let Some(decoded) = resolved_decoded {
                                if xref_only
                                    && is_xref_stream
                                    && !collect_xref_type2_containers(
                                        &dict,
                                        &decoded,
                                        &mut xref_type2_containers,
                                    )
                                {
                                    xref_w_unparsed = true;
                                }
                            } else if !xref_only {
                                // Fail closed in malformed-xref `pdftotext` pre-audit: refuse to
                                // hand an undecodable compressed stream to Poppler as 0 bytes.
                                let err_detail = initial_err
                                    .map(|e| e.to_string())
                                    .unwrap_or_else(|| "stream decompression failed".to_string());
                                return Err(ConnectorError::PdfLimitExceeded(format!(
                                    "PDF document {source_ref} {stream_kind_label} failed bounded decompression audit ({err_detail}); refusing pdftotext."
                                )));
                            } else if matches!(initial_err, Some(PdfError::Unimplemented(_))) {
                                return Err(ConnectorError::PdfLimitExceeded(format!(
                                    "PDF document {source_ref} {stream_kind_label} uses unsupported compression filter; refusing unbounded load."
                                )));
                            } else {
                                xref_w_unparsed = true;
                            }
                        } else if xref_only
                            && is_xref_stream
                            && !collect_xref_type2_containers(
                                &dict,
                                &pdf[data_start..bounds.data_end],
                                &mut xref_type2_containers,
                            )
                        {
                            xref_w_unparsed = true;
                        }
                    }

                    pos = stream_end;
                    dict_depth = 0;
                    paren_depth = 0;
                    escaped = false;
                    cur_dict_start = None;
                    cur_dict_has_obj = false;
                    last_obj_end = None;
                    last_stream_dict = None;
                    pending_obj_ws = false;
                    pending_obj_comment = false;
                    recent_obj_dicts.clear();
                    continue;
                }
                let suspicious_unparsed =
                    (dict_depth == 0 && paren_depth == 0) || preceded_by_dict_close(pdf, pos);
                if suspicious_unparsed {
                    if !xref_only {
                        return Err(ConnectorError::PdfLimitExceeded(format!(
                            "PDF document {source_ref} contains stream with unparseable dictionary; refusing unbounded pdftotext decompression."
                        )));
                    }
                    total_stream_count = total_stream_count.saturating_add(1);
                    xref_w_unparsed = true;
                    has_indirect_length = true;
                }
                if dict_depth == 0 && paren_depth == 0 {
                    last_obj_end = None;
                    last_stream_dict = None;
                }
                pos += 6;
                continue;
            } else if pdf[pos..].starts_with(b"stream") {
                if dict_depth == 0 && paren_depth == 0 {
                    last_obj_end = None;
                    last_stream_dict = None;
                }
                pos += 6;
                continue;
            }
        }

        // Check for `N G obj` object header.
        if pdf[pos].is_ascii_digit() {
            if let Some((_, after_obj)) = parse_obj_header_with_id_at(pdf, pos) {
                if dict_depth == 0 && paren_depth == 0 {
                    last_obj_end = Some(after_obj);
                    last_stream_dict = None;
                } else {
                    pending_obj_ws = true;
                    pending_obj_comment = false;
                }
                pos = after_obj;
                continue;
            }
        }

        if dict_depth == 0 && paren_depth == 0 {
            last_obj_end = None;
            last_stream_dict = None;
        }
        pos += 1;
    }

    Ok(RawPdfAuditSummary {
        decompressed_bytes: max_decompress_bytes.saturating_sub(remaining),
        has_encrypt,
        xref_type2_containers: xref_type2_containers.len(),
        objstm_dict_count,
        total_stream_count,
        xref_w_unparsed,
        has_indirect_length,
    })
}

fn pdf_page_tree_loaded(doc: &PdfDocument) -> bool {
    doc.catalog()
        .and_then(|catalog| catalog.get(b"Pages"))
        .and_then(PdfObject::as_reference)
        .and_then(|root| doc.get_dictionary(root))
        .and_then(|root| root.get_deref(b"Kids", doc))
        .and_then(PdfObject::as_array)
        .is_ok()
}

fn unpack_deferred_objstms(
    doc: &mut PdfDocument,
    source_ref: &str,
    max_decompress_bytes: usize,
    remaining: &mut usize,
) -> Result<(), ConnectorError> {
    if doc.encryption_state.is_some() {
        let mut container_ids = BTreeMap::new();
        for entry in doc.reference_table.entries.values() {
            if let PdfXrefEntry::Compressed { container, .. } = entry {
                container_ids.insert(*container, ());
            }
        }
        for container_id in container_ids.into_keys() {
            if let Some(PdfObject::Stream(stream)) = doc.objects.get(&(container_id, 0)) {
                if stream.is_compressed() {
                    let (norm_dict, norm_filters) =
                        resolve_and_normalize_stream_dict(&stream.dict, Some(doc)).map_err(
                            |reason| {
                                ConnectorError::PdfLimitExceeded(format!(
                                    "PDF document {source_ref} encrypted object stream has unresolvable filter ({reason})."
                                ))
                            },
                        )?;
                    let decoded_len = if norm_filters.is_empty() {
                        stream.content.len()
                    } else {
                        let norm_stream = PdfStream::new(norm_dict, stream.content.clone());
                        norm_stream
                            .get_plain_content_with_limit(*remaining)
                            .map_err(|e| match e {
                                PdfError::Decompress(
                                    PdfDecompressError::MemoryLimitExceeded { .. }
                                    | PdfDecompressError::TooManyFilters { .. },
                                ) => ConnectorError::PdfLimitExceeded(format!(
                                    "PDF document {source_ref} object streams exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                                )),
                                other => ConnectorError::Parse(format!(
                                    "Failed decoding PDF object stream in {source_ref}: {other}"
                                )),
                            })?
                            .len()
                    };
                    if decoded_len > *remaining {
                        return Err(ConnectorError::PdfLimitExceeded(format!(
                            "PDF document {source_ref} object streams exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                        )));
                    }
                    *remaining = remaining.saturating_sub(decoded_len);
                }
            }
        }
        return Ok(());
    }

    let objstm_ids: Vec<PdfObjectId> = doc
        .objects
        .iter()
        .filter_map(|(&id, obj)| match obj {
            PdfObject::Stream(st) if st.dict.has_type(AW_DEFERRED_OBJSTM_TYPE) => Some(id),
            _ => None,
        })
        .collect();

    let mut audited_containers: HashSet<u32> = HashSet::new();
    let mut unpacked_entries: Vec<(PdfObjectId, PdfObject)> = Vec::new();
    for objstm_id in objstm_ids {
        audited_containers.insert(objstm_id.0);
        let Some(PdfObject::Stream(stream)) = doc.objects.get_mut(&objstm_id) else {
            continue;
        };
        stream.dict.set("Type", "ObjStm");

        if stream.is_compressed() {
            match stream.decompress_with_limit(*remaining) {
                Ok(()) => {}
                Err(PdfError::Decompress(
                    PdfDecompressError::MemoryLimitExceeded { .. }
                    | PdfDecompressError::TooManyFilters { .. },
                )) => {
                    return Err(ConnectorError::PdfLimitExceeded(format!(
                        "PDF document {source_ref} object streams exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                    )));
                }
                Err(err) => {
                    tracing::warn!(
                        source = source_ref,
                        obj_id = ?objstm_id,
                        error = %err,
                        "Skipping malformed object stream during bounded PDF load"
                    );
                    continue;
                }
            }
            let decompressed_len = stream.content.len();
            if decompressed_len > *remaining {
                return Err(ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {source_ref} object streams exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                )));
            }
            *remaining = remaining.saturating_sub(decompressed_len);
        } else if stream.content.len() > max_decompress_bytes {
            return Err(ConnectorError::PdfLimitExceeded(format!(
                "PDF document {source_ref} object stream exceeded cap of {max_decompress_bytes} bytes."
            )));
        }

        let obj_stream = match PdfObjectStream::new(stream) {
            Ok(os) => os,
            Err(err) => {
                tracing::warn!(
                    source = source_ref,
                    obj_id = ?objstm_id,
                    error = %err,
                    "Skipping invalid object stream during bounded PDF load"
                );
                continue;
            }
        };
        let container_id = objstm_id.0;
        for (member_id, member_obj) in obj_stream.objects {
            let keep = match doc.reference_table.get(member_id.0) {
                Some(PdfXrefEntry::Compressed { container, .. }) => *container == container_id,
                None => true,
                Some(
                    PdfXrefEntry::Normal { .. } | PdfXrefEntry::Free | PdfXrefEntry::UnusableFree,
                ) => false,
            };
            if keep {
                unpacked_entries.push((member_id, member_obj));
            }
        }
    }

    // Also audit any Type-2 compressed XRef container stream that omitted `/Type /ObjStm`
    // (so `defer_objstm_filter` did not rename it, yet `lopdf`'s `object_stream` may have
    // attempted to decode it during indirect `/Length` resolution).
    let mut untyped_containers: BTreeMap<u32, ()> = BTreeMap::new();
    for entry in doc.reference_table.entries.values() {
        if let PdfXrefEntry::Compressed { container, .. } = entry {
            if !audited_containers.contains(container) {
                untyped_containers.insert(*container, ());
            }
        }
    }
    for container_id in untyped_containers.into_keys() {
        let Some(PdfObject::Stream(stream)) = doc.objects.get(&(container_id, 0)) else {
            continue;
        };
        if stream.is_compressed() {
            let (norm_dict, norm_filters) =
                resolve_and_normalize_stream_dict(&stream.dict, Some(doc)).map_err(|reason| {
                    ConnectorError::PdfLimitExceeded(format!(
                        "PDF document {source_ref} object stream container has unresolvable filter ({reason})."
                    ))
                })?;
            let decoded_len = if norm_filters.is_empty() {
                stream.content.len()
            } else {
                let norm_stream = PdfStream::new(norm_dict, stream.content.clone());
                match norm_stream.get_plain_content_with_limit(*remaining) {
                    Ok(plain) => plain.len(),
                    Err(PdfError::Decompress(
                        PdfDecompressError::MemoryLimitExceeded { .. }
                        | PdfDecompressError::TooManyFilters { .. },
                    )) => {
                        return Err(ConnectorError::PdfLimitExceeded(format!(
                            "PDF document {source_ref} object streams exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                        )));
                    }
                    Err(err) => {
                        tracing::warn!(
                            source = source_ref,
                            obj_id = ?(container_id, 0),
                            error = %err,
                            "Skipping malformed untyped object stream container during bounded PDF load"
                        );
                        continue;
                    }
                }
            };
            if decoded_len > *remaining {
                return Err(ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {source_ref} object streams exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                )));
            }
            *remaining = remaining.saturating_sub(decoded_len);
        } else if stream.content.len() > max_decompress_bytes {
            return Err(ConnectorError::PdfLimitExceeded(format!(
                "PDF document {source_ref} object stream exceeded cap of {max_decompress_bytes} bytes."
            )));
        }
    }

    for (id, obj) in unpacked_entries {
        doc.objects.entry(id).or_insert(obj);
    }
    if let Some(&max_loaded_id) = doc.objects.keys().next_back() {
        doc.max_id = doc.max_id.max(max_loaded_id.0);
    }
    Ok(())
}

pub(crate) fn load_pdf_document_bounded(
    raw_bytes: &[u8],
    source_ref: &str,
    max_decompress_bytes: usize,
) -> Result<(PdfDocument, usize), ConnectorError> {
    let audit =
        audit_raw_pdf_streams_bounded_detailed(raw_bytes, source_ref, max_decompress_bytes, true)?;
    let mut remaining = max_decompress_bytes.saturating_sub(audit.decompressed_bytes);

    // `lopdf::Reader::load_encrypted_document` ignores `defer_objstm_filter` and eagerly unpacks
    // every compressed `/ObjStm` container up to `max_decompressed_size` *per stream*.
    // On unencrypted PDFs, `lopdf::parser::stream` ALSO bypasses `defer_objstm_filter` whenever
    // any stream uses an indirect `/Length <id> 0 R` resolving a Type-2 compressed xref entry
    // (`reader.get_object` -> `object_stream` -> `ObjectStream::new_with_limit`). Pre-scale the
    // per-stream limit by the upper bound on compressed containers so cumulative RAM spent inside
    // `load_mem_with_options` can never exceed `remaining`.
    let eager_objstm_upper =
        if audit.has_encrypt || audit.has_indirect_length || audit.xref_w_unparsed {
            let base = audit.xref_type2_containers.max(audit.objstm_dict_count);
            if audit.xref_w_unparsed {
                base.max(audit.total_stream_count)
            } else {
                base
            }
        } else {
            0
        };
    let load_max_decompressed_size = if eager_objstm_upper > 0 {
        if eager_objstm_upper > MAX_ENCRYPTED_PDF_OBJSTMS {
            return Err(ConnectorError::PdfLimitExceeded(format!(
                "PDF document {source_ref} references {eager_objstm_upper} compressed object streams, exceeding cap of {MAX_ENCRYPTED_PDF_OBJSTMS}."
            )));
        }
        let scaled = remaining / eager_objstm_upper;
        if scaled == 0 {
            return Err(ConnectorError::PdfLimitExceeded(format!(
                "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
            )));
        }
        scaled
    } else {
        max_decompress_bytes
    };

    let load_opts = PdfLoadOptions {
        filter: Some(defer_objstm_filter),
        max_decompressed_size: Some(load_max_decompressed_size),
        ..Default::default()
    };
    let mut doc =
        PdfDocument::load_mem_with_options(raw_bytes, load_opts).map_err(|e| match e {
            PdfError::Decompress(PdfDecompressError::MemoryLimitExceeded { limit }) => {
                ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {source_ref} stream exceeded decompression cap of {limit} bytes."
                ))
            }
            other => ConnectorError::Parse(format!("Failed to parse PDF {source_ref}: {other}")),
        })?;

    unpack_deferred_objstms(&mut doc, source_ref, max_decompress_bytes, &mut remaining)?;

    if doc.xref_recovery != Some(PdfXrefRecovery::Reconstructed)
        && doc.encryption_state.is_none()
        && !doc.trailer.has(b"Encrypt")
        && !pdf_page_tree_loaded(&doc)
    {
        let rebuild_opts = PdfLoadOptions {
            filter: Some(defer_objstm_filter),
            max_decompressed_size: Some(remaining),
            force_reconstruct: true,
            ..Default::default()
        };
        if let Ok(mut rebuilt) = PdfDocument::load_mem_with_options(raw_bytes, rebuild_opts) {
            if rebuilt.xref_recovery == Some(PdfXrefRecovery::Reconstructed) {
                unpack_deferred_objstms(
                    &mut rebuilt,
                    source_ref,
                    max_decompress_bytes,
                    &mut remaining,
                )?;
                if pdf_page_tree_loaded(&rebuilt) {
                    doc = rebuilt;
                }
            }
        }
    }

    Ok((doc, max_decompress_bytes.saturating_sub(remaining)))
}

fn font_tounicode_stream<'a>(
    font: &'a PdfDictionary,
    doc: &'a PdfDocument,
) -> Option<(Option<PdfObjectId>, &'a PdfStream)> {
    if !font.has_type(b"Font") {
        return None;
    }
    let uses_tounicode = match font.get(b"Encoding") {
        Err(_) => true,
        Ok(mut enc_obj) => {
            let mut visited = HashSet::new();
            loop {
                match enc_obj {
                    PdfObject::Name(name) => {
                        break matches!(name.as_slice(), b"Identity-H" | b"Identity-V");
                    }
                    PdfObject::Reference(id) => {
                        if !visited.insert(*id) {
                            break false;
                        }
                        let Ok(next) = doc.get_object(*id) else {
                            break false;
                        };
                        enc_obj = next;
                    }
                    PdfObject::Dictionary(dict) => {
                        let valid_type = matches!(
                            dict.get(b"Type").and_then(PdfObject::as_name),
                            Ok(b"Encoding") | Err(_)
                        );
                        if !valid_type {
                            break false;
                        }
                        break dict
                            .get(b"BaseEncoding")
                            .and_then(PdfObject::as_name)
                            .is_ok_and(|name| matches!(name, b"Identity-H" | b"Identity-V"));
                    }
                    _ => break false,
                }
            }
        }
    };
    if !uses_tounicode {
        return None;
    }
    let tu_obj = font.get(b"ToUnicode").ok()?;
    let (tu_id, resolved) = doc.dereference(tu_obj).ok()?;
    let stream = resolved.as_stream().ok()?;
    Some((tu_id, stream))
}

#[derive(Debug)]
enum PdfTextExtractError {
    Pdf(PdfError),
    LimitExceeded,
}

#[derive(Debug, Clone)]
struct PdfEncodingHint {
    codespace_ranges: Vec<(u32, u32, u8)>,
    max_units_per_code: usize,
    known: bool,
}

impl Default for PdfEncodingHint {
    fn default() -> Self {
        Self {
            codespace_ranges: Vec::new(),
            max_units_per_code: 1,
            known: false,
        }
    }
}

/// Parse `/ToUnicode` CMap bytes in O(N) to extract `begincodespacerange` byte-length boundaries
/// and an upper bound on UTF-16 code units emitted per single source code.
fn parse_tounicode_cmap_hint(cmap_bytes: &[u8]) -> PdfEncodingHint {
    let mut codespace_ranges: Vec<(u32, u32, u8)> = Vec::new();
    let mut max_hex_digits: usize = 0;
    let mut in_codespace = false;
    let mut pending_lo: Option<(u32, u8)> = None;
    let mut i = 0usize;

    while i < cmap_bytes.len() {
        let b = cmap_bytes[i];
        if is_pdf_ws(b) {
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < cmap_bytes.len() && !matches!(cmap_bytes[i], b'\r' | b'\n') {
                i += 1;
            }
            continue;
        }
        if b == b'<' {
            if cmap_bytes.get(i + 1) == Some(&b'<') {
                i += 2;
                continue;
            }
            i += 1;
            let mut hex_digits = 0usize;
            let mut val: u32 = 0;
            while i < cmap_bytes.len() && cmap_bytes[i] != b'>' {
                let hb = cmap_bytes[i];
                if let Some(d) = (hb as char).to_digit(16) {
                    hex_digits += 1;
                    if hex_digits <= 8 {
                        val = (val << 4) | d;
                    }
                }
                i += 1;
            }
            if i < cmap_bytes.len() && cmap_bytes[i] == b'>' {
                i += 1;
            }
            if hex_digits > max_hex_digits {
                max_hex_digits = hex_digits;
            }
            if in_codespace && hex_digits > 0 && hex_digits <= 8 {
                let code_len = hex_digits.div_ceil(2).clamp(1, 4) as u8;
                if let Some((lo, lo_len)) = pending_lo.take() {
                    if lo_len == code_len && lo <= val {
                        codespace_ranges.push((lo, val, code_len));
                    }
                } else {
                    pending_lo = Some((val, code_len));
                }
            }
            continue;
        }
        if b.is_ascii_alphabetic() {
            let start = i;
            while i < cmap_bytes.len() && cmap_bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let kw = &cmap_bytes[start..i];
            if kw == b"begincodespacerange" {
                in_codespace = true;
                pending_lo = None;
            } else if kw == b"endcodespacerange" {
                in_codespace = false;
                pending_lo = None;
            }
            continue;
        }
        i += 1;
    }

    PdfEncodingHint {
        codespace_ranges,
        max_units_per_code: (max_hex_digits / 4).max(1),
        known: true,
    }
}

struct PdfTextBudget {
    max_chars: usize,
    trimmed_chars: usize,
    pending_trailing_ws: usize,
    seen_non_ws: bool,
    total_raw_chars: usize,
    max_raw_chars: usize,
}

impl PdfTextBudget {
    fn new(max_chars: usize, page_content_len: usize) -> Self {
        Self {
            max_chars,
            trimmed_chars: 0,
            pending_trailing_ws: 0,
            seen_non_ws: false,
            total_raw_chars: 0,
            // Allow unamplified trailing/leading whitespace already accounted for in the bounded
            // decompressed page content stream, while blocking ToUnicode whitespace amplification.
            max_raw_chars: max_chars
                .saturating_add(page_content_len)
                .saturating_add(65_536),
        }
    }

    fn remaining_for_chunk(&self) -> usize {
        self.max_chars
            .saturating_sub(self.trimmed_chars)
            .clamp(1, 65_536)
    }

    fn consume_char(&mut self, ch: char) -> Result<(), PdfTextExtractError> {
        self.total_raw_chars = self.total_raw_chars.saturating_add(1);
        if self.total_raw_chars > self.max_raw_chars {
            return Err(PdfTextExtractError::LimitExceeded);
        }
        if !ch.is_whitespace() {
            if self.seen_non_ws {
                self.trimmed_chars = self
                    .trimmed_chars
                    .saturating_add(self.pending_trailing_ws)
                    .saturating_add(1);
                self.pending_trailing_ws = 0;
            } else {
                self.seen_non_ws = true;
                self.trimmed_chars = 1;
            }
            if self.trimmed_chars > self.max_chars {
                return Err(PdfTextExtractError::LimitExceeded);
            }
        } else if self.seen_non_ws {
            self.pending_trailing_ws = self.pending_trailing_ws.saturating_add(1);
        }
        Ok(())
    }

    fn consume_str(&mut self, s: &str) -> Result<(), PdfTextExtractError> {
        for ch in s.chars() {
            self.consume_char(ch)?;
        }
        Ok(())
    }
}

fn write_pdf_bytes_bounded(
    bytes: &[u8],
    encoding: &PdfEncoding<'_>,
    hint: &PdfEncodingHint,
    text: &mut String,
    budget: &mut PdfTextBudget,
) -> Result<(), PdfTextExtractError> {
    const MAX_CHUNK_BYTES: usize = 4_096;
    if bytes.is_empty() {
        return Ok(());
    }

    match encoding {
        PdfEncoding::UnicodeMapEncoding(cmap) => {
            let codes_per_chunk = if hint.known {
                (budget.remaining_for_chunk() / hint.max_units_per_code.max(1)).clamp(1, 2_048)
            } else {
                1
            };
            let mut pos = 0usize;
            while pos < bytes.len() {
                let chunk_start = pos;
                let mut codes_in_chunk = 0usize;
                while pos < bytes.len() && codes_in_chunk < codes_per_chunk {
                    let mut code_len = 0u8;
                    let mut code = 0u32;
                    while pos < bytes.len() && code_len < 4 {
                        code = (code << 8) | u32::from(bytes[pos]);
                        code_len += 1;
                        pos += 1;
                        let matched = if !hint.codespace_ranges.is_empty() {
                            hint.codespace_ranges.iter().any(|&(low, high, len)| {
                                len == code_len
                                    && (0..len).all(|idx| {
                                        let shift = 8 * idx;
                                        let byte = (code >> shift) as u8;
                                        (low >> shift) as u8 <= byte
                                            && byte <= (high >> shift) as u8
                                    })
                            })
                        } else {
                            cmap.get(code, code_len).is_some()
                        };
                        if matched {
                            break;
                        }
                    }
                    codes_in_chunk += 1;
                }
                let before_len = text.len();
                encoding
                    .write_to_string(&bytes[chunk_start..pos], text)
                    .map_err(PdfTextExtractError::Pdf)?;
                budget.consume_str(&text[before_len..])?;
            }
            Ok(())
        }
        PdfEncoding::SimpleEncoding(b"UniGB-UCS2-H")
        | PdfEncoding::SimpleEncoding(b"UniGB-UTF16-H") => {
            let mut pos = 0usize;
            while pos < bytes.len() {
                let mut end = (pos + MAX_CHUNK_BYTES).min(bytes.len());
                // Keep 2-byte UTF-16BE code units aligned.
                if end < bytes.len() && !(end - pos).is_multiple_of(2) {
                    end -= 1;
                }
                // Avoid splitting a UTF-16BE surrogate pair across chunk boundaries.
                if end >= pos + 2 && end + 2 <= bytes.len() && (bytes[end - 2] & 0xFC) == 0xD8 {
                    end += 2;
                }
                if end == pos {
                    end = bytes.len();
                }
                let before_len = text.len();
                encoding
                    .write_to_string(&bytes[pos..end], text)
                    .map_err(PdfTextExtractError::Pdf)?;
                budget.consume_str(&text[before_len..])?;
                pos = end;
            }
            Ok(())
        }
        _ => {
            for chunk in bytes.chunks(MAX_CHUNK_BYTES) {
                let before_len = text.len();
                encoding
                    .write_to_string(chunk, text)
                    .map_err(PdfTextExtractError::Pdf)?;
                budget.consume_str(&text[before_len..])?;
            }
            Ok(())
        }
    }
}

fn collect_pdf_text(
    text: &mut String,
    encoding: &PdfEncoding<'_>,
    hint: &PdfEncodingHint,
    operands: &[PdfObject],
    budget: &mut PdfTextBudget,
) -> Result<(), PdfTextExtractError> {
    for operand in operands {
        match operand {
            PdfObject::String(bytes, _) => {
                write_pdf_bytes_bounded(bytes, encoding, hint, text, budget)?;
            }
            PdfObject::Array(arr) => {
                collect_pdf_text(text, encoding, hint, arr, budget)?;
                text.push(' ');
                budget.consume_char(' ')?;
            }
            PdfObject::Integer(i) if *i < -100 => {
                text.push(' ');
                budget.consume_char(' ')?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn extract_page_text_from_content(
    page_content: &[u8],
    encodings: &BTreeMap<Vec<u8>, (&PdfEncoding<'_>, &PdfEncodingHint)>,
    budget: &mut PdfTextBudget,
) -> Result<String, PdfTextExtractError> {
    let content = PdfContent::decode(page_content).map_err(PdfTextExtractError::Pdf)?;
    let mut current_encoding: Option<(&PdfEncoding<'_>, &PdfEncodingHint)> = None;
    let mut current_text = String::new();
    let mut out = String::new();

    for operation in &content.operations {
        match operation.operator.as_ref() {
            "Tf" => {
                let current_font = operation
                    .operands
                    .first()
                    .ok_or_else(|| {
                        PdfTextExtractError::Pdf(PdfError::Syntax(
                            "missing font operand".to_string(),
                        ))
                    })?
                    .as_name()
                    .map_err(PdfTextExtractError::Pdf)?;
                current_encoding = encodings.get(current_font).copied();
                if !current_text.is_empty() {
                    out.push_str(&current_text);
                    current_text.clear();
                }
            }
            "Tj" | "TJ" => {
                if let Some((encoding, hint)) = current_encoding {
                    collect_pdf_text(
                        &mut current_text,
                        encoding,
                        hint,
                        &operation.operands,
                        budget,
                    )?;
                }
            }
            "'" => {
                if let Some((encoding, hint)) = current_encoding {
                    if !current_text.ends_with('\n') {
                        current_text.push('\n');
                        budget.consume_char('\n')?;
                    }
                    collect_pdf_text(
                        &mut current_text,
                        encoding,
                        hint,
                        &operation.operands,
                        budget,
                    )?;
                }
            }
            "\"" => {
                if let Some((encoding, hint)) = current_encoding {
                    if !current_text.ends_with('\n') {
                        current_text.push('\n');
                        budget.consume_char('\n')?;
                    }
                    if let Some(string_operand) = operation.operands.get(2) {
                        collect_pdf_text(
                            &mut current_text,
                            encoding,
                            hint,
                            std::slice::from_ref(string_operand),
                            budget,
                        )?;
                    }
                }
            }
            "T*" | "ET" if !current_text.ends_with('\n') => {
                current_text.push('\n');
                budget.consume_char('\n')?;
            }
            _ => {}
        }
    }
    if !current_text.is_empty() {
        out.push_str(&current_text);
    }
    Ok(out)
}

fn extract_pdf_pages_pure_rust_with_decompress_cap(
    raw_bytes: &[u8],
    source_ref: &str,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    max_decompress_bytes: usize,
) -> Result<Vec<PdfPage>, ConnectorError> {
    let (mut doc, load_decompressed_bytes) =
        load_pdf_document_bounded(raw_bytes, source_ref, max_decompress_bytes)?;

    let pages_map = doc.get_pages();
    let num_pages = pages_map.len();
    if num_pages > max_pdf_pages {
        return Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} has {num_pages} pages, exceeding cap of {max_pdf_pages} pages."
        )));
    }

    let mut remaining_decompress = max_decompress_bytes.saturating_sub(load_decompressed_bytes);

    // Pre-decompress each unique indirect compressed /ToUnicode stream once in-place so
    // `font.get_font_encoding_with_limit` never re-decompresses it or double-decompresses it,
    // while still charging every distinct `Font` cache miss against `remaining_decompress`.
    let mut pre_decompressed_tounicode_sizes: HashMap<PdfObjectId, usize> = HashMap::new();
    {
        let mut prepass_budget = remaining_decompress;
        let mut to_decompress: Vec<PdfObjectId> = Vec::new();
        let mut queued: HashSet<PdfObjectId> = HashSet::new();
        for &page_id in pages_map.values() {
            let page_fonts = doc.get_page_fonts(page_id).map_err(|e| {
                ConnectorError::Parse(format!("Failed loading PDF fonts in {source_ref}: {e}"))
            })?;
            for (_, font) in page_fonts {
                if let Some((Some(tu_id), tu_stream)) = font_tounicode_stream(font, &doc) {
                    if tu_stream.is_compressed() && queued.insert(tu_id) {
                        to_decompress.push(tu_id);
                    }
                }
            }
        }
        for tu_id in to_decompress {
            if let Ok(stream) = doc.get_object_mut(tu_id).and_then(PdfObject::as_stream_mut) {
                if stream.is_compressed() {
                    match stream.decompress_with_limit(prepass_budget) {
                        Ok(()) => {
                            let decompressed_len = stream.content.len();
                            if decompressed_len > prepass_budget {
                                return Err(ConnectorError::PdfLimitExceeded(format!(
                                    "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                                )));
                            }
                            prepass_budget = prepass_budget.saturating_sub(decompressed_len);
                            pre_decompressed_tounicode_sizes.insert(tu_id, decompressed_len);
                        }
                        Err(PdfError::Decompress(PdfDecompressError::MemoryLimitExceeded {
                            ..
                        })) => {
                            return Err(ConnectorError::PdfLimitExceeded(format!(
                                "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                            )));
                        }
                        Err(_) => {
                            // Leave non-limit decode errors to `get_font_encoding_with_limit`
                            // so lopdf's standard encoding fallback behavior is preserved.
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::with_capacity(num_pages);
    let mut total_chars = 0usize;
    let mut font_cache: HashMap<usize, (PdfEncoding<'_>, PdfEncodingHint)> = HashMap::new();
    let mut inline_tounicode_info: HashMap<usize, (usize, PdfEncodingHint)> = HashMap::new();

    for (idx, (&page_num, &page_id)) in pages_map.iter().enumerate() {
        let page_fonts = doc.get_page_fonts(page_id).map_err(|e| {
            ConnectorError::Parse(format!(
                "Failed loading PDF fonts in {source_ref} page {page_num}: {e}"
            ))
        })?;
        let mut font_ptrs: Vec<(Vec<u8>, usize)> = Vec::with_capacity(page_fonts.len());
        for (font_name, font) in page_fonts {
            let font_ptr = std::ptr::from_ref(font) as usize;
            if let std::collections::hash_map::Entry::Vacant(entry) = font_cache.entry(font_ptr) {
                let mut tu_hint = PdfEncodingHint::default();
                let tu_cost = match font_tounicode_stream(font, &doc) {
                    Some((Some(tu_id), tu_stream))
                        if pre_decompressed_tounicode_sizes.contains_key(&tu_id) =>
                    {
                        let sz = pre_decompressed_tounicode_sizes[&tu_id];
                        if sz > remaining_decompress {
                            return Err(ConnectorError::PdfLimitExceeded(format!(
                                "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes at page {page_num}."
                            )));
                        }
                        if !tu_stream.is_compressed() {
                            tu_hint = parse_tounicode_cmap_hint(&tu_stream.content);
                        }
                        Some(sz)
                    }
                    Some((None, tu_stream)) if tu_stream.is_compressed() => {
                        let stream_ptr = std::ptr::from_ref(tu_stream) as usize;
                        let (sz, hint) = if let Some(cached) =
                            inline_tounicode_info.get(&stream_ptr)
                        {
                            cached.clone()
                        } else {
                            let decoded_cmap = tu_stream
                                .get_plain_content_with_limit(remaining_decompress)
                                .map_err(|e| match e {
                                    PdfError::Decompress(
                                        PdfDecompressError::MemoryLimitExceeded { .. },
                                    ) => ConnectorError::PdfLimitExceeded(format!(
                                        "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes at page {page_num}."
                                    )),
                                    other => ConnectorError::Parse(format!(
                                        "Failed decoding PDF ToUnicode stream in {source_ref} page {page_num}: {other}"
                                    )),
                                })?;
                            let hint = parse_tounicode_cmap_hint(&decoded_cmap);
                            let len = decoded_cmap.len();
                            inline_tounicode_info.insert(stream_ptr, (len, hint.clone()));
                            (len, hint)
                        };
                        if sz > remaining_decompress {
                            return Err(ConnectorError::PdfLimitExceeded(format!(
                                "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes at page {page_num}."
                            )));
                        }
                        tu_hint = hint;
                        Some(sz)
                    }
                    Some((_, tu_stream)) if !tu_stream.is_compressed() => {
                        tu_hint = parse_tounicode_cmap_hint(&tu_stream.content);
                        None
                    }
                    _ => None,
                };

                let encoding = font
                    .get_font_encoding_with_limit(&doc, remaining_decompress)
                    .map_err(|e| match e {
                        PdfError::Decompress(PdfDecompressError::MemoryLimitExceeded { .. }) => {
                            ConnectorError::PdfLimitExceeded(format!(
                                "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes at page {page_num}."
                            ))
                        }
                        other => ConnectorError::Parse(format!(
                            "Failed resolving PDF font encoding in {source_ref} page {page_num}: {other}"
                        )),
                    })?;
                if let Some(cost) = tu_cost {
                    remaining_decompress = remaining_decompress.saturating_sub(cost);
                }
                entry.insert((encoding, tu_hint));
            }
            font_ptrs.push((font_name, font_ptr));
        }

        let page_content = doc
            .get_page_content_with_limit(page_id, remaining_decompress)
            .map_err(|e| match e {
                PdfError::Decompress(PdfDecompressError::MemoryLimitExceeded { .. }) => {
                    ConnectorError::PdfLimitExceeded(format!(
                        "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes at page {page_num}."
                    ))
                }
                other => ConnectorError::Parse(format!(
                    "Failed decoding PDF content stream in {source_ref} page {page_num}: {other}"
                )),
            })?;
        let page_content_len = page_content.len();
        if page_content_len > remaining_decompress {
            return Err(ConnectorError::PdfLimitExceeded(format!(
                "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes at page {page_num}."
            )));
        }
        remaining_decompress = remaining_decompress.saturating_sub(page_content_len);

        let page_encodings: BTreeMap<Vec<u8>, (&PdfEncoding<'_>, &PdfEncodingHint)> = font_ptrs
            .into_iter()
            .filter_map(|(name, ptr)| font_cache.get(&ptr).map(|(enc, hint)| (name, (enc, hint))))
            .collect();
        let remaining_chars = max_pdf_chars.saturating_sub(total_chars);
        let mut page_budget = PdfTextBudget::new(remaining_chars, page_content_len);
        let page_text = extract_page_text_from_content(
            &page_content,
            &page_encodings,
            &mut page_budget,
        )
        .map_err(|e| match e {
            PdfTextExtractError::LimitExceeded => ConnectorError::PdfLimitExceeded(format!(
                "PDF document {source_ref} extracted text exceeded cap of {max_pdf_chars} characters."
            )),
            PdfTextExtractError::Pdf(err) => ConnectorError::Parse(format!(
                "Failed extracting PDF text in {source_ref} page {page_num}: {err}"
            )),
        })?
        .trim()
        .to_string();

        total_chars = total_chars.saturating_add(page_text.chars().count());
        if total_chars > max_pdf_chars {
            return Err(ConnectorError::PdfLimitExceeded(format!(
                "PDF document {source_ref} extracted text exceeded cap of {max_pdf_chars} characters."
            )));
        }
        out.push(PdfPage {
            page: idx + 1,
            raw_text: page_text,
        });
    }
    Ok(out)
}

fn pdftotext_fallback_enabled(explicit: Option<bool>) -> bool {
    if let Some(flag) = explicit {
        return flag;
    }
    match std::env::var("AIWATCHDOGS_PDFTOTEXT_FALLBACK") {
        Ok(val) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

fn pdf_text_looks_empty_or_garbled(pages: &[PdfPage]) -> bool {
    let mut total_chars = 0usize;
    let mut bad_chars = 0usize;
    let mut alnum_chars = 0usize;
    for p in pages {
        for ch in p.raw_text.chars() {
            total_chars += 1;
            if ch == '\u{fffd}' || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')) {
                bad_chars += 1;
            }
            if ch.is_alphanumeric() {
                alnum_chars += 1;
            }
        }
    }
    if total_chars == 0 || alnum_chars == 0 {
        return true;
    }
    (bad_chars * 100) / total_chars >= 25
}

fn decompress_stream_for_audit(
    stream: &PdfStream,
    doc: &PdfDocument,
    limit: usize,
    source_ref: &str,
    max_decompress_bytes: usize,
) -> Result<Vec<u8>, ConnectorError> {
    if !stream.is_compressed() {
        return Ok(stream.content.clone());
    }
    let (norm_dict, norm_filters) = resolve_and_normalize_stream_dict(&stream.dict, Some(doc))
        .map_err(|reason| {
            ConnectorError::PdfLimitExceeded(format!(
                "PDF document {source_ref} contains stream with unresolvable or invalid filter ({reason}); refusing pdftotext."
            ))
        })?;
    if norm_filters.is_empty() {
        return Ok(stream.content.clone());
    }
    let norm_stream = PdfStream::new(norm_dict, stream.content.clone());
    match norm_stream.decompressed_content_with_limit(limit) {
        Ok(decoded) => {
            if decoded.len() > limit {
                return Err(ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                )));
            }
            Ok(decoded)
        }
        Err(PdfError::Decompress(
            PdfDecompressError::MemoryLimitExceeded { .. }
            | PdfDecompressError::TooManyFilters { .. },
        )) => Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
        ))),
        Err(other) => Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} non-image stream failed bounded decompression audit ({other}); refusing pdftotext."
        ))),
    }
}

fn decode_pdf_name_bytes(after_slash: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < after_slash.len() {
        let b = after_slash[i];
        if is_pdf_ws(b) || is_pdf_delimiter(b) {
            break;
        }
        if b == b'#' && i + 2 < after_slash.len() {
            if let (Some(d1), Some(d2)) = (
                (after_slash[i + 1] as char).to_digit(16),
                (after_slash[i + 2] as char).to_digit(16),
            ) {
                out.push(((d1 << 4) | d2) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    (out, i)
}

fn extract_do_xobject_names_fallback(content_bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let mut last_name: Option<Vec<u8>> = None;
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut escaped = false;

    while i < content_bytes.len() {
        let b = content_bytes[i];
        if paren_depth > 0 {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            i += 1;
            continue;
        }
        if is_pdf_ws(b) {
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < content_bytes.len() && !matches!(content_bytes[i], b'\r' | b'\n') {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            last_name = None;
            i += 1;
            continue;
        }
        if b == b'<' {
            last_name = None;
            if content_bytes.get(i + 1) == Some(&b'<') {
                i += 2;
            } else if let Some(after) = skip_pdf_hex_string(content_bytes, i) {
                i = after;
            } else {
                i += 1;
            }
            continue;
        }
        if b == b'/' {
            let (name, consumed) = decode_pdf_name_bytes(&content_bytes[i + 1..]);
            last_name = if name.is_empty() { None } else { Some(name) };
            i += 1 + consumed;
            continue;
        }
        if is_pdf_delimiter(b) {
            last_name = None;
            i += 1;
            continue;
        }
        let start = i;
        while i < content_bytes.len()
            && !is_pdf_ws(content_bytes[i])
            && !is_pdf_delimiter(content_bytes[i])
        {
            i += 1;
        }
        if &content_bytes[start..i] == b"Do" {
            if let Some(name) = last_name.take() {
                names.push(name);
            }
        } else {
            last_name = None;
        }
    }
    names
}

fn extract_do_xobject_names(content_bytes: &[u8]) -> Vec<Vec<u8>> {
    if content_bytes.is_empty() || !content_bytes.windows(2).any(|w| w == b"Do") {
        return Vec::new();
    }
    match PdfContent::decode(content_bytes) {
        Ok(parsed) => parsed
            .operations
            .iter()
            .filter(|op| op.operator == "Do")
            .filter_map(|op| op.operands.first().and_then(|o| o.as_name().ok()))
            .map(|n| n.to_vec())
            .collect(),
        Err(_) => extract_do_xobject_names_fallback(content_bytes),
    }
}

fn resolve_xobject_target_id(obj: &PdfObject, doc: &PdfDocument) -> Option<PdfObjectId> {
    const MAX_HOPS: usize = 32;
    let mut cur = obj;
    let mut last_id = None;
    let mut visited = HashSet::new();
    while let PdfObject::Reference(id) = cur {
        if !visited.insert(*id) || visited.len() > MAX_HOPS {
            return None;
        }
        last_id = Some(*id);
        match doc.get_object(*id) {
            Ok(next) => cur = next,
            Err(_) => return last_id,
        }
    }
    last_id
}

fn merge_xobject_map_from_resources(
    res_dict: &PdfDictionary,
    doc: &PdfDocument,
    out: &mut BTreeMap<Vec<u8>, PdfObjectId>,
) {
    let Ok(raw_xobj) = res_dict.get(b"XObject") else {
        return;
    };
    let Ok(PdfObject::Dictionary(xobj_dict)) = deref_pdf_obj_bounded(raw_xobj, doc) else {
        return;
    };
    for (name, val) in xobj_dict.iter() {
        if let Some(id) = resolve_xobject_target_id(val, doc) {
            out.entry(name.clone()).or_insert(id);
        }
    }
}

fn page_xobject_map(doc: &PdfDocument, page_id: PdfObjectId) -> BTreeMap<Vec<u8>, PdfObjectId> {
    let mut out = BTreeMap::new();
    if let Ok((inline_res, res_ids)) = doc.get_page_resources(page_id) {
        if let Some(res_dict) = inline_res {
            merge_xobject_map_from_resources(res_dict, doc, &mut out);
        }
        for res_id in res_ids {
            if let Ok(res_dict) = doc.get_dictionary(res_id) {
                merge_xobject_map_from_resources(res_dict, doc, &mut out);
            }
        }
    }
    out
}

fn resolve_pdf_stream_bounded<'a>(
    mut obj: &'a PdfObject,
    doc: &'a PdfDocument,
) -> Result<Option<(Option<PdfObjectId>, &'a PdfStream)>, String> {
    const MAX_DEREF_HOPS: usize = 32;
    let mut visited = HashSet::new();
    let mut last_id = None;
    while let PdfObject::Reference(id) = obj {
        if !visited.insert(*id) {
            return Err(format!("cyclic indirect reference {id:?}"));
        }
        if visited.len() > MAX_DEREF_HOPS {
            return Err(format!(
                "indirect reference chain exceeded {MAX_DEREF_HOPS} hops"
            ));
        }
        last_id = Some(*id);
        let Ok(next) = doc.get_object(*id) else {
            return Ok(None);
        };
        obj = next;
    }
    match obj {
        PdfObject::Stream(st) => Ok(Some((last_id, st))),
        _ => Ok(None),
    }
}

/// Extract `/ToUnicode` (and any stream-valued custom CMap `/Encoding`) streams from a PDF font
/// dictionary for Poppler `pdftotext` pre-audit, regardless of `/Encoding` (e.g. `/WinAnsiEncoding`)
/// and without applying `/Subtype /Image` exemptions.
fn font_cmap_streams_for_pdftotext<'a>(
    dict: &'a PdfDictionary,
    doc: &'a PdfDocument,
) -> Result<Vec<(Option<PdfObjectId>, &'a PdfStream)>, String> {
    let mut out = Vec::new();
    if let Ok(tu_obj) = dict.get(b"ToUnicode") {
        if let Some(resolved) = resolve_pdf_stream_bounded(tu_obj, doc)? {
            out.push(resolved);
        }
    }
    if let Ok(enc_obj) = dict.get(b"Encoding") {
        if let Some(resolved) = resolve_pdf_stream_bounded(enc_obj, doc)? {
            out.push(resolved);
        }
    }
    Ok(out)
}

fn collect_fonts_from_resources<'a>(
    res_dict: &'a PdfDictionary,
    doc: &'a PdfDocument,
    out: &mut Vec<&'a PdfDictionary>,
) {
    let Ok(raw_fonts) = res_dict.get(b"Font") else {
        return;
    };
    let Ok(PdfObject::Dictionary(font_map)) = deref_pdf_obj_bounded(raw_fonts, doc) else {
        return;
    };
    for (_, val) in font_map.iter() {
        if let Ok(PdfObject::Dictionary(font_dict)) = deref_pdf_obj_bounded(val, doc) {
            out.push(font_dict);
        }
    }
}

fn collect_dicts_with_tounicode<'a>(
    obj: &'a PdfObject,
    depth: usize,
    out: &mut Vec<&'a PdfDictionary>,
) {
    const MAX_SCAN_DEPTH: usize = 16;
    if depth > MAX_SCAN_DEPTH {
        return;
    }
    match obj {
        PdfObject::Dictionary(dict) => {
            if dict.has(b"ToUnicode") || (dict.has_type(b"Font") && dict.has(b"Encoding")) {
                out.push(dict);
            }
            for (_, v) in dict.iter() {
                collect_dicts_with_tounicode(v, depth + 1, out);
            }
        }
        PdfObject::Stream(st) => {
            if st.dict.has(b"ToUnicode") || (st.dict.has_type(b"Font") && st.dict.has(b"Encoding"))
            {
                out.push(&st.dict);
            }
            for (_, v) in st.dict.iter() {
                collect_dicts_with_tounicode(v, depth + 1, out);
            }
        }
        PdfObject::Array(arr) => {
            for item in arr {
                collect_dicts_with_tounicode(item, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn form_xobject_map(
    form_dict: &PdfDictionary,
    doc: &PdfDocument,
) -> BTreeMap<Vec<u8>, PdfObjectId> {
    let mut out = BTreeMap::new();
    if let Ok(raw_res) = form_dict.get(b"Resources") {
        if let Ok(PdfObject::Dictionary(res_dict)) = deref_pdf_obj_bounded(raw_res, doc) {
            merge_xobject_map_from_resources(res_dict, doc, &mut out);
        }
    }
    out
}

fn form_font_dicts<'a>(
    form_dict: &'a PdfDictionary,
    doc: &'a PdfDocument,
) -> Vec<&'a PdfDictionary> {
    let mut out = Vec::new();
    if let Ok(raw_res) = form_dict.get(b"Resources") {
        if let Ok(PdfObject::Dictionary(res_dict)) = deref_pdf_obj_bounded(raw_res, doc) {
            collect_fonts_from_resources(res_dict, doc, &mut out);
        }
    }
    out
}

struct FormAuditInfo {
    charge_len: usize,
    do_targets: Vec<Vec<u8>>,
    xobjects: BTreeMap<Vec<u8>, PdfObjectId>,
    cmap_stream_ids: Vec<PdfObjectId>,
    inline_cmap_charge: usize,
}

struct FormDoAuditState<'a> {
    doc: &'a PdfDocument,
    source_ref: &'a str,
    max_decompress_bytes: usize,
    remaining: &'a mut usize,
    cached_stream_sizes: &'a mut HashMap<PdfObjectId, usize>,
    inline_tounicode_sizes: &'a mut HashMap<usize, usize>,
    seen_fonts: &'a mut HashSet<usize>,
    cached_forms: HashMap<PdfObjectId, FormAuditInfo>,
    active_stack: Vec<PdfObjectId>,
    total_do_invocations: usize,
}

impl FormDoAuditState<'_> {
    fn audit_targets(
        &mut self,
        do_targets: &[Vec<u8>],
        local_xobjects: &BTreeMap<Vec<u8>, PdfObjectId>,
        fallback_xobjects: &BTreeMap<Vec<u8>, PdfObjectId>,
    ) -> Result<(), ConnectorError> {
        for xobj_name in do_targets {
            let Some(&xobj_id) = local_xobjects
                .get(xobj_name)
                .or_else(|| fallback_xobjects.get(xobj_name))
            else {
                continue;
            };
            let Ok(PdfObject::Stream(stream)) = self.doc.get_object(xobj_id) else {
                continue;
            };
            if is_image_stream(stream, self.doc) {
                continue;
            }
            if self.active_stack.contains(&xobj_id) {
                return Err(ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {} contains cyclic Form XObject Do reference ({xobj_id:?}); refusing pdftotext.",
                    self.source_ref
                )));
            }
            if self.active_stack.len() >= MAX_PDF_FORM_DO_DEPTH {
                return Err(ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {} Form XObject Do nesting exceeded cap of {MAX_PDF_FORM_DO_DEPTH}; refusing pdftotext.",
                    self.source_ref
                )));
            }
            self.total_do_invocations = self.total_do_invocations.saturating_add(1);
            if self.total_do_invocations > MAX_PDF_FORM_DO_INVOCATIONS {
                return Err(ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {} Form XObject Do invocations exceeded cap of {MAX_PDF_FORM_DO_INVOCATIONS}; refusing pdftotext.",
                    self.source_ref
                )));
            }

            if !self.cached_forms.contains_key(&xobj_id) {
                let decoded = decompress_stream_for_audit(
                    stream,
                    self.doc,
                    *self.remaining,
                    self.source_ref,
                    self.max_decompress_bytes,
                )?;
                let charge_len = decoded.len();
                let form_do_targets = extract_do_xobject_names(&decoded);
                let form_xobjects = form_xobject_map(&stream.dict, self.doc);
                self.cached_stream_sizes
                    .entry(xobj_id)
                    .or_insert(charge_len);

                let mut cmap_stream_ids = Vec::new();
                let mut inline_cmap_charge = 0usize;
                for font_dict in form_font_dicts(&stream.dict, self.doc) {
                    self.seen_fonts
                        .insert(std::ptr::from_ref(font_dict) as usize);
                    let cmaps = font_cmap_streams_for_pdftotext(font_dict, self.doc).map_err(
                        |reason| {
                            ConnectorError::PdfLimitExceeded(format!(
                                "PDF document {} Form XObject font CMap reference invalid ({reason}); refusing pdftotext.",
                                self.source_ref
                            ))
                        },
                    )?;
                    for (tu_id_opt, tu_stream) in cmaps {
                        match tu_id_opt {
                            Some(tu_id) => {
                                if !self.cached_stream_sizes.contains_key(&tu_id) {
                                    let tu_limit = self.remaining.saturating_sub(charge_len);
                                    let tu_len = if tu_stream.is_compressed() {
                                        decompress_stream_for_audit(
                                            tu_stream,
                                            self.doc,
                                            tu_limit,
                                            self.source_ref,
                                            self.max_decompress_bytes,
                                        )?
                                        .len()
                                    } else {
                                        0
                                    };
                                    self.cached_stream_sizes.insert(tu_id, tu_len);
                                }
                                cmap_stream_ids.push(tu_id);
                            }
                            None if tu_stream.is_compressed() => {
                                let stream_ptr = std::ptr::from_ref(tu_stream) as usize;
                                let sz = if let Some(&cached_sz) =
                                    self.inline_tounicode_sizes.get(&stream_ptr)
                                {
                                    cached_sz
                                } else {
                                    let len = decompress_stream_for_audit(
                                        tu_stream,
                                        self.doc,
                                        *self.remaining,
                                        self.source_ref,
                                        self.max_decompress_bytes,
                                    )?
                                    .len();
                                    self.inline_tounicode_sizes.insert(stream_ptr, len);
                                    len
                                };
                                inline_cmap_charge = inline_cmap_charge.saturating_add(sz);
                            }
                            None => {}
                        }
                    }
                }

                self.cached_forms.insert(
                    xobj_id,
                    FormAuditInfo {
                        charge_len,
                        do_targets: form_do_targets,
                        xobjects: form_xobjects,
                        cmap_stream_ids,
                        inline_cmap_charge,
                    },
                );
            }

            let charge_len = self.cached_forms[&xobj_id].charge_len;
            if charge_len > *self.remaining {
                return Err(ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {} Form XObject Do expansion exceeded cumulative decompression cap of {} bytes.",
                    self.source_ref, self.max_decompress_bytes
                )));
            }
            *self.remaining = self.remaining.saturating_sub(charge_len);

            let inline_cmap_charge = self.cached_forms[&xobj_id].inline_cmap_charge;
            if inline_cmap_charge > *self.remaining {
                return Err(ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {} Form XObject font /ToUnicode exceeded cumulative decompression cap of {} bytes.",
                    self.source_ref, self.max_decompress_bytes
                )));
            }
            *self.remaining = self.remaining.saturating_sub(inline_cmap_charge);

            let form_cmap_ids = self.cached_forms[&xobj_id].cmap_stream_ids.clone();
            for tu_id in form_cmap_ids {
                let sz = self.cached_stream_sizes.get(&tu_id).copied().unwrap_or(0);
                if sz > *self.remaining {
                    return Err(ConnectorError::PdfLimitExceeded(format!(
                        "PDF document {} Form XObject font /ToUnicode exceeded cumulative decompression cap of {} bytes.",
                        self.source_ref, self.max_decompress_bytes
                    )));
                }
                *self.remaining = self.remaining.saturating_sub(sz);
            }

            let has_nested = !self.cached_forms[&xobj_id].do_targets.is_empty();
            if has_nested {
                let nested_targets = self.cached_forms[&xobj_id].do_targets.clone();
                let nested_xobjects = self.cached_forms[&xobj_id].xobjects.clone();
                let next_local = if nested_xobjects.is_empty() {
                    local_xobjects
                } else {
                    &nested_xobjects
                };
                self.active_stack.push(xobj_id);
                let res = self.audit_targets(&nested_targets, next_local, fallback_xobjects);
                self.active_stack.pop();
                res?;
            }
        }
        Ok(())
    }
}

/// Mandatory bounded PDF decompression pre-audit executed BEFORE spawning `pdftotext` so
/// crafted `/XRef`, `/ObjStm`, `/ToUnicode`, page `/Contents`, or `/Form` decompression bombs
/// cannot bypass `aw008` cumulative decompression caps inside Poppler.
fn audit_pdf_before_pdftotext(
    raw_bytes: &[u8],
    source_ref: &str,
    max_pdf_pages: usize,
    max_decompress_bytes: usize,
) -> Result<(), ConnectorError> {
    audit_pdf_before_pdftotext_inner(
        raw_bytes,
        source_ref,
        max_pdf_pages,
        max_decompress_bytes,
        false,
    )?;
    Ok(())
}

fn audit_pdf_before_pdftotext_inner(
    raw_bytes: &[u8],
    source_ref: &str,
    max_pdf_pages: usize,
    max_decompress_bytes: usize,
    fail_closed_on_parse: bool,
) -> Result<Option<PdfDocument>, ConnectorError> {
    let (doc, load_decompressed_bytes) = match load_pdf_document_bounded(
        raw_bytes,
        source_ref,
        max_decompress_bytes,
    ) {
        Ok(loaded) => loaded,
        Err(ConnectorError::PdfLimitExceeded(msg)) => {
            return Err(ConnectorError::PdfLimitExceeded(msg));
        }
        Err(ConnectorError::Parse(msg)) => {
            if fail_closed_on_parse {
                return Err(ConnectorError::Parse(format!(
                        "PDF document {source_ref} failed strict structural parse for scan render ({msg}); refusing pdftoppm."
                    )));
            }
            // Even if lopdf cannot parse a malformed/repaired xref structure that Poppler
            // might still try to repair, bound cumulative raw-stream decompression first.
            let _ =
                audit_raw_pdf_streams_bounded(raw_bytes, source_ref, max_decompress_bytes, false)?;
            return Ok(None);
        }
        Err(other) => return Err(other),
    };

    {
        let pages_map = doc.get_pages();
        let num_pages = pages_map.len();
        if num_pages > max_pdf_pages {
            return Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} has {num_pages} pages, exceeding cap of {max_pdf_pages} pages."
        )));
        }

        let mut remaining = max_decompress_bytes.saturating_sub(load_decompressed_bytes);
        let mut cached_stream_sizes: HashMap<PdfObjectId, usize> = HashMap::new();
        let mut cached_stream_do_targets: HashMap<PdfObjectId, Vec<Vec<u8>>> = HashMap::new();
        let mut seen_fonts: HashSet<usize> = HashSet::new();
        let mut inline_tounicode_sizes: HashMap<usize, usize> = HashMap::new();

        let charge_indirect_stream = |stream_id: PdfObjectId,
                                      remaining: &mut usize,
                                      cached_stream_sizes: &mut HashMap<PdfObjectId, usize>|
         -> Result<(), ConnectorError> {
            if let Some(&sz) = cached_stream_sizes.get(&stream_id) {
                if sz > *remaining {
                    return Err(ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                )));
                }
                *remaining = remaining.saturating_sub(sz);
                return Ok(());
            }
            let Ok(PdfObject::Stream(stream)) = doc.get_object(stream_id) else {
                return Ok(());
            };
            if !stream.is_compressed() {
                cached_stream_sizes.insert(stream_id, 0);
                return Ok(());
            }
            let decoded = decompress_stream_for_audit(
                stream,
                &doc,
                *remaining,
                source_ref,
                max_decompress_bytes,
            )?;
            let len = decoded.len();
            *remaining = remaining.saturating_sub(len);
            cached_stream_sizes.insert(stream_id, len);
            Ok(())
        };

        let charge_font_cmaps = |font: &PdfDictionary,
                                 remaining: &mut usize,
                                 cached_stream_sizes: &mut HashMap<PdfObjectId, usize>,
                                 inline_tounicode_sizes: &mut HashMap<usize, usize>|
         -> Result<(), ConnectorError> {
            let cmaps = font_cmap_streams_for_pdftotext(font, &doc).map_err(|reason| {
            ConnectorError::PdfLimitExceeded(format!(
                "PDF document {source_ref} font CMap reference invalid ({reason}); refusing pdftotext."
            ))
        })?;
            for (tu_id_opt, tu_stream) in cmaps {
                match tu_id_opt {
                    Some(tu_id) => {
                        charge_indirect_stream(tu_id, remaining, cached_stream_sizes)?;
                    }
                    None if tu_stream.is_compressed() => {
                        let stream_ptr = std::ptr::from_ref(tu_stream) as usize;
                        let sz = if let Some(&cached_sz) = inline_tounicode_sizes.get(&stream_ptr) {
                            cached_sz
                        } else {
                            let decoded = decompress_stream_for_audit(
                                tu_stream,
                                &doc,
                                *remaining,
                                source_ref,
                                max_decompress_bytes,
                            )?;
                            let len = decoded.len();
                            inline_tounicode_sizes.insert(stream_ptr, len);
                            len
                        };
                        if sz > *remaining {
                            return Err(ConnectorError::PdfLimitExceeded(format!(
                            "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                        )));
                        }
                        *remaining = remaining.saturating_sub(sz);
                    }
                    None => {}
                }
            }
            Ok(())
        };

        let mut form_do_audit = FormDoAuditState {
            doc: &doc,
            source_ref,
            max_decompress_bytes,
            remaining: &mut remaining,
            cached_stream_sizes: &mut cached_stream_sizes,
            inline_tounicode_sizes: &mut inline_tounicode_sizes,
            seen_fonts: &mut seen_fonts,
            cached_forms: HashMap::new(),
            active_stack: Vec::new(),
            total_do_invocations: 0,
        };

        // 1. Audit page `/Contents`, Form XObject `Do` chains (including Form-scoped fonts),
        //    and page font `/ToUnicode` (plus custom CMap `/Encoding`) streams regardless of
        //    `/Encoding` name and without `/Subtype /Image` exemptions.
        for &page_id in pages_map.values() {
            let content_ids = doc.get_page_contents(page_id);
            let page_xobjects = page_xobject_map(&doc, page_id);
            let page_do_targets: Vec<Vec<u8>> = if content_ids.len() == 1 {
                let content_id = content_ids[0];
                if let Some(&sz) = form_do_audit.cached_stream_sizes.get(&content_id) {
                    if sz > *form_do_audit.remaining {
                        return Err(ConnectorError::PdfLimitExceeded(format!(
                        "PDF document {source_ref} exceeded cumulative decompression cap of {max_decompress_bytes} bytes."
                    )));
                    }
                    *form_do_audit.remaining = form_do_audit.remaining.saturating_sub(sz);
                    cached_stream_do_targets
                        .get(&content_id)
                        .cloned()
                        .unwrap_or_default()
                } else if let Ok(PdfObject::Stream(stream)) = doc.get_object(content_id) {
                    let is_comp = stream.is_compressed();
                    let decoded = decompress_stream_for_audit(
                        stream,
                        &doc,
                        *form_do_audit.remaining,
                        source_ref,
                        max_decompress_bytes,
                    )?;
                    let charge_sz = if is_comp { decoded.len() } else { 0 };
                    *form_do_audit.remaining = form_do_audit.remaining.saturating_sub(charge_sz);
                    form_do_audit
                        .cached_stream_sizes
                        .insert(content_id, charge_sz);
                    let targets = extract_do_xobject_names(&decoded);
                    cached_stream_do_targets.insert(content_id, targets.clone());
                    targets
                } else {
                    Vec::new()
                }
            } else if content_ids.len() > 1 {
                let mut combined = Vec::new();
                for content_id in content_ids {
                    let Ok(PdfObject::Stream(stream)) = doc.get_object(content_id) else {
                        continue;
                    };
                    let is_comp = stream.is_compressed();
                    let decoded = decompress_stream_for_audit(
                        stream,
                        &doc,
                        *form_do_audit.remaining,
                        source_ref,
                        max_decompress_bytes,
                    )?;
                    let charge_sz = if is_comp { decoded.len() } else { 0 };
                    *form_do_audit.remaining = form_do_audit.remaining.saturating_sub(charge_sz);
                    form_do_audit
                        .cached_stream_sizes
                        .entry(content_id)
                        .or_insert(charge_sz);
                    if combined
                        .len()
                        .saturating_add(decoded.len())
                        .saturating_add(1)
                        > max_decompress_bytes
                    {
                        return Err(ConnectorError::PdfLimitExceeded(format!(
                        "PDF document {source_ref} page contents exceeded cap of {max_decompress_bytes} bytes."
                    )));
                    }
                    if !combined.is_empty() {
                        combined.push(b'\n');
                    }
                    combined.extend_from_slice(&decoded);
                }
                extract_do_xobject_names(&combined)
            } else if let Ok(page_dict) = doc.get_dictionary(page_id) {
                if let Ok(PdfObject::Stream(inline_stream)) = page_dict.get(b"Contents") {
                    let is_comp = inline_stream.is_compressed();
                    let decoded = decompress_stream_for_audit(
                        inline_stream,
                        &doc,
                        *form_do_audit.remaining,
                        source_ref,
                        max_decompress_bytes,
                    )?;
                    if is_comp {
                        *form_do_audit.remaining =
                            form_do_audit.remaining.saturating_sub(decoded.len());
                    }
                    extract_do_xobject_names(&decoded)
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            if !page_do_targets.is_empty() {
                form_do_audit.audit_targets(&page_do_targets, &page_xobjects, &page_xobjects)?;
            }

            let mut page_font_list: Vec<&PdfDictionary> = Vec::new();
            if let Ok(page_fonts) = doc.get_page_fonts(page_id) {
                page_font_list.extend(page_fonts.into_values());
            }
            if let Ok((inline_res, res_ids)) = doc.get_page_resources(page_id) {
                if let Some(res_dict) = inline_res {
                    collect_fonts_from_resources(res_dict, &doc, &mut page_font_list);
                }
                for res_id in res_ids {
                    if let Ok(res_dict) = doc.get_dictionary(res_id) {
                        collect_fonts_from_resources(res_dict, &doc, &mut page_font_list);
                    }
                }
            }
            for font in page_font_list {
                let font_ptr = std::ptr::from_ref(font) as usize;
                if !form_do_audit.seen_fonts.insert(font_ptr) {
                    continue;
                }
                charge_font_cmaps(
                    font,
                    form_do_audit.remaining,
                    form_do_audit.cached_stream_sizes,
                    form_do_audit.inline_tounicode_sizes,
                )?;
            }
        }

        drop(form_do_audit);

        // 2. Audit any remaining font/dictionary `/ToUnicode` (or stream-valued `/Encoding`) streams
        //    anywhere in `doc.objects` (e.g. Form XObjects, Patterns, Annotation `/AP` streams)
        //    regardless of `/Encoding` and without `/Subtype /Image` exemption.
        let mut extra_font_dicts: Vec<&PdfDictionary> = Vec::new();
        for obj in doc.objects.values() {
            collect_dicts_with_tounicode(obj, 0, &mut extra_font_dicts);
        }
        for font in extra_font_dicts {
            let font_ptr = std::ptr::from_ref(font) as usize;
            if !seen_fonts.insert(font_ptr) {
                continue;
            }
            charge_font_cmaps(
                font,
                &mut remaining,
                &mut cached_stream_sizes,
                &mut inline_tounicode_sizes,
            )?;
        }

        // 3. Audit remaining non-Image compressed streams in `doc.objects` (e.g., unreferenced
        //    `/Subtype /Form` XObjects, `/Metadata`, font programs) without double-counting streams
        //    already charged above or during document load.
        for (&obj_id, obj) in &doc.objects {
            if cached_stream_sizes.contains_key(&obj_id) {
                continue;
            }
            let PdfObject::Stream(stream) = obj else {
                continue;
            };
            if !stream.is_compressed()
                || stream.dict.has_type(b"XRef")
                || stream.dict.has_type(b"ObjStm")
                || is_image_stream(stream, &doc)
            {
                continue;
            }
            charge_indirect_stream(obj_id, &mut remaining, &mut cached_stream_sizes)?;
        }
    }

    Ok(Some(doc))
}

const MAX_RENDER_PAGE_DIMENSION_PX: f64 = 16_384.0;
const MAX_RENDER_PAGE_PIXELS: f64 = 64_000_000.0;
const MAX_RENDER_IMAGE_DIMENSION_PX: u64 = 32_768;
const MAX_RENDER_IMAGE_PIXELS: u64 = 64_000_000;
const MAX_RENDER_IMAGE_DECOMPRESS_BYTES: usize = 64 * 1024 * 1024;

fn pdf_number_as_f64(obj: &PdfObject, doc: &PdfDocument) -> Option<f64> {
    match deref_pdf_obj_bounded(obj, doc).ok()? {
        PdfObject::Integer(i) => Some(*i as f64),
        PdfObject::Real(f) => Some(f64::from(*f)),
        _ => None,
    }
}

fn pdf_positive_u64(obj: &PdfObject, doc: &PdfDocument) -> Result<u64, &'static str> {
    match deref_pdf_obj_bounded(obj, doc).map_err(|_| "unresolvable integer")? {
        PdfObject::Integer(i) if *i > 0 => Ok(*i as u64),
        PdfObject::Integer(_) => Err("non-positive dimension"),
        _ => Err("non-integer dimension"),
    }
}

fn resolve_page_box_rect(doc: &PdfDocument, page_id: PdfObjectId, key: &[u8]) -> Option<[f64; 4]> {
    let mut cur_id = page_id;
    let mut seen: HashSet<PdfObjectId> = HashSet::new();
    for _ in 0..32 {
        if !seen.insert(cur_id) {
            break;
        }
        let Ok(dict) = doc.get_dictionary(cur_id) else {
            break;
        };
        if let Ok(raw_box) = dict.get(key) {
            if let Ok(PdfObject::Array(arr)) = deref_pdf_obj_bounded(raw_box, doc) {
                if arr.len() == 4 {
                    if let (Some(x0), Some(y0), Some(x1), Some(y1)) = (
                        pdf_number_as_f64(&arr[0], doc),
                        pdf_number_as_f64(&arr[1], doc),
                        pdf_number_as_f64(&arr[2], doc),
                        pdf_number_as_f64(&arr[3], doc),
                    ) {
                        return Some([x0, y0, x1, y1]);
                    }
                }
            }
        }
        match dict.get(b"Parent") {
            Ok(PdfObject::Reference(parent_id)) => cur_id = *parent_id,
            _ => break,
        }
    }
    None
}

fn is_general_pdf_decompress_filter(name: &[u8]) -> bool {
    matches!(
        name,
        b"FlateDecode"
            | b"Fl"
            | b"LZWDecode"
            | b"LZW"
            | b"ASCII85Decode"
            | b"A85"
            | b"ASCIIHexDecode"
            | b"AHx"
            | b"RunLengthDecode"
            | b"RL"
    )
}

fn estimate_image_color_components(dict: &PdfDictionary, doc: &PdfDocument) -> u64 {
    let Ok(raw_cs) = dict.get(b"ColorSpace") else {
        return 4;
    };
    let Ok(cs) = deref_pdf_obj_bounded(raw_cs, doc) else {
        return 4;
    };
    match cs {
        PdfObject::Name(n) => match n.as_slice() {
            b"DeviceGray" | b"G" => 1,
            b"DeviceRGB" | b"RGB" => 3,
            b"DeviceCMYK" | b"CMYK" => 4,
            _ => 4,
        },
        PdfObject::Array(arr) => {
            let Some(first) = arr.first() else {
                return 4;
            };
            match deref_pdf_obj_bounded(first, doc) {
                Ok(PdfObject::Name(n)) if n.as_slice() == b"CalGray" => 1,
                Ok(PdfObject::Name(n)) if n.as_slice() == b"CalRGB" || n.as_slice() == b"Lab" => 3,
                Ok(PdfObject::Name(n)) if n.as_slice() == b"Indexed" || n.as_slice() == b"I" => 1,
                _ => 4,
            }
        }
        _ => 4,
    }
}

const MAX_RENDER_RESOURCE_DEPTH: usize = 32;
const MAX_RENDER_VISITED_OBJECTS: usize = 4_096;

fn resolve_page_resources_dict(doc: &PdfDocument, page_id: PdfObjectId) -> Option<&PdfDictionary> {
    let mut cur_id = page_id;
    let mut seen: HashSet<PdfObjectId> = HashSet::new();
    for _ in 0..MAX_RENDER_RESOURCE_DEPTH {
        if !seen.insert(cur_id) {
            break;
        }
        let Ok(dict) = doc.get_dictionary(cur_id) else {
            break;
        };
        if let Ok(raw_res) = dict.get(b"Resources") {
            if let Ok(PdfObject::Dictionary(res_dict)) = deref_pdf_obj_bounded(raw_res, doc) {
                return Some(res_dict);
            }
        }
        match dict.get(b"Parent") {
            Ok(PdfObject::Reference(parent_id)) => cur_id = *parent_id,
            _ => break,
        }
    }
    None
}

fn audit_single_image_stream(
    stream: &PdfStream,
    obj_id: Option<PdfObjectId>,
    doc: &PdfDocument,
    remaining_img_bytes: &mut usize,
    cached_image_sizes: &mut HashMap<PdfObjectId, usize>,
    source_ref: &str,
) -> Result<(), ConnectorError> {
    if let Some(id) = obj_id {
        if let Some(&cached_len) = cached_image_sizes.get(&id) {
            if cached_len > *remaining_img_bytes {
                return Err(ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {source_ref} page exceeded cumulative image decompression cap of {MAX_RENDER_IMAGE_DECOMPRESS_BYTES} bytes."
                )));
            }
            *remaining_img_bytes = remaining_img_bytes.saturating_sub(cached_len);
            return Ok(());
        }
    }

    let raw_w = stream.dict.get(b"Width").map_err(|_| {
        ConnectorError::Parse(format!(
            "PDF document {source_ref} image XObject missing required /Width; refusing scan render."
        ))
    })?;
    let raw_h = stream.dict.get(b"Height").map_err(|_| {
        ConnectorError::Parse(format!(
            "PDF document {source_ref} image XObject missing required /Height; refusing scan render."
        ))
    })?;
    let w = pdf_positive_u64(raw_w, doc).map_err(|reason| {
        ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} image XObject has invalid /Width ({reason}); refusing scan render."
        ))
    })?;
    let h = pdf_positive_u64(raw_h, doc).map_err(|reason| {
        ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} image XObject has invalid /Height ({reason}); refusing scan render."
        ))
    })?;
    let pixels = w.saturating_mul(h);
    if w > MAX_RENDER_IMAGE_DIMENSION_PX
        || h > MAX_RENDER_IMAGE_DIMENSION_PX
        || pixels > MAX_RENDER_IMAGE_PIXELS
    {
        return Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} image XObject dimensions ({w}x{h} px) exceed safe scan-render ceiling."
        )));
    }
    let bpc = stream
        .dict
        .get(b"BitsPerComponent")
        .ok()
        .and_then(|o| pdf_positive_u64(o, doc).ok())
        .unwrap_or(8)
        .clamp(1, 32);
    let comps = estimate_image_color_components(&stream.dict, doc);
    let est_bytes = pixels
        .saturating_mul(comps)
        .saturating_mul(bpc)
        .saturating_add(7)
        / 8;
    if est_bytes > MAX_RENDER_IMAGE_DECOMPRESS_BYTES as u64 {
        return Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} image XObject uncompressed buffer estimate ({est_bytes} bytes) exceeds safe scan-render ceiling."
        )));
    }
    let est_bytes_usize = usize::try_from(est_bytes).unwrap_or(usize::MAX);
    if est_bytes_usize > *remaining_img_bytes {
        return Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} page exceeded cumulative image decompression cap of {MAX_RENDER_IMAGE_DECOMPRESS_BYTES} bytes."
        )));
    }

    let decoded_len = if !stream.is_compressed() {
        0usize
    } else {
        let (norm_dict, norm_filters) = resolve_and_normalize_stream_dict(&stream.dict, Some(doc))
            .map_err(|reason| {
                ConnectorError::PdfLimitExceeded(format!(
                    "PDF document {source_ref} image stream has invalid filter ({reason}); refusing scan render."
                ))
            })?;
        if norm_filters.is_empty() {
            0usize
        } else {
            let general_prefix: Vec<&Vec<u8>> = norm_filters
                .iter()
                .take_while(|f| is_general_pdf_decompress_filter(f.as_slice()))
                .collect();
            if general_prefix.is_empty() {
                0usize
            } else {
                let audit_stream = if general_prefix.len() == norm_filters.len() {
                    PdfStream::new(norm_dict, stream.content.clone())
                } else {
                    let mut prefix_dict = norm_dict.clone();
                    if general_prefix.len() == 1 {
                        prefix_dict.set("Filter", PdfObject::Name(general_prefix[0].clone()));
                    } else {
                        prefix_dict.set(
                            "Filter",
                            PdfObject::Array(
                                general_prefix
                                    .iter()
                                    .map(|f| PdfObject::Name((*f).clone()))
                                    .collect(),
                            ),
                        );
                    }
                    match norm_dict.get(b"DecodeParms") {
                        Ok(PdfObject::Array(dp_arr)) if !dp_arr.is_empty() => {
                            let sliced: Vec<PdfObject> =
                                dp_arr.iter().take(general_prefix.len()).cloned().collect();
                            if sliced.is_empty() {
                                prefix_dict.remove(b"DecodeParms");
                            } else {
                                prefix_dict.set("DecodeParms", PdfObject::Array(sliced));
                            }
                        }
                        _ => {
                            prefix_dict.remove(b"DecodeParms");
                        }
                    }
                    PdfStream::new(prefix_dict, stream.content.clone())
                };
                let decoded = decompress_stream_for_audit(
                    &audit_stream,
                    doc,
                    *remaining_img_bytes,
                    source_ref,
                    MAX_RENDER_IMAGE_DECOMPRESS_BYTES,
                )?;
                decoded.len()
            }
        }
    };

    let charged_bytes = decoded_len.max(est_bytes_usize);
    if charged_bytes > *remaining_img_bytes {
        return Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} page exceeded cumulative image decompression cap of {MAX_RENDER_IMAGE_DECOMPRESS_BYTES} bytes."
        )));
    }
    if let Some(id) = obj_id {
        cached_image_sizes.insert(id, charged_bytes);
    }
    *remaining_img_bytes = remaining_img_bytes.saturating_sub(charged_bytes);
    Ok(())
}

fn resolve_dict_obj<'a>(
    obj: &'a PdfObject,
    doc: &'a PdfDocument,
) -> Option<(Option<PdfObjectId>, &'a PdfDictionary)> {
    match obj {
        PdfObject::Reference(id) => {
            let mut cur_id = *id;
            let mut seen = HashSet::new();
            for _ in 0..MAX_RENDER_RESOURCE_DEPTH {
                if !seen.insert(cur_id) {
                    return None;
                }
                match doc.objects.get(&cur_id)? {
                    PdfObject::Reference(next_id) => cur_id = *next_id,
                    PdfObject::Dictionary(d) => return Some((Some(cur_id), d)),
                    _ => return None,
                }
            }
            None
        }
        PdfObject::Dictionary(d) => Some((None, d)),
        _ => None,
    }
}

fn resolve_stream_obj<'a>(
    obj: &'a PdfObject,
    doc: &'a PdfDocument,
) -> Option<(Option<PdfObjectId>, &'a PdfStream)> {
    match obj {
        PdfObject::Reference(id) => {
            let mut cur_id = *id;
            let mut seen = HashSet::new();
            for _ in 0..MAX_RENDER_RESOURCE_DEPTH {
                if !seen.insert(cur_id) {
                    return None;
                }
                match doc.objects.get(&cur_id)? {
                    PdfObject::Reference(next_id) => cur_id = *next_id,
                    PdfObject::Stream(s) => return Some((Some(cur_id), s)),
                    _ => return None,
                }
            }
            None
        }
        PdfObject::Stream(s) => Some((None, s)),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_render_stream_obj(
    obj: &PdfObject,
    doc: &PdfDocument,
    remaining_img_bytes: &mut usize,
    cached_image_sizes: &mut HashMap<PdfObjectId, usize>,
    visited_on_page: &mut HashSet<PdfObjectId>,
    visited_count: &mut usize,
    depth: usize,
    source_ref: &str,
) -> Result<(), ConnectorError> {
    if depth > MAX_RENDER_RESOURCE_DEPTH {
        return Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} resource/XObject nesting exceeded safe scan-render depth ({MAX_RENDER_RESOURCE_DEPTH})."
        )));
    }
    let Some((obj_id, stream)) = resolve_stream_obj(obj, doc) else {
        return Ok(());
    };
    if let Some(id) = obj_id {
        if !visited_on_page.insert(id) {
            return Ok(());
        }
    }
    *visited_count = visited_count.saturating_add(1);
    if *visited_count > MAX_RENDER_VISITED_OBJECTS {
        return Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} page references more than {MAX_RENDER_VISITED_OBJECTS} resource streams; refusing scan render."
        )));
    }

    if is_image_stream(stream, doc) {
        audit_single_image_stream(
            stream,
            obj_id,
            doc,
            remaining_img_bytes,
            cached_image_sizes,
            source_ref,
        )?;
        for mask_key in [b"SMask".as_slice(), b"Mask".as_slice()] {
            if let Ok(mask_obj) = stream.dict.get(mask_key) {
                walk_render_stream_obj(
                    mask_obj,
                    doc,
                    remaining_img_bytes,
                    cached_image_sizes,
                    visited_on_page,
                    visited_count,
                    depth + 1,
                    source_ref,
                )?;
            }
        }
    } else if let Ok(raw_sub_res) = stream.dict.get(b"Resources") {
        if let Ok(PdfObject::Dictionary(sub_res)) = deref_pdf_obj_bounded(raw_sub_res, doc) {
            walk_render_resources_dict(
                sub_res,
                doc,
                remaining_img_bytes,
                cached_image_sizes,
                visited_on_page,
                visited_count,
                depth + 1,
                source_ref,
            )?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_render_resources_dict(
    res_dict: &PdfDictionary,
    doc: &PdfDocument,
    remaining_img_bytes: &mut usize,
    cached_image_sizes: &mut HashMap<PdfObjectId, usize>,
    visited_on_page: &mut HashSet<PdfObjectId>,
    visited_count: &mut usize,
    depth: usize,
    source_ref: &str,
) -> Result<(), ConnectorError> {
    if depth > MAX_RENDER_RESOURCE_DEPTH {
        return Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} resource dictionary nesting exceeded safe scan-render depth ({MAX_RENDER_RESOURCE_DEPTH})."
        )));
    }
    for container_key in [b"XObject".as_slice(), b"Pattern".as_slice()] {
        if let Ok(raw_map) = res_dict.get(container_key) {
            if let Ok(PdfObject::Dictionary(entries)) = deref_pdf_obj_bounded(raw_map, doc) {
                for (_, entry_obj) in entries.iter() {
                    walk_render_stream_obj(
                        entry_obj,
                        doc,
                        remaining_img_bytes,
                        cached_image_sizes,
                        visited_on_page,
                        visited_count,
                        depth + 1,
                        source_ref,
                    )?;
                }
            }
        }
    }

    if let Ok(raw_extgstate) = res_dict.get(b"ExtGState") {
        if let Ok(PdfObject::Dictionary(ext_entries)) = deref_pdf_obj_bounded(raw_extgstate, doc) {
            for (_, gs_obj) in ext_entries.iter() {
                let Some((gs_id, gs_dict)) = resolve_dict_obj(gs_obj, doc) else {
                    continue;
                };
                if let Some(id) = gs_id {
                    if !visited_on_page.insert(id) {
                        continue;
                    }
                }
                *visited_count = visited_count.saturating_add(1);
                if *visited_count > MAX_RENDER_VISITED_OBJECTS {
                    return Err(ConnectorError::PdfLimitExceeded(format!(
                        "PDF document {source_ref} page references more than {MAX_RENDER_VISITED_OBJECTS} resource objects; refusing scan render."
                    )));
                }
                if let Ok(raw_smask) = gs_dict.get(b"SMask") {
                    if let Some((smask_id, smask_dict)) = resolve_dict_obj(raw_smask, doc) {
                        if let Some(id) = smask_id {
                            if !visited_on_page.insert(id) {
                                continue;
                            }
                        }
                        *visited_count = visited_count.saturating_add(1);
                        if *visited_count > MAX_RENDER_VISITED_OBJECTS {
                            return Err(ConnectorError::PdfLimitExceeded(format!(
                                "PDF document {source_ref} page references more than {MAX_RENDER_VISITED_OBJECTS} resource objects; refusing scan render."
                            )));
                        }
                        if let Ok(group_obj) = smask_dict.get(b"G") {
                            walk_render_stream_obj(
                                group_obj,
                                doc,
                                remaining_img_bytes,
                                cached_image_sizes,
                                visited_on_page,
                                visited_count,
                                depth + 1,
                                source_ref,
                            )?;
                        }
                    }
                }
            }
        }
    }

    if let Ok(raw_fonts) = res_dict.get(b"Font") {
        if let Ok(PdfObject::Dictionary(font_entries)) = deref_pdf_obj_bounded(raw_fonts, doc) {
            for (_, font_obj) in font_entries.iter() {
                let Some((font_id, font_dict)) = resolve_dict_obj(font_obj, doc) else {
                    continue;
                };
                let is_type3 = font_dict
                    .get(b"Subtype")
                    .ok()
                    .and_then(|o| deref_pdf_obj_bounded(o, doc).ok())
                    .is_some_and(|o| matches!(o, PdfObject::Name(n) if n.as_slice() == b"Type3"));
                if !is_type3 && !font_dict.has(b"CharProcs") && !font_dict.has(b"Resources") {
                    continue;
                }
                if let Some(id) = font_id {
                    if !visited_on_page.insert(id) {
                        continue;
                    }
                }
                *visited_count = visited_count.saturating_add(1);
                if *visited_count > MAX_RENDER_VISITED_OBJECTS {
                    return Err(ConnectorError::PdfLimitExceeded(format!(
                        "PDF document {source_ref} page references more than {MAX_RENDER_VISITED_OBJECTS} resource objects; refusing scan render."
                    )));
                }
                if let Ok(raw_font_res) = font_dict.get(b"Resources") {
                    if let Ok(PdfObject::Dictionary(font_res)) =
                        deref_pdf_obj_bounded(raw_font_res, doc)
                    {
                        walk_render_resources_dict(
                            font_res,
                            doc,
                            remaining_img_bytes,
                            cached_image_sizes,
                            visited_on_page,
                            visited_count,
                            depth + 1,
                            source_ref,
                        )?;
                    }
                }
                if let Ok(raw_char_procs) = font_dict.get(b"CharProcs") {
                    if let Ok(PdfObject::Dictionary(char_procs)) =
                        deref_pdf_obj_bounded(raw_char_procs, doc)
                    {
                        for (_, glyph_obj) in char_procs.iter() {
                            walk_render_stream_obj(
                                glyph_obj,
                                doc,
                                remaining_img_bytes,
                                cached_image_sizes,
                                visited_on_page,
                                visited_count,
                                depth + 1,
                                source_ref,
                            )?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_page_annotation_appearances(
    page_dict: &PdfDictionary,
    doc: &PdfDocument,
    remaining_img_bytes: &mut usize,
    cached_image_sizes: &mut HashMap<PdfObjectId, usize>,
    visited_on_page: &mut HashSet<PdfObjectId>,
    visited_count: &mut usize,
    source_ref: &str,
) -> Result<(), ConnectorError> {
    let Ok(raw_annots) = page_dict.get(b"Annots") else {
        return Ok(());
    };
    let Ok(PdfObject::Array(annots)) = deref_pdf_obj_bounded(raw_annots, doc) else {
        return Ok(());
    };
    for annot_obj in annots {
        let Ok(PdfObject::Dictionary(annot_dict)) = deref_pdf_obj_bounded(annot_obj, doc) else {
            continue;
        };
        let Ok(raw_ap) = annot_dict.get(b"AP") else {
            continue;
        };
        let Ok(PdfObject::Dictionary(ap_dict)) = deref_pdf_obj_bounded(raw_ap, doc) else {
            continue;
        };
        for ap_key in [b"N".as_slice(), b"R".as_slice(), b"D".as_slice()] {
            let Ok(ap_entry) = ap_dict.get(ap_key) else {
                continue;
            };
            if resolve_stream_obj(ap_entry, doc).is_some() {
                walk_render_stream_obj(
                    ap_entry,
                    doc,
                    remaining_img_bytes,
                    cached_image_sizes,
                    visited_on_page,
                    visited_count,
                    1,
                    source_ref,
                )?;
            } else if let Ok(PdfObject::Dictionary(sub_states)) =
                deref_pdf_obj_bounded(ap_entry, doc)
            {
                for (_, state_obj) in sub_states.iter() {
                    walk_render_stream_obj(
                        state_obj,
                        doc,
                        remaining_img_bytes,
                        cached_image_sizes,
                        visited_on_page,
                        visited_count,
                        1,
                        source_ref,
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// Mandatory bounded PDF pre-audit executed BEFORE spawning `pdftoppm` (`CLI-01`, `REV-R04`).
///
/// Enforces:
/// 1. Full `audit_pdf_before_pdftotext` (`/XRef`, `/ObjStm`, `/Contents`, `/Form`, `/ToUnicode`).
/// 2. Page `/MediaBox` (and `/CropBox`) rasterized pixel dimension and area ceilings at `dpi`.
/// 3. Per-target-page `/Subtype /Image` XObject pixel dimensions, uncompressed pixel buffer
///    estimate, and bounded decompression audit (`MAX_RENDER_IMAGE_DECOMPRESS_BYTES` per rendered
///    page) across `/Resources` (`/XObject`, `/Pattern`), nested `/Form` sub-resources, `/SMask` /
///    `/Mask`, and annotation `/AP` streams, so multi-page scanned PDFs never fail falsely on
///    unrequested pages while image bombs on requested pages are rejected before `pdftoppm`.
pub fn audit_pdf_for_scan_render(
    raw_bytes: &[u8],
    source_ref: &str,
    target_pages: &[usize],
    dpi: u32,
    max_pdf_pages: usize,
) -> Result<(), ConnectorError> {
    let eff_max_pages = max_pdf_pages.max(1);
    let doc = audit_pdf_before_pdftotext_inner(
        raw_bytes,
        source_ref,
        eff_max_pages,
        MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES,
        true,
    )?
    .ok_or_else(|| {
        ConnectorError::Parse(format!(
            "PDF document {source_ref} failed strict structural parse for scan render; refusing pdftoppm."
        ))
    })?;

    let eff_dpi = f64::from(dpi.clamp(72, 300));
    let pages_map = doc.get_pages();
    let wanted_set: Option<HashSet<u32>> = if target_pages.is_empty() {
        None
    } else {
        Some(
            target_pages
                .iter()
                .filter_map(|&p| u32::try_from(p).ok())
                .collect(),
        )
    };

    let mut cached_image_sizes: HashMap<PdfObjectId, usize> = HashMap::new();

    if pages_map.is_empty() {
        return Err(ConnectorError::Parse(format!(
            "PDF document {source_ref} has no resolvable pages in /Pages tree for scan render; refusing pdftoppm."
        )));
    }

    for (&pno, &page_id) in &pages_map {
        if let Some(ref wanted) = wanted_set {
            if !wanted.contains(&pno) {
                continue;
            }
        }
        for box_key in [b"MediaBox".as_slice(), b"CropBox".as_slice()] {
            if let Some([x0, y0, x1, y1]) = resolve_page_box_rect(&doc, page_id, box_key) {
                let w_pt = (x1 - x0).abs();
                let h_pt = (y1 - y0).abs();
                let px_w = w_pt * (eff_dpi / 72.0);
                let px_h = h_pt * (eff_dpi / 72.0);
                let area = px_w * px_h;
                if !px_w.is_finite()
                    || !px_h.is_finite()
                    || !area.is_finite()
                    || px_w > MAX_RENDER_PAGE_DIMENSION_PX
                    || px_h > MAX_RENDER_PAGE_DIMENSION_PX
                    || area > MAX_RENDER_PAGE_PIXELS
                {
                    return Err(ConnectorError::PdfLimitExceeded(format!(
                        "PDF document {source_ref} page {pno} raster dimensions ({px_w:.0}x{px_h:.0} px at {eff_dpi:.0} DPI) exceed safe scan-render ceiling."
                    )));
                }
            }
        }

        // REV-R04: Enforce `MAX_RENDER_IMAGE_DECOMPRESS_BYTES` per rendered target page across
        // reachable `/Image` XObjects (matching per-page `pdftoppm -f pno -l pno` execution).
        let mut page_remaining_img_bytes = MAX_RENDER_IMAGE_DECOMPRESS_BYTES;
        let mut visited_on_page: HashSet<PdfObjectId> = HashSet::new();
        let mut visited_count = 0usize;
        if let Some(res_dict) = resolve_page_resources_dict(&doc, page_id) {
            walk_render_resources_dict(
                res_dict,
                &doc,
                &mut page_remaining_img_bytes,
                &mut cached_image_sizes,
                &mut visited_on_page,
                &mut visited_count,
                0,
                source_ref,
            )?;
        }
        if let Ok(page_dict) = doc.get_dictionary(page_id) {
            walk_page_annotation_appearances(
                page_dict,
                &doc,
                &mut page_remaining_img_bytes,
                &mut cached_image_sizes,
                &mut visited_on_page,
                &mut visited_count,
                source_ref,
            )?;
        }
    }

    Ok(())
}

/// Drop guard that ensures a spawned subprocess is always killed and reaped on any exit path.
struct ChildProcessGuard {
    child: std::process::Child,
    reaped: bool,
}

impl ChildProcessGuard {
    fn new(child: std::process::Child) -> Self {
        Self {
            child,
            reaped: false,
        }
    }

    fn kill_and_reap(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = true;
        }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        let res = self.child.try_wait()?;
        if res.is_some() {
            self.reaped = true;
        }
        Ok(res)
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

fn build_pdftotext_command(last_page_arg: &str) -> Command {
    let mut cmd = {
        #[cfg(target_os = "linux")]
        {
            if *PRLIMIT_AVAILABLE {
                let mut c = Command::new("prlimit");
                c.arg(format!("--as={PDFTOTEXT_RLIMIT_AS_BYTES}"))
                    .arg("--")
                    .arg("pdftotext");
                c
            } else {
                Command::new("pdftotext")
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Command::new("pdftotext")
        }
    };
    // Safe direct exec with no shell interpolation; `- -` reads raw PDF bytes from stdin
    // (zero `/tmp` raw PII writes) and emits UTF-8 text to stdout, bounded up-front by `-f 1 -l <cap+1>`.
    cmd.arg("-layout")
        .arg("-enc")
        .arg("UTF-8")
        .arg("-f")
        .arg("1")
        .arg("-l")
        .arg(last_page_arg)
        .arg("-")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd
}

fn run_pdftotext_fallback(
    raw_bytes: &[u8],
    source_ref: &str,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
) -> Result<Vec<PdfPage>, ConnectorError> {
    run_pdftotext_fallback_with_decompress_cap(
        raw_bytes,
        source_ref,
        max_pdf_pages,
        max_pdf_chars,
        MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES,
    )
}

fn run_pdftotext_fallback_with_decompress_cap(
    raw_bytes: &[u8],
    source_ref: &str,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    max_decompress_bytes: usize,
) -> Result<Vec<PdfPage>, ConnectorError> {
    // Mandatory bounded decompression pre-audit BEFORE invoking external `pdftotext`.
    audit_pdf_before_pdftotext(raw_bytes, source_ref, max_pdf_pages, max_decompress_bytes)?;

    let last_page_arg = max_pdf_pages.saturating_add(1).to_string();
    let child = build_pdftotext_command(&last_page_arg).spawn()?;

    let max_stdout_bytes = ((max_pdf_chars.saturating_mul(4)).saturating_add(4096) as u64)
        .min(MAX_PDFTOTEXT_STDOUT_BYTES);

    let (status, stdout_buf, stdout_hit_cap) = std::thread::scope(
        |scope| -> Result<(std::process::ExitStatus, Vec<u8>, bool), ConnectorError> {
            // Declared first so on ANY early return/error its Drop kills & reaps `pdftotext`
            // (closing both pipe ends) BEFORE `std::thread::scope` joins the I/O threads.
            let mut child_guard = ChildProcessGuard::new(child);
            let stdin_pipe = child_guard.child.stdin.take();
            let stdout_pipe = child_guard.child.stdout.take();

            let writer_handle = stdin_pipe.map(|mut stdin| {
                scope.spawn(move || {
                    match stdin.write_all(raw_bytes) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                        Err(e) => return Err(e),
                    }
                    drop(stdin);
                    Ok(())
                })
            });

            let stdout_exceeded = Arc::new(AtomicBool::new(false));
            let stdout_exceeded_worker = Arc::clone(&stdout_exceeded);
            let reader_handle = stdout_pipe.map(|stdout| {
                scope.spawn(move || {
                    let mut buf = Vec::new();
                    let res = stdout
                        .take(max_stdout_bytes.saturating_add(1))
                        .read_to_end(&mut buf);
                    if buf.len() as u64 > max_stdout_bytes {
                        stdout_exceeded_worker.store(true, Ordering::SeqCst);
                    }
                    res.map(|_| buf)
                })
            });

            let deadline = Instant::now() + pdftotext_timeout();
            let status = loop {
                if stdout_exceeded.load(Ordering::SeqCst) {
                    child_guard.kill_and_reap();
                    return Err(ConnectorError::PdfLimitExceeded(format!(
                        "PDF document {source_ref} pdftotext output exceeded stdout cap ({max_stdout_bytes} bytes)."
                    )));
                }
                match child_guard.try_wait()? {
                    Some(st) => break st,
                    None => {
                        if Instant::now() >= deadline {
                            child_guard.kill_and_reap();
                            return Err(ConnectorError::Timeout(format!(
                                "pdftotext timed out on {source_ref}"
                            )));
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            };

            let writer_res = writer_handle.map(|h| h.join());
            let stdout_buf = match reader_handle {
                Some(h) => match h.join() {
                    Ok(Ok(buf)) => buf,
                    Ok(Err(e)) => return Err(ConnectorError::Io(e)),
                    Err(_) => {
                        return Err(ConnectorError::Parse(format!(
                            "pdftotext stdout reader panicked on {source_ref}"
                        )));
                    }
                },
                None => Vec::new(),
            };

            if let Some(res) = writer_res {
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) if status.success() => return Err(ConnectorError::Io(e)),
                    Ok(Err(_)) => {}
                    Err(_) => {
                        return Err(ConnectorError::Parse(format!(
                            "pdftotext stdin writer panicked on {source_ref}"
                        )));
                    }
                }
            }

            let hit_cap = stdout_exceeded.load(Ordering::SeqCst);
            Ok((status, stdout_buf, hit_cap))
        },
    )?;

    if stdout_hit_cap || stdout_buf.len() as u64 > max_stdout_bytes {
        return Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} pdftotext output exceeded stdout cap ({max_stdout_bytes} bytes)."
        )));
    }

    if !status.success() {
        return Err(ConnectorError::Parse(format!(
            "pdftotext failed with exit status {status} on {source_ref}"
        )));
    }

    let full_text = String::from_utf8_lossy(&stdout_buf);
    // pdftotext separates pages with ASCII form-feed `\x0c` (and emits a trailing `\x0c`).
    let mut raw_pages: Vec<&str> = full_text.split('\u{000c}').collect();
    if raw_pages.len() > 1 && raw_pages.last().is_some_and(|p| p.trim().is_empty()) {
        raw_pages.pop();
    }
    if raw_pages.len() > max_pdf_pages {
        return Err(ConnectorError::PdfLimitExceeded(format!(
            "PDF document {source_ref} has {} pages, exceeding cap of {max_pdf_pages} pages.",
            raw_pages.len()
        )));
    }

    let mut pages = Vec::with_capacity(raw_pages.len());
    let mut total_chars = 0usize;
    for (idx, p) in raw_pages.into_iter().enumerate() {
        let cleaned = p.trim().to_string();
        total_chars = total_chars.saturating_add(cleaned.chars().count());
        if total_chars > max_pdf_chars {
            return Err(ConnectorError::PdfLimitExceeded(format!(
                "PDF document {source_ref} extracted text exceeded cap of {max_pdf_chars} characters."
            )));
        }
        pages.push(PdfPage {
            page: idx + 1,
            raw_text: cleaned,
        });
    }
    Ok(pages)
}

/// Extract PDF text page-by-page along with the extractor name (`"pdftotext"` or `"lopdf"`).
pub fn extract_pdf_pages_with_extractor(
    raw_bytes: &[u8],
    source_ref: &str,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    allow_pdftotext_fallback: Option<bool>,
) -> Result<(Vec<PdfPage>, &'static str), ConnectorError> {
    let fallback_allowed = pdftotext_fallback_enabled(allow_pdftotext_fallback);
    let require_pdftotext = require_pdftotext_env() && fallback_allowed;
    if fallback_allowed && has_pdf_magic(raw_bytes) {
        match run_pdftotext_fallback(raw_bytes, source_ref, max_pdf_pages, max_pdf_chars) {
            Ok(fb_pages) if !pdf_text_looks_empty_or_garbled(&fb_pages) => {
                tracing::debug!(
                    source = source_ref,
                    pages = fb_pages.len(),
                    "Extracted layout-preserving PDF text via pdftotext"
                );
                return Ok((fb_pages, "pdftotext"));
            }
            Err(ConnectorError::PdfLimitExceeded(msg)) => {
                return Err(ConnectorError::PdfLimitExceeded(msg));
            }
            Err(ConnectorError::Timeout(msg)) => {
                return Err(ConnectorError::Timeout(msg));
            }
            Ok(_) => {
                if require_pdftotext {
                    return Err(ConnectorError::Parse(format!(
                        "AIWATCHDOGS_REQUIRE_PDFTOTEXT is set, but pdftotext returned empty or garbled output on {source_ref}."
                    )));
                }
                tracing::warn!(
                    source = source_ref,
                    "pdftotext produced empty/garbled output; falling back to pure-Rust lopdf extractor"
                );
            }
            Err(err) => {
                if require_pdftotext {
                    return Err(ConnectorError::Parse(format!(
                        "AIWATCHDOGS_REQUIRE_PDFTOTEXT is set, but pdftotext failed on {source_ref}: {err}"
                    )));
                }
                tracing::warn!(
                    source = source_ref,
                    error = %err,
                    "pdftotext unavailable or failed; falling back to pure-Rust lopdf extractor (install poppler-utils for layout-preserving table extraction)"
                );
            }
        }
    }

    let pages = extract_pdf_pages_pure_rust(raw_bytes, source_ref, max_pdf_pages, max_pdf_chars)?;
    Ok((pages, "lopdf"))
}

/// Extract PDF text page-by-page, preferring `pdftotext -layout` (no shell!) when enabled and
/// installed so columnar budget/government tables preserve row alignment, and falling back to
/// pure Rust `lopdf` when `pdftotext` is disabled, unavailable, or returns empty/garbled output.
pub fn extract_pdf_pages_with_fallback(
    raw_bytes: &[u8],
    source_ref: &str,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    allow_pdftotext_fallback: Option<bool>,
) -> Result<Vec<PdfPage>, ConnectorError> {
    let (pages, _) = extract_pdf_pages_with_extractor(
        raw_bytes,
        source_ref,
        max_pdf_pages,
        max_pdf_chars,
        allow_pdftotext_fallback,
    )?;
    Ok(pages)
}

/// Decode a PDF XMP `/Metadata` stream payload into inspectable text strings.
/// Returns `None` (fail closed) if NUL-bearing bytes cannot be decoded without embedded NULs.
fn decode_pdf_metadata_stream_bytes(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if bytes.starts_with(&[0xff, 0xfe, 0x00, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0xfe, 0xff])
    {
        return None;
    }
    if let Some(rest) = bytes.strip_prefix(&[0xfe, 0xff]) {
        let s = decode_utf16_be(rest);
        return (!s.contains('\0')).then(|| vec![s]);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xff, 0xfe]) {
        let s = decode_utf16_le(rest);
        return (!s.contains('\0')).then(|| vec![s]);
    }
    if bytes.contains(&0u8) {
        let le = decode_utf16_le(bytes);
        let be = decode_utf16_be(bytes);
        let mut out = Vec::new();
        if !le.contains('\0') {
            out.push(le);
        }
        if !be.contains('\0') {
            out.push(be);
        }
        return (!out.is_empty()).then_some(out);
    }
    Some(vec![decode_text_bytes(bytes)])
}

/// Result of inspecting a PDF's metadata (`/Info`, `/Metadata` XMP streams) and supplemental
/// text-bearing / attachment structures (`/Annots`, `/Outlines`, `/AcroForm`, `/EmbeddedFiles`,
/// `/AF`, `/OpenAction`, `/Names -> /JavaScript`) for pre-cache DPDP PII gating.
pub(crate) struct PdfMetadataInspectResult {
    pub(crate) strings: Vec<String>,
    /// True when the PDF contains embedded files / file attachments or unscannable image
    /// streams inside supplemental structures that must fail closed (refuse raw caching) even
    /// when no plaintext PII string matched.
    pub(crate) must_fail_closed: bool,
}

struct PdfMetadataWalkState<'a> {
    doc: &'a PdfDocument,
    vals: Vec<String>,
    remaining_stream_bytes: usize,
    total_text_bytes: usize,
    visited_nodes: usize,
    seen_streams: HashSet<PdfObjectId>,
    must_fail_closed: bool,
}

impl PdfMetadataWalkState<'_> {
    const MAX_WALK_DEPTH: usize = 32;
    const MAX_WALK_NODES: usize = 16_384;

    fn push_text(&mut self, text: String) -> Option<()> {
        if text.is_empty() {
            return Some(());
        }
        self.total_text_bytes = self.total_text_bytes.saturating_add(text.len());
        if self.total_text_bytes > MAX_PDF_METADATA_STREAM_BYTES {
            return None;
        }
        self.vals.push(text);
        Some(())
    }

    fn inspect_stream(
        &mut self,
        stream: &PdfStream,
        stream_id: Option<PdfObjectId>,
        allow_binary_opaque_embedded: bool,
    ) -> Option<()> {
        if let Some(id) = stream_id {
            if !self.seen_streams.insert(id) {
                return Some(());
            }
        }
        if let Ok(raw_subtype) = stream.dict.get(b"Subtype") {
            match deref_pdf_obj_bounded(raw_subtype, self.doc) {
                Ok(PdfObject::Name(n)) if n.as_slice() == b"Image" => {
                    self.must_fail_closed = true;
                    return Some(());
                }
                Ok(PdfObject::Name(_)) | Ok(PdfObject::Null) => {}
                _ => {
                    self.must_fail_closed = true;
                    return Some(());
                }
            }
        }
        let raw_bytes: Vec<u8> = if stream.is_compressed() {
            let (norm_dict, norm_filters) =
                resolve_and_normalize_stream_dict(&stream.dict, Some(self.doc)).ok()?;
            if norm_filters.is_empty() {
                if stream.content.len() > self.remaining_stream_bytes {
                    return None;
                }
                stream.content.clone()
            } else {
                let norm_stream = PdfStream::new(norm_dict, stream.content.clone());
                norm_stream
                    .decompressed_content_with_limit(self.remaining_stream_bytes)
                    .ok()?
            }
        } else {
            if stream.content.len() > self.remaining_stream_bytes {
                return None;
            }
            stream.content.clone()
        };
        self.remaining_stream_bytes = self.remaining_stream_bytes.checked_sub(raw_bytes.len())?;
        if let Some(decoded_parts) = decode_pdf_metadata_stream_bytes(&raw_bytes) {
            for part in decoded_parts {
                self.push_text(part)?;
            }
            Some(())
        } else if allow_binary_opaque_embedded {
            // Embedded binary file (e.g. PNG/ZIP with NULs): still check UTF-8 lossy / NUL-stripped
            // text for plaintext PII if within budget, and ensure caller fails closed.
            self.must_fail_closed = true;
            let lossy = decode_text_bytes(&raw_bytes);
            if !lossy.is_empty()
                && self.total_text_bytes.saturating_add(lossy.len())
                    <= MAX_PDF_METADATA_STREAM_BYTES
            {
                self.push_text(lossy)?;
            }
            Some(())
        } else {
            None
        }
    }

    fn inspect_metadata_stream_obj(&mut self, meta_obj: &PdfObject) -> Option<()> {
        let mut cur = meta_obj;
        let mut chain_seen = HashSet::new();
        let mut last_id = None;
        while let PdfObject::Reference(id) = cur {
            if !chain_seen.insert(*id) || chain_seen.len() > Self::MAX_WALK_DEPTH {
                return None;
            }
            last_id = Some(*id);
            cur = self.doc.get_object(*id).ok()?;
        }
        match cur {
            PdfObject::Null => Some(()),
            PdfObject::Stream(st) => self.inspect_stream(st, last_id, false),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_object(
        &mut self,
        obj: &PdfObject,
        depth: usize,
        strict_cycles: bool,
        skip_backpointers: bool,
        in_embedded_context: bool,
        active_refs: &mut HashSet<PdfObjectId>,
        visited_refs: &mut HashSet<PdfObjectId>,
    ) -> Option<()> {
        if depth > Self::MAX_WALK_DEPTH {
            return None;
        }
        self.visited_nodes = self.visited_nodes.saturating_add(1);
        if self.visited_nodes > Self::MAX_WALK_NODES {
            return None;
        }
        match obj {
            PdfObject::Reference(_) => {
                // Follow multi-hop Reference -> Reference chains boundedly, failing closed on
                // direct reference cycles, dangling references, or >32 hops.
                let mut cur = obj;
                let mut chain_seen: HashSet<PdfObjectId> = HashSet::new();
                let mut final_id: Option<PdfObjectId> = None;
                while let PdfObject::Reference(id) = cur {
                    if !chain_seen.insert(*id) || chain_seen.len() > Self::MAX_WALK_DEPTH {
                        return None;
                    }
                    if strict_cycles && active_refs.contains(id) {
                        return None;
                    }
                    final_id = Some(*id);
                    cur = self.doc.get_object(*id).ok()?;
                }
                let id = final_id?;
                if !strict_cycles && !visited_refs.insert(id) {
                    return Some(());
                }
                if strict_cycles {
                    if !active_refs.insert(id) {
                        return None;
                    }
                    if !visited_refs.insert(id) {
                        active_refs.remove(&id);
                        return Some(());
                    }
                }
                let res = match cur {
                    PdfObject::Stream(st) => {
                        self.walk_dict(
                            &st.dict,
                            depth + 1,
                            strict_cycles,
                            skip_backpointers,
                            in_embedded_context,
                            active_refs,
                            visited_refs,
                        )?;
                        self.inspect_stream(st, Some(id), in_embedded_context)
                    }
                    other => self.walk_object(
                        other,
                        depth + 1,
                        strict_cycles,
                        skip_backpointers,
                        in_embedded_context,
                        active_refs,
                        visited_refs,
                    ),
                };
                if strict_cycles {
                    active_refs.remove(&id);
                }
                res
            }
            PdfObject::String(bytes, _) => {
                let parts = decode_pdf_metadata_stream_bytes(bytes)?;
                for part in parts {
                    self.push_text(part)?;
                }
                Some(())
            }
            PdfObject::Name(bytes) => self.push_text(String::from_utf8_lossy(bytes).into_owned()),
            PdfObject::Array(arr) => {
                for item in arr {
                    self.walk_object(
                        item,
                        depth + 1,
                        strict_cycles,
                        skip_backpointers,
                        in_embedded_context,
                        active_refs,
                        visited_refs,
                    )?;
                }
                Some(())
            }
            PdfObject::Dictionary(dict) => self.walk_dict(
                dict,
                depth,
                strict_cycles,
                skip_backpointers,
                in_embedded_context,
                active_refs,
                visited_refs,
            ),
            PdfObject::Stream(st) => {
                self.walk_dict(
                    &st.dict,
                    depth + 1,
                    strict_cycles,
                    skip_backpointers,
                    in_embedded_context,
                    active_refs,
                    visited_refs,
                )?;
                self.inspect_stream(st, None, in_embedded_context)
            }
            PdfObject::Null
            | PdfObject::Boolean(_)
            | PdfObject::Integer(_)
            | PdfObject::Real(_) => Some(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_dict(
        &mut self,
        dict: &PdfDictionary,
        depth: usize,
        strict_cycles: bool,
        skip_backpointers: bool,
        in_embedded_context: bool,
        active_refs: &mut HashSet<PdfObjectId>,
        visited_refs: &mut HashSet<PdfObjectId>,
    ) -> Option<()> {
        if skip_backpointers
            && (dict.has_type(b"Page")
                || dict.has_type(b"Pages")
                || dict.has_type(b"Catalog")
                || dict.has_type(b"Font"))
        {
            return Some(());
        }
        let dict_is_embedded = in_embedded_context
            || dict.has_type(b"Filespec")
            || dict.has_type(b"EmbeddedFile")
            || dict.has(b"EF")
            || dict.get(b"Subtype").ok().is_some_and(|sub| {
                matches!(
                    deref_pdf_obj_bounded(sub, self.doc),
                    Ok(PdfObject::Name(n)) if n.as_slice() == b"FileAttachment"
                )
            });
        if dict_is_embedded {
            self.must_fail_closed = true;
        }
        for (k, v) in dict.iter() {
            if skip_backpointers && matches!(k.as_slice(), b"P" | b"Parent" | b"Prev") {
                continue;
            }
            self.push_text(String::from_utf8_lossy(k).into_owned())?;
            let child_embedded = dict_is_embedded || matches!(k.as_slice(), b"EF" | b"FS" | b"AF");
            self.walk_object(
                v,
                depth + 1,
                strict_cycles,
                skip_backpointers,
                child_embedded,
                active_refs,
                visited_refs,
            )?;
        }
        Some(())
    }
}

/// Extract PDF `/Info` dictionary string values, `/Root -> /Metadata` (plus object-level
/// `/Metadata`) XMP streams, and supplemental text-bearing structures (`/Annots`, `/Outlines`,
/// `/AcroForm`, `/EmbeddedFiles`, `/AF`, `/OpenAction`, `/Names -> /JavaScript`) for pre-cache
/// DPDP PII inspection.
/// Returns `None` on load/decompression/cycle/cap failure so callers fail closed.
pub(crate) fn inspect_pdf_metadata_and_structures(
    raw_bytes: &[u8],
) -> Option<PdfMetadataInspectResult> {
    inspect_pdf_metadata_and_structures_with_cap(raw_bytes, MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES)
}

pub(crate) fn inspect_pdf_metadata_and_structures_with_cap(
    raw_bytes: &[u8],
    max_decompress_bytes: usize,
) -> Option<PdfMetadataInspectResult> {
    let (doc, load_decompressed_bytes) =
        load_pdf_document_bounded(raw_bytes, "<metadata>", max_decompress_bytes).ok()?;
    let remaining_stream_bytes = max_decompress_bytes
        .saturating_sub(load_decompressed_bytes)
        .min(MAX_PDF_METADATA_STREAM_BYTES);

    let mut state = PdfMetadataWalkState {
        doc: &doc,
        vals: Vec::new(),
        remaining_stream_bytes,
        total_text_bytes: 0,
        visited_nodes: 0,
        seen_streams: HashSet::new(),
        must_fail_closed: false,
    };

    // 1. Recursively walk `/Info` (supporting multi-hop indirect references, Arrays, nested
    //    Dictionaries, Names, Strings, and Streams; failing closed on cycles/dangling refs).
    if let Ok(info_ref) = doc.trailer.get(b"Info") {
        let resolved_info = deref_pdf_obj_bounded(info_ref, &doc).ok()?;
        match resolved_info {
            PdfObject::Null => {}
            PdfObject::Dictionary(_) => {
                let mut active = HashSet::new();
                let mut visited = HashSet::new();
                state.walk_object(info_ref, 0, true, false, false, &mut active, &mut visited)?;
            }
            _ => return None,
        }
    }

    let catalog = doc.catalog().ok()?;

    // 2. `/Root -> /Metadata`
    if let Ok(meta_obj) = catalog.get(b"Metadata") {
        state.inspect_metadata_stream_obj(meta_obj)?;
    }

    let mut struct_active = HashSet::new();
    let mut struct_visited = HashSet::new();

    // 3. `/Root -> /Outlines`, `/AcroForm`, `/OpenAction`, `/AF`, `/Names -> {/EmbeddedFiles, /JavaScript}`
    for key in [b"Outlines".as_slice(), b"AcroForm", b"OpenAction"] {
        if let Ok(obj) = catalog.get(key) {
            if !matches!(obj, PdfObject::Null) {
                state.walk_object(
                    obj,
                    0,
                    false,
                    true,
                    false,
                    &mut struct_active,
                    &mut struct_visited,
                )?;
            }
        }
    }
    if let Ok(af_obj) = catalog.get(b"AF") {
        let resolved_af = deref_pdf_obj_bounded(af_obj, &doc).ok()?;
        if !matches!(resolved_af, PdfObject::Null) {
            let non_empty = match resolved_af {
                PdfObject::Array(arr) => !arr.is_empty(),
                _ => true,
            };
            if non_empty {
                state.must_fail_closed = true;
                state.walk_object(
                    af_obj,
                    0,
                    false,
                    true,
                    true,
                    &mut struct_active,
                    &mut struct_visited,
                )?;
            }
        }
    }
    if let Ok(names_obj) = catalog.get(b"Names") {
        let resolved_names = deref_pdf_obj_bounded(names_obj, &doc).ok()?;
        if let PdfObject::Dictionary(names_dict) = resolved_names {
            if let Ok(ef_obj) = names_dict.get(b"EmbeddedFiles") {
                let resolved_ef = deref_pdf_obj_bounded(ef_obj, &doc).ok()?;
                if !matches!(resolved_ef, PdfObject::Null) {
                    state.must_fail_closed = true;
                    state.walk_object(
                        ef_obj,
                        0,
                        false,
                        true,
                        true,
                        &mut struct_active,
                        &mut struct_visited,
                    )?;
                }
            }
            if let Ok(js_obj) = names_dict.get(b"JavaScript") {
                if !matches!(js_obj, PdfObject::Null) {
                    state.walk_object(
                        js_obj,
                        0,
                        false,
                        true,
                        false,
                        &mut struct_active,
                        &mut struct_visited,
                    )?;
                }
            }
        } else if !matches!(resolved_names, PdfObject::Null) {
            return None;
        }
    }

    // 4. Page-level `/Annots`
    for &page_id in doc.get_pages().values() {
        if let Ok(page_dict) = doc.get_dictionary(page_id) {
            if let Ok(annots_obj) = page_dict.get(b"Annots") {
                if !matches!(annots_obj, PdfObject::Null) {
                    state.walk_object(
                        annots_obj,
                        0,
                        false,
                        true,
                        false,
                        &mut struct_active,
                        &mut struct_visited,
                    )?;
                }
            }
        }
    }

    // 5. Object-level `/Metadata`, orphan `/Annot`, `/Filespec`, `/EmbeddedFile`, `/EF`, and `/FT`
    for (&obj_id, obj) in &doc.objects {
        let dict_opt = match obj {
            PdfObject::Dictionary(d) => Some(d),
            PdfObject::Stream(st) => {
                if st
                    .dict
                    .get(b"Type")
                    .ok()
                    .and_then(|t| deref_pdf_obj_bounded(t, &doc).ok())
                    .is_some_and(|t| matches!(t, PdfObject::Name(n) if n.as_slice() == b"Metadata"))
                {
                    state.inspect_metadata_stream_obj(&PdfObject::Reference(obj_id))?;
                }
                Some(&st.dict)
            }
            _ => None,
        };
        if let Some(dict) = dict_opt {
            if let Ok(meta_obj) = dict.get(b"Metadata") {
                state.inspect_metadata_stream_obj(meta_obj)?;
            }
            let is_embedded = dict.has_type(b"Filespec")
                || dict.has_type(b"EmbeddedFile")
                || dict.has(b"EF")
                || dict.get(b"Subtype").ok().is_some_and(|sub| {
                    matches!(
                        deref_pdf_obj_bounded(sub, &doc),
                        Ok(PdfObject::Name(n)) if n.as_slice() == b"FileAttachment"
                    )
                });
            let is_text_bearing = is_embedded || dict.has_type(b"Annot") || dict.has(b"FT");
            if is_embedded {
                state.must_fail_closed = true;
            }
            if is_text_bearing {
                state.walk_object(
                    &PdfObject::Reference(obj_id),
                    0,
                    false,
                    true,
                    is_embedded,
                    &mut struct_active,
                    &mut struct_visited,
                )?;
            }
        }
    }

    Some(PdfMetadataInspectResult {
        strings: state.vals,
        must_fail_closed: state.must_fail_closed,
    })
}

/// Extract PDF `/Info` dictionary string values and bounded `/Root -> /Metadata` (plus any
/// object-level `/Metadata` and supplemental text structures) for pre-cache PII inspection.
/// Returns `None` on load/decompression failure or embedded-file fail-closed conditions.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn extract_pdf_metadata_strings(raw_bytes: &[u8]) -> Option<Vec<String>> {
    extract_pdf_metadata_strings_with_cap(raw_bytes, MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn extract_pdf_metadata_strings_with_cap(
    raw_bytes: &[u8],
    max_decompress_bytes: usize,
) -> Option<Vec<String>> {
    let res = inspect_pdf_metadata_and_structures_with_cap(raw_bytes, max_decompress_bytes)?;
    (!res.must_fail_closed).then_some(res.strings)
}

fn pdf_content_has_inline_image_fallback(content_bytes: &[u8]) -> bool {
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut escaped = false;
    while i < content_bytes.len() {
        let b = content_bytes[i];
        if paren_depth > 0 {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            i += 1;
            continue;
        }
        if is_pdf_ws(b) {
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < content_bytes.len() && !matches!(content_bytes[i], b'\r' | b'\n') {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            i += 1;
            continue;
        }
        if b == b'<' {
            if content_bytes.get(i + 1) == Some(&b'<') {
                i += 2;
            } else if let Some(after) = skip_pdf_hex_string(content_bytes, i) {
                i = after;
            } else {
                i += 1;
            }
            continue;
        }
        if b == b'/' {
            let (_, consumed) = decode_pdf_name_bytes(&content_bytes[i + 1..]);
            i += 1 + consumed;
            continue;
        }
        if is_pdf_delimiter(b) {
            i += 1;
            continue;
        }
        let start = i;
        while i < content_bytes.len()
            && !is_pdf_ws(content_bytes[i])
            && !is_pdf_delimiter(content_bytes[i])
        {
            i += 1;
        }
        if matches!(&content_bytes[start..i], b"BI" | b"ID") {
            return true;
        }
    }
    false
}

fn pdf_content_has_inline_image(content_bytes: &[u8]) -> bool {
    if content_bytes.is_empty() || !content_bytes.windows(2).any(|w| w == b"BI" || w == b"ID") {
        return false;
    }
    match PdfContent::decode(content_bytes) {
        Ok(parsed) => parsed
            .operations
            .iter()
            .any(|op| matches!(op.operator.as_str(), "BI" | "ID")),
        Err(_) => pdf_content_has_inline_image_fallback(content_bytes),
    }
}

fn obj_tree_has_image_subtype(
    obj: &PdfObject,
    doc: &PdfDocument,
    depth: usize,
    nodes: &mut usize,
) -> bool {
    const MAX_DEPTH: usize = 32;
    const MAX_NODES: usize = 16_384;
    if depth > MAX_DEPTH {
        return true;
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_NODES {
        return true;
    }
    match obj {
        PdfObject::Dictionary(dict) => {
            if let Ok(raw_subtype) = dict.get(b"Subtype") {
                match deref_pdf_obj_bounded(raw_subtype, doc) {
                    Ok(PdfObject::Name(n)) if n.as_slice() == b"Image" => return true,
                    Ok(PdfObject::Name(_)) | Ok(PdfObject::Null) => {}
                    // Unresolvable, cyclic, >32-hop, or non-Name /Subtype: fail closed.
                    _ => return true,
                }
            }
            for (_, v) in dict.iter() {
                if obj_tree_has_image_subtype(v, doc, depth + 1, nodes) {
                    return true;
                }
            }
            false
        }
        PdfObject::Stream(st) => {
            if let Ok(raw_subtype) = st.dict.get(b"Subtype") {
                match deref_pdf_obj_bounded(raw_subtype, doc) {
                    Ok(PdfObject::Name(n)) if n.as_slice() == b"Image" => return true,
                    Ok(PdfObject::Name(_)) | Ok(PdfObject::Null) => {}
                    _ => return true,
                }
            }
            for (_, v) in st.dict.iter() {
                if obj_tree_has_image_subtype(v, doc, depth + 1, nodes) {
                    return true;
                }
            }
            false
        }
        PdfObject::Array(arr) => arr
            .iter()
            .any(|item| obj_tree_has_image_subtype(item, doc, depth + 1, nodes)),
        _ => false,
    }
}

/// Return `true` (fail closed) if the PDF contains any `/Subtype /Image` object (including via
/// indirect `/Subtype` references), any unresolvable/cyclic `/Subtype` reference, any inline
/// `BI`/`ID` image inside page `/Contents` or `/Subtype /Form` XObject streams, or fails bounded
/// load/decompression within `max_decompress_bytes`.
pub(crate) fn pdf_contains_image_or_inline_image_with_cap(
    raw_bytes: &[u8],
    max_decompress_bytes: usize,
) -> bool {
    let Ok((doc, load_decompressed_bytes)) =
        load_pdf_document_bounded(raw_bytes, "<image-scan>", max_decompress_bytes)
    else {
        return true;
    };

    let mut nodes = 0usize;
    for obj in doc.objects.values() {
        if obj_tree_has_image_subtype(obj, &doc, 0, &mut nodes) {
            return true;
        }
    }

    let mut remaining = max_decompress_bytes.saturating_sub(load_decompressed_bytes);
    let mut checked_streams: HashSet<PdfObjectId> = HashSet::new();

    let mut check_stream = |stream: &PdfStream, id_opt: Option<PdfObjectId>| -> bool {
        if let Some(id) = id_opt {
            if !checked_streams.insert(id) {
                return false;
            }
        }
        let Ok(decoded) = decompress_stream_for_audit(
            stream,
            &doc,
            remaining,
            "<image-scan>",
            max_decompress_bytes,
        ) else {
            return true;
        };
        if stream.is_compressed() {
            remaining = remaining.saturating_sub(decoded.len());
        }
        pdf_content_has_inline_image(&decoded)
    };

    // Inspect every page's `/Contents` stream(s) for inline `BI`/`ID` images.
    for &page_id in doc.get_pages().values() {
        let content_ids = doc.get_page_contents(page_id);
        for content_id in content_ids {
            match doc.get_object(content_id) {
                Ok(PdfObject::Stream(st)) => {
                    if check_stream(st, Some(content_id)) {
                        return true;
                    }
                }
                Ok(PdfObject::Null) => {}
                _ => return true,
            }
        }
        if let Ok(page_dict) = doc.get_dictionary(page_id) {
            if let Ok(PdfObject::Stream(inline_st)) = page_dict.get(b"Contents") {
                if check_stream(inline_st, None) {
                    return true;
                }
            }
        }
    }

    // Inspect every `/Subtype /Form` XObject stream (and any Type3 `/CharProcs` streams) for
    // inline `BI`/`ID` images.
    for (&obj_id, obj) in &doc.objects {
        if let PdfObject::Stream(st) = obj {
            let is_form = st.dict.get(b"Subtype").ok().is_some_and(|raw| {
                matches!(
                    deref_pdf_obj_bounded(raw, &doc),
                    Ok(PdfObject::Name(n)) if n.as_slice() == b"Form"
                )
            });
            if is_form && check_stream(st, Some(obj_id)) {
                return true;
            }
        } else if let PdfObject::Dictionary(dict) = obj {
            if let Ok(raw_cp) = dict.get(b"CharProcs") {
                if let Ok(PdfObject::Dictionary(cp_dict)) = deref_pdf_obj_bounded(raw_cp, &doc) {
                    for (_, cp_val) in cp_dict.iter() {
                        match resolve_pdf_stream_bounded(cp_val, &doc) {
                            Ok(Some((cp_id_opt, cp_st))) => {
                                if check_stream(cp_st, cp_id_opt) {
                                    return true;
                                }
                            }
                            Ok(None) => {}
                            Err(_) => return true,
                        }
                    }
                }
            }
        }
    }

    false
}

/// Convert extracted PDF pages into canonical dataset records, preview text, and `pages=1-N` locator.
pub fn parse_pdf_bytes(
    raw_bytes: &[u8],
    source_ref: &str,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    allow_pdftotext_fallback: Option<bool>,
) -> Result<ParsedFormatTuple, ConnectorError> {
    let (pages, extractor_name) = extract_pdf_pages_with_extractor(
        raw_bytes,
        source_ref,
        max_pdf_pages,
        max_pdf_chars,
        allow_pdftotext_fallback,
    )?;
    let num_pages = pages.len();
    let source_url = if is_http_url(source_ref) {
        source_ref.to_string()
    } else {
        String::new()
    };
    let jurisdiction = infer_ocds_jurisdiction(source_ref, None);

    let mut records = Vec::with_capacity(num_pages);
    let mut preview_chunks = Vec::new();
    let mut preview_chars = 0usize;

    for p in pages {
        if preview_chars < 65_536 {
            let take_n = 65_536 - preview_chars;
            let snippet = truncate_chars(&p.raw_text, take_n);
            preview_chars += snippet.chars().count();
            preview_chunks.push(snippet);
        }
        let mut rec = Map::new();
        rec.insert("page".into(), Value::Number((p.page as u64).into()));
        rec.insert("raw_text".into(), Value::String(p.raw_text));
        rec.insert("source_ref".into(), Value::String(source_ref.to_string()));
        if !source_url.is_empty() {
            rec.insert("source_url".into(), Value::String(source_url.clone()));
        }
        rec.insert("jurisdiction".into(), Value::String(jurisdiction.clone()));
        rec.insert(
            "pdf_extractor".into(),
            Value::String(extractor_name.to_string()),
        );
        records.push(rec);
    }

    Ok((
        records,
        preview_chunks.join("\n\n"),
        format!("pages=1-{num_pages}"),
    ))
}

#[cfg(test)]
pub(crate) fn build_minimal_test_pdf(text: &str) -> Vec<u8> {
    use lopdf::{dictionary, Object, Stream};

    let mut doc = PdfDocument::with_version("1.5");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_id,
        },
    });
    let escaped = text
        .replace('\\', "\\\\")
        .replace('(', "\\(")
        .replace(')', "\\)");
    let content_bytes = format!("BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET").into_bytes();
    let content_id = doc.add_object(Stream::new(dictionary! {}, content_bytes));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Contents" => content_id,
        "Resources" => resources_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
    });
    let pages = dictionary! {
        "Type" => "Pages",
        "Kids" => vec![page_id.into()],
        "Count" => 1,
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    let mut buf = Vec::new();
    doc.save_to(&mut buf).expect("save test pdf");
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompress::{
        DEFAULT_MAX_COMPRESSION_RATIO, DEFAULT_MAX_DECOMPRESSED_BYTES, DEFAULT_MAX_ZIP_MEMBERS,
    };
    use serde_json::json;
    use zip::write::SimpleFileOptions;

    fn make_xlsx(sheets: &[(&str, &str)], rel_target_prefix: &str) -> Vec<u8> {
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();

            let mut wb_sheets = String::new();
            let mut rels = String::new();
            for (idx, (name, xml)) in sheets.iter().enumerate() {
                let n = idx + 1;
                wb_sheets.push_str(&format!(
                    r#"<sheet name="{name}" sheetId="{n}" r:id="rId{n}"/>"#
                ));
                rels.push_str(&format!(
                    r#"<Relationship Id="rId{n}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="{rel_target_prefix}sheet{n}.xml"/>"#
                ));
                zw.start_file(format!("xl/worksheets/sheet{n}.xml"), opts)
                    .expect("sheet");
                zw.write_all(xml.as_bytes()).expect("write sheet");
            }
            let wb = format!(
                r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets>{wb_sheets}</sheets></workbook>"#
            );
            let rels_xml = format!(
                r#"<?xml version="1.0"?><Relationships xmlns="{pkg_rns}">{rels}</Relationships>"#
            );
            zw.start_file("xl/workbook.xml", opts).expect("wb");
            zw.write_all(wb.as_bytes()).expect("write wb");
            zw.start_file("xl/_rels/workbook.xml.rels", opts)
                .expect("rels");
            zw.write_all(rels_xml.as_bytes()).expect("write rels");
            zw.start_file("[Content_Types].xml", opts).expect("ct");
            zw.write_all(b"<Types/>").expect("write ct");
            zw.finish().expect("finish xlsx");
        }
        cursor.into_inner()
    }

    #[test]
    fn delimited_excel_exports_with_separator_directives_keep_the_header() {
        let text = "# Export\r\nsep=;\r\nBuyer;Amount;Records\r\nHealth;1,23,456;2\r\n";
        assert!(looks_like_csv_bytes(text.as_bytes()));
        let (rows, _) = parse_csv_bytes(text.as_bytes(), "export", 1).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["Amount"], "1,23,456");
        let (rows, _) = parse_csv_bytes(b"sep=1,Name\nX,ABC\n", "test.csv", 1).unwrap();
        assert_eq!(rows[0]["sep=1"], "X");
    }

    #[test]
    fn delimited_utf16_tsv_uses_the_same_decoder_for_detection_and_import() {
        for little in [true, false] {
            let text = "विभाग\tAmount\rशिक्षा\t1,23,456\r";
            let mut raw = if little {
                vec![255, 254]
            } else {
                vec![254, 255]
            };
            for c in text.encode_utf16() {
                raw.extend(if little {
                    c.to_le_bytes()
                } else {
                    c.to_be_bytes()
                });
            }
            assert_eq!(infer_format(&raw, "source", "", ""), "csv");
            let (rows, _) = parse_csv_bytes(&raw, "source", 1).unwrap();
            assert_eq!(rows[0]["विभाग"], "शिक्षा");
            assert_eq!(rows[0]["Amount"], "1,23,456");
        }
        assert!(!looks_like_csv_bytes(b"abc\0de\tfoo\n1\t2"));
        assert_eq!(
            infer_format(b"not inspected", "awards.TSV", "text/plain", ""),
            "csv"
        );
        assert_eq!(
            infer_format(
                b"not inspected",
                "source",
                "text/tab-separated-values; charset=utf-8",
                ""
            ),
            "csv"
        );
        assert_eq!(
            infer_format(b"<html>maintenance", "awards.tsv", "text/html", ""),
            "html"
        );
    }

    #[test]
    fn csv_grouped_amounts_do_not_select_the_wrong_delimiter() {
        let data = b"buyer;amount_inr\nAssam PWD;1,23,456.00\nKerala;1,23,45,678\n";
        assert!(looks_like_csv_bytes(data));
        let (rows, _) = parse_csv_bytes(data, "source", 2).unwrap();
        assert_eq!(rows[0]["amount_inr"], "1,23,456.00");
        assert_eq!(rows[1]["amount_inr"], "1,23,45,678");
        let mixed = b"Department, State\tamount_inr\nDelhi\t100\nKerala\t200\n";
        let (rows, _) = parse_csv_bytes(mixed, "source", 2).unwrap();
        assert_eq!(rows[1]["Department, State"], "Kerala");
        assert_eq!(rows[1]["amount_inr"], "200");
    }

    #[test]
    fn csv_overflow_columns_cannot_shift_award_values_and_bid_counts() {
        // Without quotes around the amount this would read as INR 1, 23 bidders.
        let data = b"buyer,amount_inr,bid_count\nOffice,1,23,456,2\n";
        let err = parse_csv_bytes(data, "awards.csv", 10).unwrap_err();
        assert!(matches!(err, ConnectorError::Parse(_)));
        assert!(err.to_string().contains("row 1"));
        let good = b"buyer,amount_inr,bid_count\nOffice,\"1,23,456\",2, ,\nDept,1000\n";
        let (rows, _) = parse_csv_bytes(good, "awards.csv", 10).unwrap();
        assert_eq!(rows[0]["amount_inr"], "1,23,456");
        assert_eq!(rows[0]["bid_count"], "2");
        assert_eq!(rows[1]["bid_count"], "");
    }

    #[test]
    fn csv_hash_headers_comments_multiline_and_tabs() {
        let (r1, _) =
            parse_csv_bytes(b"#,Name,Amount\n1,Alpha,100\n", "test.csv", 100).expect("ok");
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].get("#"), Some(&json!("1")));
        assert_eq!(r1[0].get("Name"), Some(&json!("Alpha")));

        let (r2, _) =
            parse_csv_bytes(b"#ID,Name,Amount\n42,Beta,200\n", "test.csv", 100).expect("ok");
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].get("#ID"), Some(&json!("42")));

        let (r3, _) = parse_csv_bytes(
            b"# Exported by NIC portal on Jan 1, 2026\nID,Name,Amount\n7,Gamma,300\n",
            "test.csv",
            100,
        )
        .expect("ok");
        assert_eq!(r3.len(), 1);
        assert_eq!(r3[0].get("ID"), Some(&json!("7")));

        let (r4, _) = parse_csv_bytes(b"\"Sl.\nNo.\",Name,Amount\n1,Delta,400\n", "test.csv", 100)
            .expect("ok");
        assert_eq!(r4.len(), 1);
        assert_eq!(r4[0].get("Name"), Some(&json!("Delta")));
        assert_eq!(r4[0].get("Amount"), Some(&json!("400")));

        // Tab-delimited sniffing
        let (r5, _) = parse_csv_bytes(
            b"Dept\tScheme\tAmount\nHealth\tClinic\t500\n",
            "primary-source",
            100,
        )
        .expect("ok");
        assert_eq!(r5.len(), 1);
        assert_eq!(r5[0].get("Dept"), Some(&json!("Health")));
        assert_eq!(r5[0].get("Amount"), Some(&json!("500")));
    }

    fn parse_position_sheet(rows: &str) -> Result<ParsedXlsx, ConnectorError> {
        let sheet = format!(
            r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{rows}</sheetData></worksheet>"#
        );
        let xlsx = make_xlsx(&[("Data", &sheet)], "worksheets/");
        parse_xlsx_bytes(
            &xlsx,
            "source.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
    }

    const POSITION_HEADER: &str = r#"<row r="1"><c r="A1" t="inlineStr"><is><t>Buyer</t></is></c><c r="B1" t="inlineStr"><is><t>bid_count</t></is></c></row>"#;

    #[test]
    fn spreadsheet_cells_never_invent_numbers_from_shared_string_references() {
        let bad = format!(
            r#"{POSITION_HEADER}<row r="2"><c r="A2" t="inlineStr"><is><t>Health</t></is></c><c r="B2" t="s"><v>1</v></c></row>"#
        );
        assert!(matches!(
            parse_position_sheet(&bad),
            Err(ConnectorError::Parse(_))
        ));
    }

    #[test]
    fn spreadsheet_cells_keep_physical_rows_for_banner_and_gaps() {
        let data = r#"<row><c t="inlineStr"><is><t>Budget</t></is></c></row>
          <row><c t="inlineStr"><is><t>Buyer</t></is></c><c t="inlineStr"><is><t>Count</t></is></c></row>
          <row/><row><c/><c><v>4</v></c></row>
          <row><c r="B10"><v>5</v></c></row>
          <row r="15"/><row><c/><c><v>6</v></c></row>"#;
        let parsed = parse_position_sheet(data).unwrap();
        assert_eq!(parsed.records.len(), 3);
        for (i, n) in [4, 10, 16].into_iter().enumerate() {
            assert_eq!(parsed.records[i]["source_row_index"], n);
            assert_eq!(parsed.records[i]["Count"], (i + 4).to_string());
        }
    }

    #[test]
    fn spreadsheet_cells_reject_conflicting_or_duplicate_coordinates() {
        for extra in [
            r#"<c r="B2"><v>1</v></c>"#,
            r#"<c r="B2"/>"#,
            r#"<c r="C8"><v>1</v></c>"#,
            r#"<c r="B2C"><v>1</v></c>"#,
            r#"<c r="0"/>"#,
        ] {
            let bad = format!(r#"{POSITION_HEADER}<row r="2"><c r="B2"><v>4</v></c>{extra}</row>"#);
            assert!(
                matches!(parse_position_sheet(&bad), Err(ConnectorError::Parse(_))),
                "{extra}"
            );
        }
    }

    #[test]
    fn spreadsheet_cells_reject_zero_and_repeated_row_numbers() {
        for malformed in [
            r#"<row r="0"/>"#,
            r#"<row r="1"/>"#,
            r#"<row r="3"/><row r="2"/>"#,
        ] {
            let xml = format!("{POSITION_HEADER}{malformed}");
            assert!(matches!(
                parse_position_sheet(&xml),
                Err(ConnectorError::Parse(_))
            ));
        }
    }

    #[test]
    fn xlsx_missing_r_attribute_and_relative_target_normalization() {
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let no_r_sheet = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
            <row><c t="inlineStr"><is><t>Dept</t></is></c><c t="inlineStr"><is><t>Spend</t></is></c></row>
            <row><c t="inlineStr"><is><t>Education</t></is></c><c><v>750</v></c></row>
            </sheetData></worksheet>"#
        );
        let xlsx = make_xlsx(&[("Data", &no_r_sheet)], "../xl/worksheets/");
        let parsed = parse_xlsx_bytes(
            &xlsx,
            "test.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect("parse xlsx");
        assert_eq!(parsed.format, "xlsx");
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0].get("Dept"), Some(&json!("Education")));
        assert_eq!(parsed.records[0].get("Spend"), Some(&json!("750")));

        // Reject escaping archive root!
        assert_eq!(resolve_xlsx_rel_target("../../etc/passwd"), None);
        assert_eq!(
            resolve_xlsx_rel_target("../xl/worksheets/sheet1.xml"),
            Some("xl/worksheets/sheet1.xml".to_string())
        );
        assert_eq!(
            resolve_xlsx_rel_target("/xl/worksheets/sheet2.xml"),
            Some("xl/worksheets/sheet2.xml".to_string())
        );
    }

    #[test]
    fn xml_doctype_entity_billion_laughs_and_utf16_rejected() {
        let payloads: Vec<Vec<u8>> = vec![
            b"<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><root>&xxe;</root>".to_vec(),
            b"<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;\">]><lolz>&lol2;</lolz>".to_vec(),
            // UTF-16LE with BOM
            {
                let mut out = vec![0xff, 0xfe];
                for u in "<?xml version=\"1.0\" encoding=\"UTF-16\"?><!DOCTYPE foo><root/>".encode_utf16() {
                    out.extend_from_slice(&u.to_le_bytes());
                }
                out
            },
            // UTF-16BE with BOM
            {
                let mut out = vec![0xfe, 0xff];
                for u in "<?xml version=\"1.0\" encoding=\"UTF-16\"?><!ENTITY x \"y\"><root/>".encode_utf16() {
                    out.extend_from_slice(&u.to_be_bytes());
                }
                out
            },
        ];

        for p in &payloads {
            let err = check_xml_safe(p, "evil.xml").expect_err("must reject unsafe xml");
            assert!(matches!(err, ConnectorError::UnsafeXml(_)));
        }

        // Benign XML with predefined entities passes
        assert!(check_xml_safe(
            b"<?xml version=\"1.0\"?><root a=\"1 &amp; 2\">ok &lt;3&gt;</root>",
            "ok.xml"
        )
        .is_ok());
    }

    #[test]
    fn format_sniffing_extensionless_and_soft_404() {
        assert_eq!(
            infer_format(
                b"dept,scheme,amount\nHealth,Clinic,50000\n",
                "primary-source",
                "",
                ""
            ),
            "csv"
        );
        assert_eq!(
            infer_format(
                b"dept\tscheme\tamount\nHealth\tClinic\t50000\n",
                "primary-source",
                "",
                ""
            ),
            "csv"
        );
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let sheet =
            format!(r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData/></worksheet>"#);
        let xlsx = make_xlsx(&[("Sheet1", &sheet)], "worksheets/");
        assert_eq!(infer_format(&xlsx, "primary-source", "", ""), "xlsx");
        assert_eq!(
            infer_format(b"%PDF-1.7\n...", "primary-source", "", ""),
            "pdf"
        );
        assert_eq!(
            infer_format(b"<?xml version=\"1.0\"?><root/>", "primary-source", "", ""),
            "xml"
        );
        assert_eq!(
            infer_format(b"<!DOCTYPE html><html></html>", "primary-source", "", ""),
            "html"
        );
        // Soft-404 HTML is NEVER overridden by .csv/.json URL extension
        let soft_404 =
            b"<!DOCTYPE html><html><head><title>404</title></head><body>Not found</body></html>";
        assert_eq!(
            infer_format(
                soft_404,
                "https://portal.gov.in/report.csv",
                "text/html; charset=utf-8",
                ""
            ),
            "html"
        );
        assert_eq!(
            infer_format(soft_404, "https://portal.gov.in/data.json", "text/html", ""),
            "html"
        );
    }

    #[test]
    fn access_denied_heuristic_allows_rti_prose_blocks_waf() {
        let mut rti_html = String::from(
            "<!DOCTYPE html><html><head><title>CIC Order Appeal 1234/2025</title></head><body>\
             <h1>Central Information Commission Order</h1>\
             <p>The appellant challenged the CPIO order in which access denied under Section 8(1)(j) was cited. ",
        );
        for _ in 0..200 {
            rti_html.push_str("Public accountability context. ");
        }
        rti_html.push_str("</p></body></html>");
        assert!(!is_access_denied_block_page(
            rti_html.as_bytes(),
            &rti_html.to_ascii_lowercase()
        ));

        let waf_html = "<!DOCTYPE html><html><head><title>Access Denied</title></head><body>\
                        <h1>Access Denied</h1><p>You don't have permission to access this server. Reference #18.abc</p>\
                        </body></html>";
        assert!(is_access_denied_block_page(
            waf_html.as_bytes(),
            &waf_html.to_ascii_lowercase()
        ));
    }

    #[test]
    fn pdf_pure_rust_and_fallback_extraction() {
        let pdf_bytes = build_minimal_test_pdf("CAG Audit Report FY 2024-25 Total Rs 500 Crore");
        let pages_pure = extract_pdf_pages_pure_rust(&pdf_bytes, "cag.pdf", 100, 100_000)
            .expect("pure rust pdf");
        assert_eq!(pages_pure.len(), 1);
        assert!(
            pages_pure[0].raw_text.contains("CAG Audit Report"),
            "extracted: {:?}",
            pages_pure[0].raw_text
        );

        let pages_fb =
            extract_pdf_pages_with_fallback(&pdf_bytes, "cag.pdf", 100, 100_000, Some(true))
                .expect("with fallback");
        assert_eq!(pages_fb.len(), 1);
        assert!(pages_fb[0].raw_text.contains("CAG Audit Report"));

        // Page cap enforced
        let err = extract_pdf_pages_pure_rust(&pdf_bytes, "cag.pdf", 0, 100_000)
            .expect_err("page cap 0 must fail");
        assert!(matches!(err, ConnectorError::PdfLimitExceeded(_)));

        // Explicit fallback disabled works cleanly
        let pages_no_fb =
            extract_pdf_pages_with_fallback(&pdf_bytes, "cag.pdf", 100, 100_000, Some(false))
                .expect("no fallback");
        assert_eq!(pages_no_fb.len(), 1);
    }

    #[test]
    fn xlsx_shared_strings_and_tenders_awards_auto_join() {
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";

        let sst = format!(
            r#"<?xml version="1.0"?><sst xmlns="{ns}"><si><t>ocid</t></si><si><t>tender/id</t></si><si><t>buyer/name</t></si><si><t>awards/0/value/amount</t></si><si><t>ocds-hp-1</t></si><si><t>HP-T1</t></si><si><t>HP Health</t></si></sst>"#
        );
        let tenders = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
            <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>
            <row r="2"><c r="A2" t="s"><v>4</v></c><c r="B2" t="s"><v>5</v></c><c r="C2" t="s"><v>6</v></c></row>
            </sheetData></worksheet>"#
        );
        let awards = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
            <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>3</v></c></row>
            <row r="2"><c r="A2" t="s"><v>4</v></c><c r="B2"><v>925000</v></c></row>
            </sheetData></worksheet>"#
        );

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(sst.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(tenders.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
            zw.write_all(awards.as_bytes()).unwrap();
            let wb = format!(
                r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="tenders" sheetId="1" r:id="rId1"/><sheet name="awards" sheetId="2" r:id="rId2"/></sheets></workbook>"#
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

        let parsed = parse_xlsx_bytes(
            &cursor.into_inner(),
            "https://hptenders.gov.in/hp_health.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect("parse xlsx ocds");
        assert_eq!(parsed.format, "xlsx_ocds");
        assert_eq!(parsed.source_locator, "sheets=tenders+awards");
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(
            parsed.records[0].get("buyer_name"),
            Some(&json!("HP Health"))
        );
        assert_eq!(
            parsed.records[0].get("award_value_inr"),
            Some(&json!(925000.0))
        );
        assert_eq!(
            parsed.records[0].get("jurisdiction"),
            Some(&json!("State:Himachal Pradesh"))
        );
    }

    #[test]
    fn worldbank_procnotices_and_cga_html_table_parsing() {
        let wb_json = serde_json::to_vec(&json!({
            "procnotices": [
                {
                    "id": "OP001",
                    "bid_reference_no": "IN-ROAD-01",
                    "procurement_method_code": "RFB",
                    "procurement_method_name": "Request for Bids",
                    "agency_name": "Assam PWD",
                    "notice_text": "<div>Ref: IN-ROAD-01</div><h3>Awarded Bidder(s)</h3><p>Name: Alpha Civil (123456)</p><p>Signed Contract Price: INR 5,000,000</p><h3>Evaluated Bidder(s)</h3><p>Name: Beta Infra (654321)</p><h3>Rejected Bidder(s)</h3><p>Name: Gamma Works (999999)</p>"
                },
                {
                    "id": "OP002",
                    "bid_reference_no": "IN-ROAD-02",
                    "procurement_method_code": "RFB",
                    "notice_text": "<div>Ref: IN-ROAD-02</div><h3>Awarded Bidder(s)</h3><p>Name: Solo Co (111111)</p>"
                },
                {
                    "id": "OP003",
                    "bid_reference_no": "MISSING-REF",
                    "notice_text": "<div>Corrupt unrelated notice</div>"
                }
            ]
        }))
        .unwrap();
        let parsed = parse_json_bytes(&wb_json, "https://projects.worldbank.org/api", 100).unwrap();
        assert_eq!(parsed.format, "worldbank_procnotices_json");
        assert_eq!(parsed.records.len(), 2, "corrupt OP003 must be dropped");
        assert_eq!(parsed.records[0].get("bid_count"), Some(&json!(3)));
        assert_eq!(
            parsed.records[0].get("qualified_bid_count"),
            Some(&json!(2))
        );
        assert_eq!(
            parsed.records[0].get("award_value_inr"),
            Some(&json!(5_000_000.0))
        );
        // Awarded-only RFB must NOT be misclassified as 1 bid!
        assert_eq!(parsed.records[1].get("bid_count"), Some(&Value::Null));

        let cga_html = b"<table><tr><td>Budget Estimates 2024-25</td><td>Actuals upto January, 2025</td><td>%</td><td>COPPY**</td></tr>\
            <tr><td>1</td><td>Revenue Expenditure</td><td>37,00,000</td><td>28,00,000</td><td>75.68%</td><td>74.10%</td></tr></table>";
        let (cga_recs, _, fmt) =
            parse_html_bytes(cga_html, "https://cga.nic.in/monthly.html", 100).unwrap();
        assert_eq!(fmt, "html_table");
        assert_eq!(cga_recs.len(), 1);
        assert_eq!(cga_recs[0].get("fiscal_year"), Some(&json!("FY 2024-25")));
        assert_eq!(cga_recs[0].get("months_elapsed_fy"), Some(&json!(10)));
        assert_eq!(cga_recs[0].get("be_crore"), Some(&json!(3700000.0)));
    }

    #[test]
    fn cga_spending_columns_keep_blanks_and_prior_year_shares_in_place() {
        let page = br#"<table>
          <tr><th>Budget Estimates 2024-25</th><th>Actuals up to December, 2024</th><th>%</th><th>COPPY**</th></tr>
          <tr><td>1</td><td>Revenue Expenditure</td><td>10,00,000</td><td>7,50,000</td><td></td><td>23.4%</td></tr>
          <tr><td>2</td><td>Capital Expenditure</td><td></td><td>500</td><td>900</td><td>12%</td></tr>
          <tr><td>3</td><td>Grants</td><td>12,3,45</td><td>300</td><td>99%</td></tr>
          <tr><td>4</td><td>Subsidy</td><td>0</td><td>4</td><td>-</td><td>4%</td></tr>
          <tr><td>5</td><td>Subsidies</td><td>(Details)</td><td>1,000</td><td>500</td><td>50%</td><td>45%</td></tr>
        </table>"#;
        let (rows, _, _) = parse_html_bytes(page, "https://cga.nic.in/monthly.html", 50).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["actual_to_be_pct"], json!(75.0));
        assert_eq!(rows[0]["coppy_pct"], json!(23.4));
        assert_eq!(rows[1]["be_crore"], json!(0.0));
        assert!(rows[1]["actual_to_be_pct"].is_null());
        assert_eq!(rows[2]["coppy_pct"], json!(45.0));
        assert_eq!(rows[2]["source_row_index"], 6);
    }

    #[test]
    fn cga_periods_are_local_to_each_accounts_table() {
        let page = br#"
          <table><tr><th>City</th><th>Blocks</th><th>Districts</th><th>Codes</th></tr>
              <tr><td>1</td><td>Other details</td><td>150</td><td>70</td></tr></table>
          <table><tr><th>Budget Estimates 2023-24</th><th>Actuals up to March, 2024</th><th>%</th><th>COPPY**</th></tr>
              <tr><td>1</td><td>Revenue Expenditure</td><td>5000</td><td>3500</td></tr></table>
          <table><tr><th>Budget Estimates 2024-25</th><th>Actuals up to December, 2024</th><th>%</th><th>COPPY**</th></tr>
              <tr><td>2</td><td>Capital Expenditure</td><td>5500</td><td>3900</td></tr></table>"#;
        let (rows, _, _) = parse_html_bytes(page, "https://cga.nic.in/monthly.html", 100).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["fiscal_year"], "FY 2023-24");
        assert_eq!(rows[0]["months_elapsed_fy"], 12);
        assert_eq!(rows[1]["fiscal_year"], "FY 2024-25");
        assert_eq!(rows[1]["months_elapsed_fy"], 9);
        assert_eq!(rows[1]["report_period"], "December 2024");
        assert_eq!(rows[1]["source_row_index"], 6);
    }

    #[test]
    fn cga_inconsistent_dates_cannot_create_a_pacing_period() {
        for (year, label) in [
            ("2024-25", "December, 2023"),
            ("2024-25", "January, 2024"),
            ("2024-26", "March, 2025"),
            ("2024-25", "Decemberish, 2024"),
        ] {
            let html = format!("<table><tr><td>Budget Estimates {year}</td><td>Actuals up to {label}</td><td>%</td><td>COPPY**</td></tr>
                <tr><td>1</td><td>Revenue Expenditure</td><td>5000</td><td>3500</td></tr></table>");
            let result = parse_html_bytes(html.as_bytes(), "https://cga.nic.in/monthly.html", 10);
            if label.starts_with("Decemberish") {
                let (rows, _, _) = result.unwrap();
                assert_eq!(rows.len(), 1);
                assert!(rows[0]["months_elapsed_fy"].is_null());
                assert!(rows[0]["report_period"].is_null());
            } else {
                assert!(
                    matches!(result, Err(ConnectorError::Parse(_))),
                    "{year} {label}"
                );
            }
        }
    }

    #[test]
    fn cga_substring_in_unrelated_url_keeps_the_generic_table() {
        let html = b"<table><tr><th>ID</th><th>Location</th><th>Blocks</th><th>Codes</th></tr>
            <tr><td>1</td><td>Delhi</td><td>50</td><td>20</td></tr></table>";
        let (rows, _, _) =
            parse_html_bytes(html, "https://example.gov.in/documents/cga/list", 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].get("record_type").is_none());
        assert!(rows[0].values().any(|v| v == "Delhi"));
    }

    #[test]
    fn cga_full_fy_and_month_stay_together_and_incomplete_amounts_do_not_fall_through() {
        let html = b"<table><tr><td>Budget Estimates 2023-2024</td><td>Actuals up to Sept., 2023</td><td>%</td><td>COPPY**</td></tr>
            <tr><td>1</td><td>Revenue Expenditure</td><td>5000</td><td>3500</td></tr></table>";
        let (rows, _, _) = parse_html_bytes(html, "accounts.html", 10).unwrap();
        assert_eq!(rows[0]["report_period"], "September 2023");
        assert_eq!(rows[0]["months_elapsed_fy"], 6);
        let missing = String::from_utf8_lossy(html).replace("5000", "");
        assert!(matches!(
            parse_html_bytes(missing.as_bytes(), "accounts.html", 10),
            Err(ConnectorError::Parse(_))
        ));
    }

    #[test]
    fn cga_unrecognized_dates_do_not_default_to_march_2025_d19() {
        // 1. Missing both FY and month headers -> fiscal_year=Unspecified, report_period=null, months_elapsed_fy=null
        let cga_nodate = b"<table><tr><td>Heads</td><td>BE</td><td>Actuals</td><td>%</td></tr>\
            <tr><td>1</td><td>Revenue Expenditure</td><td>37,00,000</td><td>18,50,000</td><td>50.00%</td><td>49.00%</td></tr></table>";
        let (recs1, _, _) =
            parse_html_bytes(cga_nodate, "https://cga.nic.in/monthly-unknown.html", 100).unwrap();
        assert_eq!(recs1.len(), 1);
        assert_eq!(recs1[0].get("fiscal_year"), Some(&json!("Unspecified")));
        assert_eq!(recs1[0].get("report_period"), Some(&Value::Null));
        assert_eq!(recs1[0].get("months_elapsed_fy"), Some(&Value::Null));

        // 2. Valid FY but unrecognized month token -> MUST NOT fall back to March / 12 months
        let cga_bad_month = b"<table><tr><td>Budget Estimates 2025-26</td><td>Actuals upto Smarch, 2025</td><td>%</td><td>COPPY**</td></tr>\
            <tr><td>1</td><td>Revenue Expenditure</td><td>40,00,000</td><td>20,00,000</td><td>50.00%</td><td>48.00%</td></tr></table>";
        let (recs2, _, _) =
            parse_html_bytes(cga_bad_month, "https://cga.nic.in/monthly-bad.html", 100).unwrap();
        assert_eq!(recs2.len(), 1);
        assert_eq!(recs2[0].get("fiscal_year"), Some(&json!("FY 2025-26")));
        assert_eq!(recs2[0].get("report_period"), Some(&Value::Null));
        assert_eq!(recs2[0].get("months_elapsed_fy"), Some(&Value::Null));
    }

    fn record_with_compiled_and_history() -> Value {
        json!({"ocid":"ocds-awd-one","jurisdiction":"Kerala","fiscal_year":"2025-26",
        "compiledRelease":{"tender":{"id":"current","numberOfTenderers":4}},
        "releases":[
            {"tender":{"id":"old","numberOfTenderers":1}},
            {"tender":{"id":"interim","numberOfTenderers":2}}
        ]})
    }

    fn assert_current_record(rows: &[Map<String, Value>]) {
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r["ocid"], "ocds-awd-one");
        assert_eq!(r["tender_id"], "current");
        assert_eq!(r["bid_count"], 4);
        assert_eq!(r["jurisdiction"], "Kerala");
        assert_eq!(r["fiscal_year"], "FY 2025-26");
    }

    #[test]
    fn json_source_rows_keep_original_positions_across_wrappers() {
        let data = json!([null,{"id":"second"},{"id":"custom","source_row_index":99}]);
        for wrapped in [
            data.clone(),
            json!({"records":data}),
            json!({"data":data}),
            json!({"success":true,"result":{"records":data}}),
            json!({"success":true,"result":{"results":data}}),
        ] {
            let raw = serde_json::to_vec(&wrapped).unwrap();
            let parsed = parse_json_bytes(&raw, "test.json", 3).unwrap();
            assert_eq!(parsed.records.len(), 2);
            assert_eq!(parsed.records[0].get("source_row_index"), Some(&json!(2)));
            assert_eq!(parsed.records[1]["source_row_index"], 99);
            assert_eq!(parsed.payload, Some(wrapped));
        }
    }

    #[test]
    fn json_source_rows_reject_ckan_failures_but_keep_ordinary_false_fields() {
        let failure = json!({"help":"https://example.gov.in/api","success":false,"error":{"message":"missing resource","__type":"Not Found Error"}});
        let raw = serde_json::to_vec(&failure).unwrap();
        assert!(matches!(
            parse_json_bytes(&raw, "query", 3),
            Err(ConnectorError::Parse(_))
        ));
        assert!(matches!(
            parse_jsonl_bytes(&raw, "query", 3),
            Err(ConnectorError::Parse(_))
        ));
        let ordinary = br#"{"success":false,"quantity":0}"#;
        assert_eq!(
            parse_json_bytes(ordinary, "a.json", 1).unwrap().records[0]["quantity"],
            0
        );
    }

    #[test]
    fn json_source_rows_single_objects_obey_the_same_row_limit_as_arrays() {
        for doc in [
            json!({"year":"2025"}),
            json!({"ocid":"one","tender":{"id":"T1"}}),
        ] {
            let raw = serde_json::to_vec(&doc).unwrap();
            assert!(matches!(
                parse_json_bytes(&raw, "raw.json", 0),
                Err(ConnectorError::RowLimitExceeded(_))
            ));
            assert!(matches!(
                parse_jsonl_bytes(&raw, "raw.jsonl", 0),
                Err(ConnectorError::RowLimitExceeded(_))
            ));
        }
        assert!(parse_json_bytes(b"[]", "empty.json", 0)
            .unwrap()
            .records
            .is_empty());
    }

    #[test]
    fn ocds_record_json_uses_one_compiled_tender_in_all_containers() {
        let rec = record_with_compiled_and_history();
        for doc in [rec.clone(), json!([rec]), json!({"records":[rec]})] {
            let bytes = serde_json::to_vec(&doc).unwrap();
            let parsed = parse_json_bytes(&bytes, "test.json", 1).unwrap();
            assert_current_record(&parsed.records);
            assert_eq!(parsed.payload, Some(doc));
        }
        let mut no_history = rec.clone();
        no_history.as_object_mut().unwrap().remove("releases");
        assert_current_record(
            &parse_json_bytes(&serde_json::to_vec(&no_history).unwrap(), "test.json", 1)
                .unwrap()
                .records,
        );
    }

    #[test]
    fn ocds_record_dated_history_and_mixed_packages_preserve_counts() {
        let record = json!({"ocid":"ocds-awd-dated","releases":[
            {"date":"2025-09-01T09:30:00Z","tender":{"id":"latest"}},
            {"date":"2025-09-01T11:30:00+05:30","tender":{"id":"older"}}
        ]});
        let doc = json!({"records":[{"id":"plain"},record]});
        let raw = serde_json::to_vec(&doc).unwrap();
        let (rows, _, _) = parse_jsonl_bytes(&raw, "data.ndjson", 2).unwrap();
        let parsed = parse_json_bytes(&raw, "data.json", 2).unwrap();
        assert_eq!(rows, parsed.records);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["id"], "plain");
        assert_eq!(rows[1]["source_row_index"], 2);
        assert_eq!(rows[1]["tender_id"], "latest");
        let twice = [raw.as_slice(), b"\n", raw.as_slice()].concat();
        assert!(matches!(
            parse_jsonl_bytes(&twice, "data.ndjson", 3),
            Err(ConnectorError::RowLimitExceeded(_))
        ));
    }

    #[test]
    fn ocds_record_jsonl_does_not_double_count_prior_versions() {
        let rec = record_with_compiled_and_history();
        for doc in [rec.clone(), json!({"records":[rec]})] {
            let bytes = serde_json::to_vec(&doc).unwrap();
            let (rows, _, fmt) = parse_jsonl_bytes(&bytes, "data.ndjson", 1).unwrap();
            assert_current_record(&rows);
            assert_eq!(fmt, "ocds_jsonl");
        }
        let mut conflicting = rec.clone();
        conflicting["compiledRelease"]["ocid"] = json!("ocds-awd-two");
        let raw = serde_json::to_vec(&conflicting).unwrap();
        assert!(matches!(
            parse_jsonl_bytes(&raw, "data.jsonl", 10),
            Err(ConnectorError::Parse(_))
        ));
        assert!(matches!(
            parse_json_bytes(&raw, "data.json", 10),
            Err(ConnectorError::Parse(_))
        ));
    }

    #[test]
    fn ocds_record_history_is_distinct_from_a_release_package() {
        let mut rec = record_with_compiled_and_history();
        rec.as_object_mut().unwrap().remove("compiledRelease");
        for doc in [rec.clone(), json!([rec]), json!({"records":[rec]})] {
            let parsed =
                parse_json_bytes(&serde_json::to_vec(&doc).unwrap(), "test.json", 2).unwrap();
            assert_eq!(parsed.records.len(), 1);
            assert_eq!(parsed.records[0]["tender_id"], "interim");
            assert_eq!(parsed.records[0]["ocid"], "ocds-awd-one");
        }
        let releases = json!({"releases":[
            {"ocid":"ocds-a","tender":{"id":"A"}},
            {"ocid":"ocds-b","tender":{"id":"B"}}
        ]});
        let raw = serde_json::to_vec(&releases).unwrap();
        assert_eq!(
            parse_json_bytes(&raw, "p.json", 2).unwrap().records.len(),
            2
        );
        assert_eq!(parse_jsonl_bytes(&raw, "p.jsonl", 2).unwrap().0.len(), 2);
        assert!(matches!(
            parse_jsonl_bytes(&raw, "p.jsonl", 1),
            Err(ConnectorError::RowLimitExceeded(_))
        ));
    }

    #[test]
    fn ocds_publisher_name_never_used_as_jurisdiction_d48() {
        // 1. Release package JSON: publisher.name="CivicDataLab" with Assam source_ref -> State:Assam
        let rel_pkg = serde_json::to_vec(&json!({
            "publisher": {"name": "CivicDataLab"},
            "releases": [{"ocid": "ocds-p1", "tender": {"id": "T1"}}]
        }))
        .unwrap();
        let parsed_assam = parse_json_bytes(
            &rel_pkg,
            "https://raw.githubusercontent.com/CivicDataLab/assam-tenders-data/main/tenders.json",
            100,
        )
        .unwrap();
        assert_eq!(
            parsed_assam.records[0].get("jurisdiction"),
            Some(&json!("State:Assam"))
        );

        // Generic URL with publisher.name="National Informatics Centre" -> Union of India (NOT publisher name!)
        let parsed_generic = parse_json_bytes(
            &serde_json::to_vec(&json!({
                "publisher": {"name": "National Informatics Centre"},
                "releases": [{"ocid": "ocds-p2", "tender": {"id": "T2"}}]
            }))
            .unwrap(),
            "https://data.example.org/tenders.json",
            100,
        )
        .unwrap();
        assert_eq!(
            parsed_generic.records[0].get("jurisdiction"),
            Some(&json!("Union of India"))
        );

        // 2. Record package JSON
        let rec_pkg = serde_json::to_vec(&json!({
            "publisher": {"name": "Open Contracting Publisher"},
            "records": [{"ocid": "ocds-r1", "compiledRelease": {"ocid": "ocds-r1", "tender": {"id": "TR1"}}}]
        }))
        .unwrap();
        let parsed_rec =
            parse_json_bytes(&rec_pkg, "https://data.example.org/recs.json", 100).unwrap();
        assert_eq!(
            parsed_rec.records[0].get("jurisdiction"),
            Some(&json!("Union of India"))
        );

        // 3. JSONL release package
        let jsonl_pkg = format!(
            "{}\n",
            json!({
                "publisher": {"name": "CivicDataLab"},
                "releases": [{"ocid": "ocds-l1", "tender": {"id": "TL1"}}]
            })
        );
        let (jsonl_recs, _, _) = parse_jsonl_bytes(
            jsonl_pkg.as_bytes(),
            "https://data.example.org/pkg.jsonl",
            100,
        )
        .unwrap();
        assert_eq!(
            jsonl_recs[0].get("jurisdiction"),
            Some(&json!("Union of India"))
        );
    }

    #[test]
    fn html_parses_independent_tables_two_column_and_hindi_headers_d50_d55() {
        let html = r#"
            <html><body>
              <table>
                <thead><tr><th>Dept</th><th>Scheme</th><th>Budget</th></tr></thead>
                <tbody><tr><td>PWD</td><td>Roads</td><td>100</td></tr></tbody>
              </table>
              <table>
                <thead><tr><th>Vendor</th><th>Contract</th><th>Amount</th></tr></thead>
                <tbody><tr><td>Alpha Co</td><td>C-01</td><td>500</td></tr></tbody>
              </table>
              <table>
                <tr><td>State</td><td>Allocation</td></tr>
                <tr><td>Kerala</td><td>250</td></tr>
              </table>
              <table>
                <tr><th>विभाग</th><th>बजट</th></tr>
                <tr><td>स्वास्थ्य</td><td>750</td></tr>
              </table>
            </body></html>
        "#;
        let (recs, _, fmt) =
            parse_html_bytes(html.as_bytes(), "https://portal.gov.in/report.html", 100).unwrap();
        assert_eq!(fmt, "html_table");
        assert_eq!(
            recs.len(),
            4,
            "must extract 1 data row from each of the 4 independent tables"
        );

        // Table 1
        assert_eq!(recs[0].get("Dept"), Some(&json!("PWD")));
        assert_eq!(recs[0].get("Scheme"), Some(&json!("Roads")));
        assert_eq!(recs[0].get("Budget"), Some(&json!("100")));

        // Table 2 (same 3-column width, MUST use its OWN headers, NOT Table 1's!)
        assert_eq!(recs[1].get("Vendor"), Some(&json!("Alpha Co")));
        assert_eq!(recs[1].get("Contract"), Some(&json!("C-01")));
        assert_eq!(recs[1].get("Amount"), Some(&json!("500")));
        assert!(recs[1].get("Dept").is_none());

        // Table 3 (2-column English table, NOT dropped!)
        assert_eq!(recs[2].get("State"), Some(&json!("Kerala")));
        assert_eq!(recs[2].get("Allocation"), Some(&json!("250")));

        // Table 4 (2-column Hindi/Devanagari-only headers, NOT dropped!)
        assert_eq!(recs[3].get("विभाग"), Some(&json!("स्वास्थ्य")));
        assert_eq!(recs[3].get("बजट"), Some(&json!("750")));
    }

    #[test]
    fn two_column_semicolon_csv_sniffed_and_parsed_d57() {
        let csv_bytes = b"buyer;amount_inr\nAssam PWD;500000\nKerala Health;750000\n";
        assert_eq!(
            sniff_csv_delimiter_from_sample(std::str::from_utf8(csv_bytes).unwrap()),
            b';'
        );
        assert_eq!(
            infer_format(csv_bytes, "primary-source", "", ""),
            "csv",
            "extensionless 2-column semicolon CSV must sniff as csv"
        );
        let (rows, _) = parse_csv_bytes(csv_bytes, "two_col.csv", 100).expect("parse ok");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get("buyer"), Some(&json!("Assam PWD")));
        assert_eq!(rows[0].get("amount_inr"), Some(&json!("500000")));
        assert_eq!(rows[1].get("buyer"), Some(&json!("Kerala Health")));
        assert_eq!(rows[1].get("amount_inr"), Some(&json!("750000")));

        // Quoted commas inside a 2-column semicolon CSV must still sniff semicolon
        let quoted_semi = b"\"Dept, State\";Amount\n\"PWD, Assam\";900\n";
        let (qrows, _) = parse_csv_bytes(quoted_semi, "quoted.csv", 100).expect("parse quoted ok");
        assert_eq!(qrows.len(), 1);
        assert_eq!(qrows[0].get("Dept, State"), Some(&json!("PWD, Assam")));
        assert_eq!(qrows[0].get("Amount"), Some(&json!("900")));
    }

    #[test]
    fn worldbank_multipliers_award_date_rejected_bidders_and_method_f012_f033_f104_f105_f107() {
        let wb_json = serde_json::to_vec(&json!({
            "procnotices": [
                {
                    "id": "WB-CRORE",
                    "bid_reference_no": "REF-CR",
                    "noticedate": "2025-01-10",
                    "submission_date": "2024-12-01",
                    "procurement_method_code": "LIB",
                    "agency_name": "Road Dept",
                    "notice_text": "<div>Ref: REF-CR</div><h3>Awarded Bidder(s)</h3><p>Name: Alpha Builders (11)</p><p>Signed Contract Price: INR 2 crore</p>"
                },
                {
                    "id": "WB-LAKH",
                    "bid_reference_no": "REF-LK",
                    "noticedate": "2025-02-01",
                    "procurement_method_code": "DC",
                    "agency_name": "Water Dept",
                    "notice_text": "<div>Ref: REF-LK</div><h3>Awarded Bidder(s)</h3><p>Name: Beta Co (22)</p><p>Signed Contract Price: 4.5 lakh INR</p>"
                },
                {
                    "id": "WB-REJ-ONLY",
                    "bid_reference_no": "REF-REJ",
                    "noticedate": "2025-03-01",
                    "agency_name": "Health Dept",
                    "notice_text": "<div>Ref: REF-REJ</div><h3>Rejected Bidder(s)</h3><p>Name: Rejected Co (33)</p>"
                }
            ]
        }))
        .unwrap();
        let parsed = parse_json_bytes(&wb_json, "/tmp/local_wb.json", 100).unwrap();
        assert_eq!(parsed.records.len(), 3);

        // F012: multipliers applied
        assert_eq!(
            parsed.records[0].get("award_value_inr"),
            Some(&json!(20_000_000.0))
        );
        assert_eq!(
            parsed.records[1].get("award_value_inr"),
            Some(&json!(450_000.0))
        );
        // F033: noticedate/submission_date NOT mapped to award_date
        assert_eq!(parsed.records[0].get("award_date"), Some(&json!("")));
        assert_eq!(
            parsed.records[0].get("publish_date"),
            Some(&json!("2025-01-10"))
        );
        assert_eq!(
            parsed.records[0].get("submission_date"),
            Some(&json!("2024-12-01"))
        );
        // F105: method preserved/normalized without defaulting to "open"
        assert_eq!(
            parsed.records[0].get("procurement_method"),
            Some(&json!("limited"))
        );
        assert_eq!(
            parsed.records[1].get("procurement_method"),
            Some(&json!("direct"))
        );
        assert_eq!(
            parsed.records[2].get("procurement_method"),
            Some(&json!(""))
        );
        // F104: rejected-only notice does NOT fabricate qualified_bid_count = 1
        assert_eq!(
            parsed.records[2].get("qualified_bid_count"),
            Some(&Value::Null)
        );
        assert_eq!(parsed.records[2].get("bid_count"), Some(&Value::Null));
        // F107: local path does NOT fabricate projects.worldbank.org URL
        assert_eq!(parsed.records[0].get("source_url"), None);

        // F107: local PDF & HTML do NOT fabricate agency URLs
        let pdf_bytes = build_minimal_test_pdf("Audit summary text");
        let (pdf_recs, _, _) =
            parse_pdf_bytes(&pdf_bytes, "/tmp/local.pdf", 10, 10000, Some(false)).unwrap();
        assert_eq!(pdf_recs[0].get("source_url"), None);
        let html = b"<table><tr><th>Dept</th><th>Budget</th></tr><tr><td>PWD</td><td>100</td></tr></table>";
        let (html_recs, _, _) = parse_html_bytes(html, "/tmp/local.html", 100).unwrap();
        assert_eq!(html_recs[0].get("source_url"), None);
    }

    #[test]
    fn spreadsheet_datetimes_control_the_actual_bid_window() {
        let sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
            <row>
            <c t="inlineStr"><is><t>ocid</t></is></c><c t="inlineStr"><is><t>tender/id</t></is></c>
            <c t="inlineStr"><is><t>tender/tenderPeriod/startDate</t></is></c>
            <c t="inlineStr"><is><t>tender/tenderPeriod/endDate</t></is></c></row>
            <row><c t="inlineStr"><is><t>ocds-1</t></is></c><c><v>1</v></c>
            <c s="1"><v>45292.75</v></c><c s="1"><v>45306.25</v></c></row>
            <row><c t="inlineStr"><is><t>ocds-2</t></is></c><c><v>2</v></c>
            <c s="1"><v>45292.75</v></c><c s="1"><v>45292.25</v></c></row>
        </sheetData></worksheet>"#;
        let workbook = make_xlsx(&[("Data", sheet)], "worksheets/");
        let mut writer = zip::ZipWriter::new_append(Cursor::new(workbook)).unwrap();
        writer
            .start_file("xl/styles.xml", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(br#"<styleSheet><cellXfs count="2"><xf numFmtId="0"/><xf numFmtId="22" applyNumberFormat="1"/></cellXfs></styleSheet>"#).unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        let parsed = parse_xlsx_bytes(
            &bytes,
            "data.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .unwrap();
        assert_eq!(parsed.records[0]["bid_window_days"], 13);
        assert!(parsed.records[1]["bid_window_days"].is_null());
    }

    #[test]
    fn spreadsheet_datetimes_preserve_dates_across_both_epochs() {
        for (n, epoch, expected) in [
            (59.0, false, "1900-02-28"),
            (61.0, false, "1900-03-01"),
            (45292.0, false, "2024-01-01"),
            (45292.5, false, "2024-01-01T12:00:00"),
            (0.0, true, "1904-01-01"),
            (0.75, true, "1904-01-01T18:00:00"),
            (45292.0 + 0.125 / 86400.0, false, "2024-01-01T00:00:00.125"),
        ] {
            assert_eq!(
                excel_serial_to_iso_date(n, epoch).as_deref(),
                Some(expected)
            );
        }
        assert!(excel_serial_to_iso_date(60.0, false).is_none());
        assert!(excel_serial_to_iso_date(2_958_465.0, true).is_none());
        assert!(excel_serial_to_iso_date(2_958_465.5, false).is_some());
    }

    fn joined_awards(base: Value, awards: &[Value]) -> Result<Map<String, Value>, ConnectorError> {
        let mut tender = base.as_object().unwrap().clone();
        let refs = awards
            .iter()
            .map(|v| v.as_object().unwrap())
            .collect::<Vec<_>>();
        merge_award_rows_into_base(
            &mut tender,
            &refs,
            &mut 0,
            &mut 0,
            DEFAULT_MAX_XLSX_MATERIALIZED_BYTES,
        )?;
        Ok(normalize_ocds_flat_row(&tender, "test.xlsx", 2))
    }

    fn parse_two_tender_sheet(
        second_ocid: &str,
        tender_b: &str,
        award_ref: &str,
    ) -> Result<ParsedXlsx, ConnectorError> {
        let tenders = format!(
            r#"<worksheet><sheetData>
            <row><c t="inlineStr"><is><t>ocid</t></is></c><c t="inlineStr"><is><t>tender/id</t></is></c></row>
            <row><c t="inlineStr"><is><t>shared</t></is></c><c t="inlineStr"><is><t>A</t></is></c></row>
            <row><c t="inlineStr"><is><t>{second_ocid}</t></is></c><c t="inlineStr"><is><t>{tender_b}</t></is></c></row>
        </sheetData></worksheet>"#
        );
        let awards = format!(
            r#"<worksheet><sheetData>
            <row><c t="inlineStr"><is><t>ocid</t></is></c><c t="inlineStr"><is><t>tender/id</t></is></c>
            <c t="inlineStr"><is><t>awards/0/value/amount</t></is></c><c t="inlineStr"><is><t>awards/0/value/currency</t></is></c></row>
            <row><c t="inlineStr"><is><t>shared</t></is></c><c t="inlineStr"><is><t>{award_ref}</t></is></c>
            <c><v>700</v></c><c t="inlineStr"><is><t>INR</t></is></c></row>
        </sheetData></worksheet>"#
        );
        let workbook = make_xlsx(&[("tenders", &tenders), ("awards", &awards)], "worksheets/");
        parse_xlsx_bytes(
            &workbook,
            "data.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
    }

    #[test]
    fn tender_joins_use_explicit_id_to_resolve_shared_procurements() {
        let parsed = parse_two_tender_sheet("shared", "B", "B").unwrap();
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.records[0]["tender_id"], "A");
        assert!(parsed.records[0]["total_award_value_inr"].is_null());
        assert_eq!(parsed.records[1]["total_award_value_inr"], 700.0);
    }

    #[test]
    fn tender_joins_reject_missing_conflicting_and_nonunique_references() {
        for (second, reference) in [("B", ""), ("A", "A"), ("B", "C")] {
            assert!(matches!(
                parse_two_tender_sheet("shared", second, reference),
                Err(ConnectorError::Parse(_))
            ));
        }
    }

    #[test]
    fn tender_joins_check_explicit_references_even_for_unique_procurements() {
        assert!(matches!(
            parse_two_tender_sheet("other", "B", "B"),
            Err(ConnectorError::Parse(_))
        ));
        let parsed = parse_two_tender_sheet("other", "B", "").unwrap();
        assert_eq!(parsed.records[0]["total_award_value_inr"], 700.0);
        assert!(parsed.records[1]["total_award_value_inr"].is_null());
    }

    #[test]
    fn spreadsheet_award_repeats_do_not_multiply_spend() {
        let tender = json!({"ocid":"ocds-1","tender/id":"T1","awards/0/id":"A1","awards/0/value/amount":"250","awards/0/value/currency":"INR"});
        let row = json!({"ocid":"ocds-1","awards/0/id":"A1","awards/0/value/amount":"250","awards/0/value/currency":"INR","awards/0/suppliers/0/name":"Supplier"});
        let output = joined_awards(tender, &[row.clone(), row.clone()]).unwrap();
        assert_eq!(output["total_award_value_inr"], 250.0);
        assert_eq!(output["awards"].as_array().unwrap().len(), 1);
        assert_eq!(output["awards"][0]["suppliers"][0]["name"], "Supplier");
        let mut distinct = row.clone();
        distinct["awards/0/id"] = json!("A2");
        let output = joined_awards(json!({}), &[row.clone(), distinct]).unwrap();
        assert_eq!(output["total_award_value_inr"], 500.0);
        let mut anonymous = row;
        anonymous.as_object_mut().unwrap().remove("awards/0/id");
        assert_eq!(
            joined_awards(json!({}), &[anonymous.clone(), anonymous]).unwrap()
                ["total_award_value_inr"],
            500.0
        );
    }

    #[test]
    fn spreadsheet_award_conflicts_cannot_overwrite_money_or_status() {
        let row = json!({"awards/0/id":"A1","awards/0/value/amount":"250","awards/0/value/currency":"INR","awards/0/status":"active"});
        for (key, bad) in [
            ("awards/0/value/amount", "500"),
            ("awards/0/value/currency", "USD"),
            ("awards/0/status", "cancelled"),
            ("award_status", "cancelled"),
        ] {
            let mut other = json!({"awards/0/id":"A1"});
            other[key] = json!(bad);
            assert!(
                matches!(
                    joined_awards(json!({}), &[row.clone(), other]),
                    Err(ConnectorError::Parse(_))
                ),
                "{key}"
            );
        }
    }

    #[test]
    fn spreadsheet_award_limit_counts_all_slots_within_a_sheet_row() {
        let mut row = json!({});
        for i in 0..=MAX_XLSX_AWARDS_PER_OCID {
            row[format!("awards/{i}/id")] = json!(format!("A{i}"));
        }
        assert!(matches!(
            joined_awards(json!({}), std::slice::from_ref(&row)),
            Err(ConnectorError::SizeLimitExceeded(_))
        ));
        assert!(matches!(
            joined_awards(row, &[]),
            Err(ConnectorError::SizeLimitExceeded(_))
        ));
    }

    #[test]
    fn xlsx_dates_multi_award_join_and_duplicate_headers_f111_f112_f113_f114() {
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";

        let styles = format!(
            r#"<?xml version="1.0"?><styleSheet xmlns="{ns}"><numFmts count="1"><numFmt numFmtId="164" formatCode="dd-mmm-yyyy"/></numFmts><cellXfs count="3"><xf numFmtId="0"/><xf numFmtId="14" applyNumberFormat="1"/><xf numFmtId="164" applyNumberFormat="1"/></cellXfs></styleSheet>"#
        );
        let tenders = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
            <row r="1"><c r="A1" t="inlineStr"><is><t>ocid</t></is></c><c r="B1" t="inlineStr"><is><t>tender/id</t></is></c><c r="C1" t="inlineStr"><is><t>tender/value/amount</t></is></c><c r="Z1" t="inlineStr"><is><t>amount</t></is></c><c r="AA1" t="inlineStr"><is><t>amount</t></is></c></row>
            <row r="2"><c r="A2" t="inlineStr"><is><t>ocds-multi-1</t></is></c><c r="B2" t="inlineStr"><is><t>T-MULTI</t></is></c><c r="C2"><v>500000</v></c><c r="Z2"><v>10</v></c><c r="AA2"><v>20</v></c></row>
            </sheetData></worksheet>"#
        );
        let awards = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
            <row r="1"><c r="A1" t="inlineStr"><is><t>ocid</t></is></c><c r="B1" t="inlineStr"><is><t>awards/0/id</t></is></c><c r="C1" t="inlineStr"><is><t>awards/0/date</t></is></c><c r="D1" t="inlineStr"><is><t>awards/0/value/amount</t></is></c><c r="E1" t="inlineStr"><is><t>awards/0/suppliers/0/name</t></is></c></row>
            <row r="2"><c r="A2" t="inlineStr"><is><t>ocds-multi-1</t></is></c><c r="B2" t="inlineStr"><is><t>AW-1</t></is></c><c r="C2" s="1"><v>45677</v></c><c r="D2"><v>200000</v></c><c r="E2" t="inlineStr"><is><t>Vendor One</t></is></c></row>
            <row r="3"><c r="A3" t="inlineStr"><is><t>ocds-multi-1</t></is></c><c r="B3" t="inlineStr"><is><t>AW-2</t></is></c><c r="C3" s="2"><v>45678</v></c><c r="D3"><v>300000</v></c><c r="E3" t="inlineStr"><is><t>Vendor Two</t></is></c></row>
            </sheetData></worksheet>"#
        );
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/styles.xml", opts).unwrap();
            zw.write_all(styles.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(tenders.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
            zw.write_all(awards.as_bytes()).unwrap();
            let wb = format!(
                r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="tenders" sheetId="1" r:id="rId1"/><sheet name="awards" sheetId="2" r:id="rId2"/></sheets></workbook>"#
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
        let parsed = parse_xlsx_bytes(
            &cursor.into_inner(),
            "https://eprocure.gov.in/multi.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .unwrap();
        // F112: one record per tender with both awards attached
        assert_eq!(parsed.records.len(), 1);
        let rec = &parsed.records[0];
        assert_eq!(rec.get("tender_estimate_inr"), Some(&json!(500_000.0)));
        assert_eq!(rec.get("award_count"), Some(&json!(2)));
        assert_eq!(rec.get("total_award_value_inr"), Some(&json!(500_000.0)));
        // F111: Excel serials converted to ISO dates
        assert_eq!(rec.get("award_date"), Some(&json!("2025-01-20")));
        assert_eq!(rec.get("awards/1/date"), Some(&json!("2025-01-21")));
        // F113: physical column order (Z before AA) and duplicate header disambiguation
        assert_eq!(rec.get("amount"), Some(&json!("10")));
        assert_eq!(rec.get("amount_2"), Some(&json!("20")));

        // F113: CSV and HTML duplicate header disambiguation
        let (csv_rows, _) = parse_csv_bytes(b"col,col,col_2\n1,2,3\n", "dup.csv", 10).unwrap();
        assert_eq!(csv_rows[0].get("col"), Some(&json!("1")));
        assert_eq!(csv_rows[0].get("col_2"), Some(&json!("3")));
        assert_eq!(csv_rows[0].get("col_3"), Some(&json!("2")));

        let (html_rows, _, _) = parse_html_bytes(
            b"<table><tr><th>Amt</th><th>Amt</th></tr><tr><td>100</td><td>200</td></tr></table>",
            "dup.html",
            10,
        )
        .unwrap();
        assert_eq!(html_rows[0].get("Amt"), Some(&json!("100")));
        assert_eq!(html_rows[0].get("Amt_2"), Some(&json!("200")));

        // F114: top-level array and `records` scan beyond index 0
        let arr_json = serde_json::to_vec(&json!([
            {"plain": "first"},
            {"ocid": "ocds-arr-2", "tender": {"id": "TA2", "procurementMethod": "open"}}
        ]))
        .unwrap();
        let parsed_arr =
            parse_json_bytes(&arr_json, "https://eprocure.gov.in/arr.json", 10).unwrap();
        assert_eq!(parsed_arr.format, "ocds_json");
        assert_eq!(parsed_arr.records.len(), 2);
        assert_eq!(
            parsed_arr.records[1].get("ocid"),
            Some(&json!("ocds-arr-2"))
        );

        let rec_pkg = serde_json::to_vec(&json!({
            "records": [
                {"plain": "row0"},
                {"ocid": "ocds-rec-2", "releases": [{"tender": {"id": "TR2"}}]}
            ]
        }))
        .unwrap();
        let parsed_pkg =
            parse_json_bytes(&rec_pkg, "https://eprocure.gov.in/pkg.json", 10).unwrap();
        assert_eq!(parsed_pkg.format, "ocds_json");
        assert_eq!(parsed_pkg.records.len(), 2);
        assert_eq!(
            parsed_pkg.records[1].get("ocid"),
            Some(&json!("ocds-rec-2"))
        );
    }

    #[test]
    fn xlsx_materialized_cap_column_overflow_booleans_and_banner_cp01_cp12_cp14_cp22() {
        // CP-14: checked column-index arithmetic and Excel max-column bound (XFD = 16383)
        assert_eq!(col_letters_to_index("A").unwrap(), 0);
        assert_eq!(col_letters_to_index("XFD").unwrap(), 16_383);
        assert!(matches!(
            col_letters_to_index("XFE"),
            Err(ConnectorError::Parse(_))
        ));
        assert!(matches!(
            col_letters_to_index("AAAAAAAAAAAAAAAAAAAA"),
            Err(ConnectorError::Parse(_))
        ));

        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";

        // CP-14 + CP-22: boolean & error cells, <rPh> phonetic skip, xml:space="preserve",
        // and single-cell row-1 title banner preserving multi-column row-2 header.
        let sst = format!(
            r#"<?xml version="1.0"?><sst xmlns="{ns}" count="2" uniqueCount="2">
                <si><t xml:space="preserve">  Title Banner  </t><rPh sb="0" eb="5"><t>PHONETIC</t></rPh></si>
                <si><r><t>Health</t></r><rPh sb="0" eb="6"><t>SKIPME</t></rPh></si>
            </sst>"#
        );
        let sheet = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
                <row r="1"><c r="A1" t="s"><v>0</v></c></row>
                <row r="2">
                    <c r="A2" t="inlineStr"><is><t>Dept</t></is></c>
                    <c r="B2" t="inlineStr"><is><t>Active</t></is></c>
                    <c r="C2" t="inlineStr"><is><t>Closed</t></is></c>
                    <c r="D2" t="inlineStr"><is><t>ErrCol</t></is></c>
                </row>
                <row r="3">
                    <c r="A3" t="s"><v>1</v></c>
                    <c r="B3" t="b"><v>1</v></c>
                    <c r="C3" t="b"><v>0</v></c>
                    <c r="D3" t="e"><v>#DIV/0!</v></c>
                </row>
            </sheetData></worksheet>"#
        );
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(sst.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(sheet.as_bytes()).unwrap();
            let wb = format!(
                r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets></workbook>"#
            );
            let rels = format!(
                r#"<?xml version="1.0"?><Relationships xmlns="{pkg_rns}"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#
            );
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let parsed = parse_xlsx_bytes(
            &cursor.into_inner(),
            "banner.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect("parse banner xlsx");
        assert_eq!(parsed.records.len(), 1);
        let row = &parsed.records[0];
        assert_eq!(row.get("Dept"), Some(&json!("Health")));
        assert_eq!(row.get("Active"), Some(&json!("true")));
        assert_eq!(row.get("Closed"), Some(&json!("false")));
        assert_eq!(row.get("ErrCol"), Some(&json!("")));

        // CP-01: shared-string heap amplification fails closed with SizeLimitExceeded
        let big_str = "X".repeat(512 * 1024);
        let amp_sst = format!(
            r#"<?xml version="1.0"?><sst xmlns="{ns}" count="1" uniqueCount="1"><si><t>{big_str}</t></si></sst>"#
        );
        let mut amp_rows = String::from(
            r#"<row r="1"><c r="A1" t="inlineStr"><is><t>C1</t></is></c><c r="B1" t="inlineStr"><is><t>C2</t></is></c></row>"#,
        );
        for r in 2..=80 {
            amp_rows.push_str(&format!(
                r#"<row r="{r}"><c r="A{r}" t="s"><v>0</v></c><c r="B{r}" t="s"><v>0</v></c></row>"#
            ));
        }
        let amp_sheet = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>{amp_rows}</sheetData></worksheet>"#
        );
        let mut amp_cur = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut amp_cur);
            let opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(amp_sst.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(amp_sheet.as_bytes()).unwrap();
            let wb = format!(
                r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="Big" sheetId="1" r:id="rId1"/></sheets></workbook>"#
            );
            let rels = format!(
                r#"<?xml version="1.0"?><Relationships xmlns="{pkg_rns}"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#
            );
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let amp_err = parse_xlsx_bytes(
            &amp_cur.into_inner(),
            "amp.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect_err("shared-string amplification must fail closed");
        assert!(matches!(amp_err, ConnectorError::SizeLimitExceeded(_)));

        // CP-12: OCDS awards join fan-out > MAX_XLSX_AWARDS_PER_OCID fails closed
        let tenders = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
                <row r="1"><c r="A1" t="inlineStr"><is><t>ocid</t></is></c><c r="B1" t="inlineStr"><is><t>tender/id</t></is></c></row>
                <row r="2"><c r="A2" t="inlineStr"><is><t>ocds-fanout</t></is></c><c r="B2" t="inlineStr"><is><t>T1</t></is></c></row>
            </sheetData></worksheet>"#
        );
        let mut award_rows = String::from(
            r#"<row r="1"><c r="A1" t="inlineStr"><is><t>ocid</t></is></c><c r="B1" t="inlineStr"><is><t>awards/0/id</t></is></c></row>"#,
        );
        for i in 0..70 {
            let r = i + 2;
            award_rows.push_str(&format!(
                r#"<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>ocds-fanout</t></is></c><c r="B{r}" t="inlineStr"><is><t>AW-{i}</t></is></c></row>"#
            ));
        }
        let awards = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>{award_rows}</sheetData></worksheet>"#
        );
        let fanout_xlsx = make_xlsx(&[("tenders", &tenders), ("awards", &awards)], "worksheets/");
        let fanout_err = parse_xlsx_bytes(
            &fanout_xlsx,
            "https://eprocure.gov.in/fanout.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect_err("excessive awards per ocid must fail closed");
        assert!(matches!(fanout_err, ConnectorError::SizeLimitExceeded(_)));
    }

    #[test]
    fn html_deep_dom_colspan_rowspan_csv_encoding_xml_and_pdf_cp02_cp08_cp13_cp23_cp24() {
        // CP-02a: deeply nested HTML does not stack overflow
        let mut deep_html = String::new();
        for _ in 0..1_200 {
            deep_html.push_str("<div><span>");
        }
        deep_html.push_str("Budget Total 42");
        for _ in 0..1_200 {
            deep_html.push_str("</span></div>");
        }
        let vis = extract_html_visible_text(deep_html.as_bytes(), 4096);
        assert!(vis.len() <= 4096);

        // CP-13: colspan/rowspan alignment + nested table isolation
        let span_html = b"<table>
            <tr><th>Dept</th><th>Q1</th><th>Q2</th><th>Q3</th></tr>
            <tr><td rowspan=\"2\">PWD</td><td colspan=\"2\">100</td><td>999</td></tr>
            <tr><td>200</td><td>300<table><tr><td>INNER</td></tr></table></td><td>400</td></tr>
        </table>";
        let (rows, _, _) = parse_html_bytes(span_html, "span.html", 50).expect("parse span html");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get("Dept"), Some(&json!("PWD")));
        assert_eq!(rows[0].get("Q1"), Some(&json!("100")));
        assert_eq!(rows[0].get("Q2"), Some(&json!("")));
        assert_eq!(rows[0].get("Q3"), Some(&json!("999")));
        assert_eq!(rows[1].get("Dept"), Some(&json!("PWD")));
        assert_eq!(rows[1].get("Q1"), Some(&json!("200")));
        assert_eq!(rows[1].get("Q2"), Some(&json!("300")));
        assert_eq!(rows[1].get("Q3"), Some(&json!("400")));

        // CP-23: CR-only CSV lines, quote-aware '#' headers, UTF-16LE & Windows-1252 decoding
        let cr_csv = b"# Exported report\rDept,Amount\rHealth,500\rEdu,700\r";
        let (cr_rows, _) = parse_csv_bytes(cr_csv, "cr.csv", 10).expect("parse cr csv");
        assert_eq!(cr_rows.len(), 2);
        assert_eq!(cr_rows[0].get("Dept"), Some(&json!("Health")));
        assert_eq!(cr_rows[1].get("Amount"), Some(&json!("700")));

        let quoted_hash_csv = b"\"# Dept,Name\",Amount\nPWD,400\n";
        let (qh_rows, _) = parse_csv_bytes(quoted_hash_csv, "qh.csv", 10).expect("quoted hash csv");
        assert_eq!(qh_rows.len(), 1);
        assert_eq!(qh_rows[0].get("# Dept,Name"), Some(&json!("PWD")));
        assert_eq!(qh_rows[0].get("Amount"), Some(&json!("400")));

        let mut utf16le_csv = vec![0xFF, 0xFE];
        for u in "Dept,Amount\nRail,900\n".encode_utf16() {
            utf16le_csv.extend_from_slice(&u.to_le_bytes());
        }
        let (u16_rows, _) = parse_csv_bytes(&utf16le_csv, "u16.csv", 10).expect("utf16le csv");
        assert_eq!(u16_rows.len(), 1);
        assert_eq!(u16_rows[0].get("Dept"), Some(&json!("Rail")));

        let cp1252_bytes = b"Dept,Label\nRoads,NH\x9644 Caf\xe9\n";
        let decoded = decode_text_bytes(cp1252_bytes);
        assert!(decoded.contains("NH\u{2013}44 Caf\u{00e9}"));

        // CP-24b: zero-copy case-insensitive XML DTD/ENTITY rejection
        assert!(matches!(
            check_xml_safe(b"<?xml version=\"1.0\"?><!doctype a><root/>", "lc.xml"),
            Err(ConnectorError::UnsafeXml(_))
        ));
        assert!(matches!(
            check_xml_safe(b"<?xml version=\"1.0\"?><!EnTiTy a \"b\"><root/>", "mc.xml"),
            Err(ConnectorError::UnsafeXml(_))
        ));

        // CP-08a: FlateDecode PDF bomb exceeding cumulative decompression cap returns PdfLimitExceeded
        {
            use flate2::write::ZlibEncoder;
            use flate2::Compression;
            use lopdf::{dictionary, Object, Stream};

            let mut doc = PdfDocument::with_version("1.5");
            let pages_id = doc.new_object_id();
            let raw_stream = format!("BT ({}) Tj ET", "A".repeat(128 * 1024));
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(raw_stream.as_bytes()).unwrap();
            let compressed = enc.finish().unwrap();
            let bomb_stream = Stream::new(dictionary! { "Filter" => "FlateDecode" }, compressed);
            let content_id = doc.add_object(bomb_stream);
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
            let catalog_id = doc.add_object(dictionary! {
                "Type" => "Catalog",
                "Pages" => pages_id,
            });
            doc.trailer.set("Root", catalog_id);
            let mut bomb_pdf = Vec::new();
            doc.save_to(&mut bomb_pdf).unwrap();
            let err = extract_pdf_pages_pure_rust_with_decompress_cap(
                &bomb_pdf,
                "bomb.pdf",
                10,
                500_000,
                32 * 1024,
            )
            .expect_err("PDF FlateDecode bomb must return PdfLimitExceeded");
            assert!(matches!(err, ConnectorError::PdfLimitExceeded(_)));
        }
    }

    #[test]
    fn pdf_metadata_bounded_and_xmp_extracted_audit_f1() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use lopdf::{dictionary, Object, Stream};

        // 1. XMP /Root -> /Metadata stream (FlateDecode compressed) is extracted for PII scanning
        let mut doc =
            PdfDocument::load_mem(&build_minimal_test_pdf("Clean statutory budget text")).unwrap();
        let xmp = br#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>officer.secret@example.com</dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>"#;
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(xmp).unwrap();
        let meta_id = doc.add_object(Stream::new(
            dictionary! { "Type" => "Metadata", "Subtype" => "XML", "Filter" => "FlateDecode" },
            enc.finish().unwrap(),
        ));
        let catalog_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
        doc.get_dictionary_mut(catalog_id)
            .unwrap()
            .set("Metadata", Object::Reference(meta_id));
        let mut pdf_xmp = Vec::new();
        doc.save_to(&mut pdf_xmp).unwrap();

        let meta_vals =
            extract_pdf_metadata_strings(&pdf_xmp).expect("valid PDF metadata extraction");
        assert!(
            meta_vals
                .iter()
                .any(|s| s.contains("officer.secret@example.com")),
            "XMP /Root -> /Metadata stream content must be extracted: {meta_vals:?}"
        );

        // 2. Compressed /Metadata stream exceeding cap fails closed (None) without OOM
        let mut bomb_doc =
            PdfDocument::load_mem(&build_minimal_test_pdf("Clean budget text")).unwrap();
        let huge_xmp = format!("<x:xmpmeta>{}</x:xmpmeta>", "X".repeat(64 * 1024));
        let mut benc = ZlibEncoder::new(Vec::new(), Compression::fast());
        benc.write_all(huge_xmp.as_bytes()).unwrap();
        let bomb_meta_id = bomb_doc.add_object(Stream::new(
            dictionary! { "Type" => "Metadata", "Subtype" => "XML", "Filter" => "FlateDecode" },
            benc.finish().unwrap(),
        ));
        let bcat_id = bomb_doc
            .trailer
            .get(b"Root")
            .unwrap()
            .as_reference()
            .unwrap();
        bomb_doc
            .get_dictionary_mut(bcat_id)
            .unwrap()
            .set("Metadata", Object::Reference(bomb_meta_id));
        let mut bomb_pdf = Vec::new();
        bomb_doc.save_to(&mut bomb_pdf).unwrap();

        assert!(
            extract_pdf_metadata_strings_with_cap(&bomb_pdf, 4096).is_none(),
            "oversized /Metadata stream must fail closed (None)"
        );
    }

    #[test]
    fn xlsx_multiple_banner_rows_and_single_column_sheets_audit_f4() {
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";

        let build_xlsx = |sheet_xml: &str| -> Vec<u8> {
            let mut cur = Cursor::new(Vec::new());
            let mut zw = zip::ZipWriter::new(&mut cur);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(sheet_xml.as_bytes()).unwrap();
            let wb = format!(
                r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets></workbook>"#
            );
            let rels = format!(
                r#"<?xml version="1.0"?><Relationships xmlns="{pkg_rns}"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#
            );
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.finish().unwrap();
            cur.into_inner()
        };

        // 1. 3 consecutive single-cell banner rows before multi-column headers preserve ALL columns
        let banner3_sheet = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
            <row r="1"><c r="A1" t="inlineStr"><is><t>Government of Assam</t></is></c></row>
            <row r="2"><c r="A2" t="inlineStr"><is><t>Procurement Register FY 2024-25</t></is></c></row>
            <row r="3"><c r="A3" t="inlineStr"><is><t>(Amounts in INR)</t></is></c></row>
            <row r="4"><c r="A4" t="inlineStr"><is><t>Dept</t></is></c><c r="B4" t="inlineStr"><is><t>Vendor</t></is></c><c r="C4" t="inlineStr"><is><t>Amount</t></is></c></row>
            <row r="5"><c r="A5" t="inlineStr"><is><t>PWD</t></is></c><c r="B5" t="inlineStr"><is><t>Acme Works</t></is></c><c r="C5"><v>250000</v></c></row>
            </sheetData></worksheet>"#
        );
        let parsed = parse_xlsx_bytes(
            &build_xlsx(&banner3_sheet),
            "multi_banner.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect("parse 3-banner xlsx");
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0].get("Dept"), Some(&json!("PWD")));
        assert_eq!(parsed.records[0].get("Vendor"), Some(&json!("Acme Works")));
        assert_eq!(parsed.records[0].get("Amount"), Some(&json!("250000")));

        // 2. Genuine short single-column sheet (4 rows) emits all 3 data rows at EOF
        let short_single = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
            <row r="1"><c r="A1" t="inlineStr"><is><t>Vendor</t></is></c></row>
            <row r="2"><c r="A2" t="inlineStr"><is><t>Alpha</t></is></c></row>
            <row r="3"><c r="A3" t="inlineStr"><is><t>Beta</t></is></c></row>
            <row r="4"><c r="A4" t="inlineStr"><is><t>Gamma</t></is></c></row>
            </sheetData></worksheet>"#
        );
        let parsed_short = parse_xlsx_bytes(
            &build_xlsx(&short_single),
            "short_single.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect("parse short single-column xlsx");
        assert_eq!(parsed_short.records.len(), 3);
        assert_eq!(parsed_short.records[0].get("Vendor"), Some(&json!("Alpha")));
        assert_eq!(parsed_short.records[2].get("Vendor"), Some(&json!("Gamma")));

        // 3. Genuine long single-column sheet (15 rows > lookahead) emits all 14 data rows
        let mut long_rows =
            String::from(r#"<row r="1"><c r="A1" t="inlineStr"><is><t>Entity</t></is></c></row>"#);
        for r in 2..=15 {
            long_rows.push_str(&format!(
                r#"<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>Org-{r}</t></is></c></row>"#
            ));
        }
        let long_single = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>{long_rows}</sheetData></worksheet>"#
        );
        let parsed_long = parse_xlsx_bytes(
            &build_xlsx(&long_single),
            "long_single.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect("parse long single-column xlsx");
        assert_eq!(parsed_long.records.len(), 14);
        assert_eq!(parsed_long.records[0].get("Entity"), Some(&json!("Org-2")));
        assert_eq!(
            parsed_long.records[13].get("Entity"),
            Some(&json!("Org-15"))
        );
    }

    #[test]
    fn xlsx_date_format_code_rejects_currency_accounting_and_empty_cell_xfs_audit_f7() {
        for non_date in [
            "#,##0.00 Dr;#,##0.00 Cr",
            "USD #,##0.00",
            "JPY #,##0",
            "#,##0.00_d",
            "0.00\" USD\"",
            "General",
            "h:mm:ss",
            "[h]:mm:ss",
            "mm:ss.0",
            "USD",
            "Dr",
            "0.00;yyyy-mm-dd",
            "Rs.00",
        ] {
            assert!(
                !is_excel_date_format_code(non_date),
                "financial/non-date format must NOT be classified as date: {non_date:?}"
            );
        }
        for valid_date in [
            "yyyy-mm-dd",
            "dd-mmm-yyyy",
            "d/m/yy",
            "dd/mm/yyyy hh:mm:ss",
            "yyyy-mm-dd hh:mm:ss.000",
            "[$-409]d-mmm-yy;@",
            "yyyy\"年\"m\"月\"d\"日\"",
            "mmm-yy",
        ] {
            assert!(
                is_excel_date_format_code(valid_date),
                "genuine date format MUST be classified as date: {valid_date:?}"
            );
        }

        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";

        // Empty self-closing <cellXfs/> must not leave in_cell_xfs=true for later <xf> elements
        let empty_xfs_styles = format!(
            r#"<?xml version="1.0"?><styleSheet xmlns="{ns}"><cellXfs count="0"/><cellStyleXfs count="1"><xf numFmtId="14" applyNumberFormat="1"/></cellStyleXfs></styleSheet>"#
        );
        let style_info =
            parse_xlsx_styles(empty_xfs_styles.as_bytes(), false).expect("parse empty cellXfs");
        assert!(
            style_info.xf_is_date.is_empty(),
            "empty <cellXfs/> must not absorb subsequent <xf> tags"
        );

        // End-to-end XLSX: financial amounts formatted with USD/Dr/JPY/_d stay numeric
        let styles = format!(
            r##"<?xml version="1.0"?><styleSheet xmlns="{ns}">
            <numFmts count="5">
              <numFmt numFmtId="164" formatCode="#,##0.00 Dr;#,##0.00 Cr"/>
              <numFmt numFmtId="165" formatCode="USD #,##0.00"/>
              <numFmt numFmtId="166" formatCode="JPY #,##0"/>
              <numFmt numFmtId="167" formatCode="#,##0.00_d"/>
              <numFmt numFmtId="168" formatCode="dd-mmm-yyyy"/>
            </numFmts>
            <cellXfs count="6">
              <xf numFmtId="0"/>
              <xf numFmtId="164" applyNumberFormat="1"/>
              <xf numFmtId="165" applyNumberFormat="1"/>
              <xf numFmtId="166" applyNumberFormat="1"/>
              <xf numFmtId="167" applyNumberFormat="1"/>
              <xf numFmtId="168" applyNumberFormat="1"/>
            </cellXfs></styleSheet>"##
        );
        let sheet = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
            <row r="1"><c r="A1" t="inlineStr"><is><t>DrAmt</t></is></c><c r="B1" t="inlineStr"><is><t>UsdAmt</t></is></c><c r="C1" t="inlineStr"><is><t>JpyAmt</t></is></c><c r="D1" t="inlineStr"><is><t>PadAmt</t></is></c><c r="E1" t="inlineStr"><is><t>Dt</t></is></c></row>
            <row r="2"><c r="A2" s="1"><v>45000</v></c><c r="B2" s="2"><v>45000</v></c><c r="C2" s="3"><v>45000</v></c><c r="D2" s="4"><v>45000</v></c><c r="E2" s="5"><v>45678</v></c></row>
            </sheetData></worksheet>"#
        );
        let mut cur = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/styles.xml", opts).unwrap();
            zw.write_all(styles.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(sheet.as_bytes()).unwrap();
            let wb = format!(
                r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="Fin" sheetId="1" r:id="rId1"/></sheets></workbook>"#
            );
            let rels = format!(
                r#"<?xml version="1.0"?><Relationships xmlns="{pkg_rns}"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#
            );
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let parsed = parse_xlsx_bytes(
            &cur.into_inner(),
            "finance.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect("parse finance xlsx");
        assert_eq!(parsed.records.len(), 1);
        let row = &parsed.records[0];
        assert_eq!(row.get("DrAmt"), Some(&json!("45000")));
        assert_eq!(row.get("UsdAmt"), Some(&json!("45000")));
        assert_eq!(row.get("JpyAmt"), Some(&json!("45000")));
        assert_eq!(row.get("PadAmt"), Some(&json!("45000")));
        assert_eq!(row.get("Dt"), Some(&json!("2025-01-21")));
    }

    #[test]
    fn csv_and_xlsx_blank_trailing_rows_do_not_trip_row_limit_audit_f10() {
        // 1. CSV with exact max_parse_rows (2) + blank trailing rows succeeds
        let csv_ok = b"Dept,Amount\nHealth,100\nPWD,200\n,\n  ,  \n,\n";
        let (recs, _) =
            parse_csv_bytes(csv_ok, "ok.csv", 2).expect("trailing blank CSV rows must be skipped");
        assert_eq!(recs.len(), 2);

        let csv_over = b"Dept,Amount\nHealth,100\nPWD,200\nEdu,300\n";
        let csv_err = parse_csv_bytes(csv_over, "over.csv", 2)
            .expect_err("3 non-empty CSV rows with cap=2 must fail");
        assert!(matches!(csv_err, ConnectorError::RowLimitExceeded(_)));

        // 2. XLSX with exact max_parse_rows (2) + blank trailing rows succeeds
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";
        let make_sheet = |extra_row: &str| -> Vec<u8> {
            let sheet = format!(
                r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
                <row r="1"><c r="A1" t="inlineStr"><is><t>Dept</t></is></c><c r="B1" t="inlineStr"><is><t>Amount</t></is></c></row>
                <row r="2"><c r="A2" t="inlineStr"><is><t>Health</t></is></c><c r="B2"><v>100</v></c></row>
                <row r="3"><c r="A3" t="inlineStr"><is><t>PWD</t></is></c><c r="B3"><v>200</v></c></row>
                <row r="4"><c r="A4" t="inlineStr"><is><t>   </t></is></c><c r="B4" t="inlineStr"><is><t></t></is></c></row>
                <row r="5"></row>
                {extra_row}
                </sheetData></worksheet>"#
            );
            let mut cur = Cursor::new(Vec::new());
            let mut zw = zip::ZipWriter::new(&mut cur);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(sheet.as_bytes()).unwrap();
            let wb = format!(
                r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets></workbook>"#
            );
            let rels = format!(
                r#"<?xml version="1.0"?><Relationships xmlns="{pkg_rns}"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#
            );
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.finish().unwrap();
            cur.into_inner()
        };

        let parsed_ok = parse_xlsx_bytes(
            &make_sheet(""),
            "trailing_blank.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            2,
            None,
        )
        .expect("trailing blank XLSX rows must not trigger RowLimitExceeded");
        assert_eq!(parsed_ok.records.len(), 2);

        let xlsx_err = parse_xlsx_bytes(
            &make_sheet(
                r#"<row r="6"><c r="A6" t="inlineStr"><is><t>Edu</t></is></c><c r="B6"><v>300</v></c></row>"#,
            ),
            "over.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            2,
            None,
        )
        .expect_err("3 non-empty XLSX rows with cap=2 must fail");
        assert!(matches!(xlsx_err, ConnectorError::RowLimitExceeded(_)));
    }

    #[test]
    fn pdf_cumulative_decompress_cap_and_bom_whitespace_magic_aw008_aw009() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use lopdf::{dictionary, Object, Stream};

        // AW-008: Single page near cap (e.g., 28 KiB under 32 KiB cap) succeeds without halving,
        // while two pages totaling 40 KiB under 32 KiB cap fail with PdfLimitExceeded.
        let make_compressed_pdf = |page_payloads: &[&str]| -> Vec<u8> {
            let mut doc = PdfDocument::with_version("1.5");
            let pages_id = doc.new_object_id();
            let font_id = doc.add_object(dictionary! {
                "Type" => "Font",
                "Subtype" => "Type1",
                "BaseFont" => "Helvetica",
            });
            let resources_id = doc.add_object(dictionary! {
                "Font" => dictionary! {
                    "F1" => font_id,
                },
            });
            let mut kids = Vec::new();
            for payload in page_payloads {
                let raw_stream = format!("BT /F1 12 Tf 72 720 Td ({payload}) Tj ET");
                let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
                enc.write_all(raw_stream.as_bytes()).unwrap();
                let stream = Stream::new(
                    dictionary! { "Filter" => "FlateDecode" },
                    enc.finish().unwrap(),
                );
                let content_id = doc.add_object(stream);
                let page_id = doc.add_object(dictionary! {
                    "Type" => "Page",
                    "Parent" => pages_id,
                    "Contents" => content_id,
                    "Resources" => resources_id,
                    "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
                });
                kids.push(page_id.into());
            }
            doc.objects.insert(
                pages_id,
                Object::Dictionary(dictionary! {
                    "Type" => "Pages",
                    "Kids" => kids,
                    "Count" => page_payloads.len() as i64,
                }),
            );
            let catalog_id = doc.add_object(dictionary! {
                "Type" => "Catalog",
                "Pages" => pages_id,
            });
            doc.trailer.set("Root", catalog_id);
            let mut out = Vec::new();
            doc.save_to(&mut out).unwrap();
            out
        };

        let big_text = "A".repeat(24 * 1024);
        let single_near_cap = make_compressed_pdf(&[&big_text]);
        let pages = extract_pdf_pages_pure_rust_with_decompress_cap(
            &single_near_cap,
            "near_cap.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect("single page under cap must not be halved");
        assert_eq!(pages.len(), 1);
        assert!(pages[0].raw_text.contains(&big_text[..32]));

        let two_half = "B".repeat(20 * 1024);
        let cumulative_bomb = make_compressed_pdf(&[&two_half, &two_half]);
        let err = extract_pdf_pages_pure_rust_with_decompress_cap(
            &cumulative_bomb,
            "cum_bomb.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect_err("cumulative multi-page decompression exceeding cap must fail");
        assert!(matches!(err, ConnectorError::PdfLimitExceeded(_)));

        // AW-008: Compressed ToUnicode font streams count toward the cumulative cap across pages.
        let make_tounicode_pdf = |cmap_pad_bytes: usize| -> Vec<u8> {
            let mut doc = PdfDocument::with_version("1.5");
            let pages_id = doc.new_object_id();
            let mut kids = Vec::new();
            for page_idx in 0..2 {
                let pad = " ".repeat(cmap_pad_bytes);
                let cmap = format!(
                    "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n{pad}\nendcmap end end"
                );
                let mut cmap_enc = ZlibEncoder::new(Vec::new(), Compression::fast());
                cmap_enc.write_all(cmap.as_bytes()).unwrap();
                let cmap_id = doc.add_object(Stream::new(
                    dictionary! { "Filter" => "FlateDecode" },
                    cmap_enc.finish().unwrap(),
                ));
                let font_id = doc.add_object(dictionary! {
                    "Type" => "Font",
                    "Subtype" => "Type0",
                    "Encoding" => "Identity-H",
                    "ToUnicode" => cmap_id,
                });
                let resources_id = doc.add_object(dictionary! {
                    "Font" => dictionary! {
                        format!("F{page_idx}") => font_id,
                    },
                });
                let content_id = doc.add_object(Stream::new(
                    dictionary! {},
                    format!("BT /F{page_idx} 12 Tf (hi) Tj ET").into_bytes(),
                ));
                let page_id = doc.add_object(dictionary! {
                    "Type" => "Page",
                    "Parent" => pages_id,
                    "Resources" => resources_id,
                    "Contents" => content_id,
                    "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
                });
                kids.push(page_id.into());
            }
            doc.objects.insert(
                pages_id,
                Object::Dictionary(dictionary! {
                    "Type" => "Pages",
                    "Kids" => kids,
                    "Count" => 2,
                }),
            );
            let catalog_id = doc.add_object(dictionary! {
                "Type" => "Catalog",
                "Pages" => pages_id,
            });
            doc.trailer.set("Root", catalog_id);
            let mut out = Vec::new();
            doc.save_to(&mut out).unwrap();
            out
        };
        let tounicode_bomb = make_tounicode_pdf(20 * 1024);
        let font_err = extract_pdf_pages_pure_rust_with_decompress_cap(
            &tounicode_bomb,
            "tounicode_bomb.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect_err("cumulative ToUnicode stream decompression exceeding cap must fail");
        assert!(matches!(font_err, ConnectorError::PdfLimitExceeded(_)));

        // AW-009: Leading UTF-8 BOM + ASCII whitespace before %PDF- is detected as PDF,
        // while HTML/CSV/JSON mentioning %PDF- later is NOT misclassified as PDF.
        let mut bom_ws_pdf = b"\xEF\xBB\xBF  \r\n\t".to_vec();
        bom_ws_pdf.extend_from_slice(&build_minimal_test_pdf("BOM PDF Header Text"));
        assert_eq!(
            infer_format_with_override(&bom_ws_pdf, "extensionless", None, "", ""),
            "pdf"
        );
        assert!(has_pdf_magic(&bom_ws_pdf));

        let html_mentioning_pdf = b"<!DOCTYPE html><html><body>See %PDF-1.7 spec</body></html>";
        assert_eq!(
            infer_format_with_override(html_mentioning_pdf, "page", None, "", ""),
            "html"
        );
        assert!(!has_pdf_magic(html_mentioning_pdf));

        let csv_mentioning_pdf = b"col1,col2\n%PDF-1.7,val\n";
        assert_eq!(
            infer_format_with_override(csv_mentioning_pdf, "data", None, "", ""),
            "csv"
        );
        assert!(!has_pdf_magic(csv_mentioning_pdf));

        let json_mentioning_pdf = br#"{"magic":"%PDF-1.7"}"#;
        assert_eq!(
            infer_format_with_override(json_mentioning_pdf, "data", None, "", ""),
            "json"
        );
        assert!(!has_pdf_magic(json_mentioning_pdf));
    }

    #[test]
    fn pdf_tounicode_encoding_dict_shared_font_and_multi_objstm_aw008() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use lopdf::{dictionary, Object, SaveOptions, Stream};

        let make_compressed_cmap = |pad_bytes: usize| -> Stream {
            let pad = " ".repeat(pad_bytes);
            let cmap = format!(
                "/CIDInit /ProcSet findresource begin\n\
                 12 dict begin\n\
                 begincmap\n\
                 /CMapName /Adobe-Identity-UCS def\n\
                 /CMapType 2 def\n\
                 1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 beginbfchar\n<0041> <0041>\nendbfchar\n\
                 {pad}\n\
                 endcmap\n\
                 CMapName currentdict /CMap defineresource pop\n\
                 end\n\
                 end"
            );
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(cmap.as_bytes()).unwrap();
            Stream::new(
                dictionary! { "Filter" => "FlateDecode" },
                enc.finish().unwrap(),
            )
        };

        // 1. /Encoding << /Type /Encoding /BaseEncoding /Identity-H /Differences [...] >> + /ToUnicode
        // Previously bypassed `font_uses_tounicode` because lopdf returns `PdfEncoding::Differences`.
        let make_encoding_dict_tounicode_pdf =
            |cmap_pad_bytes: usize, content_pad_bytes: usize| -> Vec<u8> {
                let mut doc = PdfDocument::with_version("1.5");
                let pages_id = doc.new_object_id();
                let cmap_id = doc.add_object(make_compressed_cmap(cmap_pad_bytes));
                let font_id = doc.add_object(dictionary! {
                    "Type" => "Font",
                    "Subtype" => "Type0",
                    "Encoding" => dictionary! {
                        "Type" => "Encoding",
                        "BaseEncoding" => "Identity-H",
                        "Differences" => vec![65.into(), Object::Name(b"B".to_vec())],
                    },
                    "ToUnicode" => cmap_id,
                });
                let resources_id = doc.add_object(dictionary! {
                    "Font" => dictionary! {
                        "F1" => font_id,
                    },
                });
                let content_pad = " ".repeat(content_pad_bytes);
                let mut content_enc = ZlibEncoder::new(Vec::new(), Compression::fast());
                content_enc
                    .write_all(format!("BT /F1 12 Tf (A) Tj ET{content_pad}").as_bytes())
                    .unwrap();
                let content_id = doc.add_object(Stream::new(
                    dictionary! { "Filter" => "FlateDecode" },
                    content_enc.finish().unwrap(),
                ));
                let page_id = doc.add_object(dictionary! {
                    "Type" => "Page",
                    "Parent" => pages_id,
                    "Resources" => resources_id,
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
                let catalog_id = doc.add_object(dictionary! {
                    "Type" => "Catalog",
                    "Pages" => pages_id,
                });
                doc.trailer.set("Root", catalog_id);
                let mut out = Vec::new();
                doc.save_to(&mut out).unwrap();
                out
            };

        let enc_dict_ok = make_encoding_dict_tounicode_pdf(20 * 1024, 64);
        let ok_pages = extract_pdf_pages_pure_rust_with_decompress_cap(
            &enc_dict_ok,
            "enc_dict_ok.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect("single /Encoding dict + /ToUnicode within 32 KiB cap must succeed");
        assert_eq!(ok_pages.len(), 1);
        assert_eq!(ok_pages[0].raw_text, "B");

        // 20 KiB /ToUnicode + 20 KiB page content = 40 KiB > 32 KiB cap -> must fail
        let enc_dict_bomb = make_encoding_dict_tounicode_pdf(20 * 1024, 20 * 1024);
        let enc_dict_err = extract_pdf_pages_pure_rust_with_decompress_cap(
            &enc_dict_bomb,
            "enc_dict_bomb.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect_err("/Encoding dict with /BaseEncoding /Identity-H must charge /ToUnicode");
        assert!(matches!(enc_dict_err, ConnectorError::PdfLimitExceeded(_)));

        // 2. Shared compressed /ToUnicode stream referenced by multiple distinct Font dictionaries
        let make_shared_tounicode_pdf = |distinct_fonts: usize, cmap_pad_bytes: usize| -> Vec<u8> {
            let mut doc = PdfDocument::with_version("1.5");
            let pages_id = doc.new_object_id();
            let shared_cmap_id = doc.add_object(make_compressed_cmap(cmap_pad_bytes));
            let mut font_map = lopdf::Dictionary::new();
            let mut ops = String::from("BT ");
            for i in 0..distinct_fonts {
                let font_id = doc.add_object(dictionary! {
                    "Type" => "Font",
                    "Subtype" => "Type0",
                    "Encoding" => "Identity-H",
                    "ToUnicode" => shared_cmap_id,
                });
                let fname = format!("F{i}");
                font_map.set(fname.as_bytes(), font_id);
                ops.push_str(&format!("/{fname} 12 Tf <0041> Tj "));
            }
            ops.push_str("ET");
            let resources_id = doc.add_object(dictionary! { "Font" => font_map });
            let content_id = doc.add_object(Stream::new(dictionary! {}, ops.into_bytes()));
            let page_id = doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Resources" => resources_id,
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
            let catalog_id = doc.add_object(dictionary! {
                "Type" => "Catalog",
                "Pages" => pages_id,
            });
            doc.trailer.set("Root", catalog_id);
            let mut out = Vec::new();
            doc.save_to(&mut out).unwrap();
            out
        };

        // 2 distinct Font objects sharing one 20 KiB compressed /ToUnicode stream -> 40 KiB > 32 KiB
        let shared_bomb = make_shared_tounicode_pdf(2, 20 * 1024);
        let shared_err = extract_pdf_pages_pure_rust_with_decompress_cap(
            &shared_bomb,
            "shared_tounicode_bomb.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect_err("distinct Fonts sharing one /ToUnicode exceeding cap cumulatively must fail");
        assert!(matches!(shared_err, ConnectorError::PdfLimitExceeded(_)));

        // Single Font object with 20 KiB /ToUnicode succeeds under 32 KiB (not double-counted)
        let single_font_ok = make_shared_tounicode_pdf(1, 20 * 1024);
        let single_pages = extract_pdf_pages_pure_rust_with_decompress_cap(
            &single_font_ok,
            "single_tounicode_ok.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect("single Font with 20 KiB /ToUnicode under 32 KiB cap must succeed");
        assert_eq!(single_pages.len(), 1);
        assert_eq!(single_pages[0].raw_text, "A");

        // 3. Multi-/ObjStm cumulative decompression bomb vs single /ObjStm within budget
        let build_objstm_pdf = |extra_dicts: usize, dict_pad_bytes: usize, max_per_stm: usize| {
            let mut doc = PdfDocument::with_version("1.5");
            let pages_id = doc.new_object_id();
            let font_id = doc.add_object(dictionary! {
                "Type" => "Font",
                "Subtype" => "Type1",
                "BaseFont" => "Helvetica",
            });
            let resources_id = doc.add_object(dictionary! {
                "Font" => dictionary! { "F1" => font_id },
            });
            let content_id = doc.add_object(Stream::new(
                dictionary! {},
                b"BT /F1 12 Tf (ObjStm Valid Text) Tj ET".to_vec(),
            ));
            let page_id = doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Resources" => resources_id,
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
            let mut info = dictionary! {
                "Title" => Object::string_literal("ObjStm Test"),
            };
            for i in 0..extra_dicts {
                let d_id = doc.add_object(dictionary! {
                    "Pad" => Object::string_literal("X".repeat(dict_pad_bytes)),
                });
                info.set(format!("Extra{i}"), d_id);
            }
            let info_id = doc.add_object(info);
            let catalog_id = doc.add_object(dictionary! {
                "Type" => "Catalog",
                "Pages" => pages_id,
            });
            doc.trailer.set("Root", catalog_id);
            doc.trailer.set("Info", info_id);

            let save_opts = SaveOptions::builder()
                .use_object_streams(true)
                .use_xref_streams(true)
                .max_objects_per_stream(max_per_stm)
                .compression_level(6)
                .build();
            let mut out = Vec::new();
            doc.save_with_options(&mut out, save_opts).unwrap();
            out
        };

        // 3 separate compressed /ObjStm streams, each ~20 KiB decompressed -> ~60 KiB > 32 KiB cap
        let multi_objstm_bomb = build_objstm_pdf(3, 20 * 1024, 1);
        let objstm_err = extract_pdf_pages_pure_rust_with_decompress_cap(
            &multi_objstm_bomb,
            "multi_objstm_bomb.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect_err("multi-ObjStm PDF exceeding cumulative cap must fail");
        assert!(matches!(objstm_err, ConnectorError::PdfLimitExceeded(_)));
        assert!(
            extract_pdf_metadata_strings_with_cap(&multi_objstm_bomb, 32 * 1024).is_none(),
            "extract_pdf_metadata_strings_with_cap must fail closed on multi-ObjStm bomb"
        );

        // Single compressed /ObjStm (~20 KiB) + valid page under 32 KiB cap succeeds (not halved)
        let single_objstm_ok = build_objstm_pdf(1, 20 * 1024, 64);
        let objstm_pages = extract_pdf_pages_pure_rust_with_decompress_cap(
            &single_objstm_ok,
            "single_objstm_ok.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect("single ObjStm + valid page within 32 KiB cap must succeed");
        assert_eq!(objstm_pages.len(), 1);
        assert_eq!(objstm_pages[0].raw_text, "ObjStm Valid Text");
        assert!(
            extract_pdf_metadata_strings_with_cap(&single_objstm_ok, 32 * 1024)
                .is_some_and(|v| v.iter().any(|s| s.contains("ObjStm Test"))),
            "extract_pdf_metadata_strings_with_cap must succeed on single ObjStm within cap"
        );
    }

    #[test]
    fn pdf_xref_stream_audit_bypasses_and_hybrid_aw008() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::fmt::Write as FmtWrite;

        let zlib_compress = |raw: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(raw).unwrap();
            enc.finish().unwrap()
        };

        // Helper building a hybrid-reference PDF (xref table + /XRefStm pointing to a FlateDecode
        // /Type /XRef stream) plus a compressed /ObjStm containing object 6 (/Info dictionary).
        let build_hybrid_pdf = |preceding_info_producer: Option<&str>,
                                xref_extra_dict: &str,
                                indirect_length: bool,
                                xref_free_entries: usize,
                                objstm_pad_bytes: usize|
         -> Vec<u8> {
            // Object 6 lives inside /ObjStm (object 7) at index 0.
            let pad = "P".repeat(objstm_pad_bytes);
            let obj6_body = format!("<< /Title (Hybrid XRefStm Title) /Pad ({pad}) >>");
            let objstm_plain = format!("6 0 {obj6_body}");
            let objstm_compressed = zlib_compress(objstm_plain.as_bytes());

            // Build compressed /XRef stream payload: /W [1 4 2] (7 bytes/entry),
            // /Index [6 1 100 <xref_free_entries>].
            // Entry 6 is Type 2 (compressed in container 7, index 0).
            let mut xref_plain = Vec::with_capacity((1 + xref_free_entries) * 7);
            xref_plain.push(2u8);
            xref_plain.extend_from_slice(&7u32.to_be_bytes());
            xref_plain.extend_from_slice(&0u16.to_be_bytes());
            xref_plain.resize((1 + xref_free_entries) * 7, 0u8);
            let xref_compressed = zlib_compress(&xref_plain);

            let mut out = Vec::new();
            out.extend_from_slice(b"%PDF-1.5\n");
            let mut offsets: BTreeMap<u32, usize> = BTreeMap::new();

            let mut push_obj = |id: u32, body: &[u8]| {
                offsets.insert(id, out.len());
                out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
                out.extend_from_slice(body);
                out.extend_from_slice(b"\nendobj\n");
            };

            push_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>");
            push_obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            push_obj(
                3,
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /MediaBox [0 0 612 792] >>",
            );
            push_obj(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
            let page_stream = b"BT /F1 12 Tf (Hybrid Valid Text) Tj ET";
            push_obj(
                5,
                format!(
                    "<< /Length {} >>\nstream\n{}\nendstream",
                    page_stream.len(),
                    std::str::from_utf8(page_stream).unwrap()
                )
                .as_bytes(),
            );

            if let Some(producer_lit) = preceding_info_producer {
                // Preceding object containing an adversarial literal string (e.g. `( stream\n)`).
                push_obj(8, format!("<< /Producer ({producer_lit}) >>").as_bytes());
            }

            // Object 7: /ObjStm
            let mut objstm_bytes = Vec::new();
            objstm_bytes.extend_from_slice(
                format!(
                    "<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length {} >>\nstream\n",
                    objstm_compressed.len()
                )
                .as_bytes(),
            );
            objstm_bytes.extend_from_slice(&objstm_compressed);
            objstm_bytes.extend_from_slice(b"\nendstream");
            push_obj(7, &objstm_bytes);

            if indirect_length {
                push_obj(10, format!("{}", xref_compressed.len()).as_bytes());
            }

            // Object 9: /Type /XRef stream
            let length_entry = if indirect_length {
                "10 0 R".to_string()
            } else {
                format!("{}", xref_compressed.len())
            };
            let max_id = 100 + xref_free_entries;
            let mut xref_obj = Vec::new();
            xref_obj.extend_from_slice(
                format!(
                    "<< /Type /XRef /Size {max_id} /Index [6 1 100 {xref_free_entries}] /W [1 4 2] /Filter /FlateDecode /Length {length_entry} {xref_extra_dict}>>\nstream\n"
                )
                .as_bytes(),
            );
            xref_obj.extend_from_slice(&xref_compressed);
            xref_obj.extend_from_slice(b"\nendstream");
            push_obj(9, &xref_obj);

            let xref_stm_offset = offsets[&9];
            let xref_table_offset = out.len();
            let mut xref_tbl = String::from("xref\n0 11\n0000000000 65535 f \n");
            for id in 1u32..=10 {
                if let Some(off) = offsets.get(&id) {
                    writeln!(xref_tbl, "{off:010} 00000 n ").unwrap();
                } else {
                    writeln!(xref_tbl, "0000000000 65535 f ").unwrap();
                }
            }
            writeln!(
                xref_tbl,
                "trailer\n<< /Size 11 /Root 1 0 R /Info 6 0 R /XRefStm {xref_stm_offset} >>\nstartxref\n{xref_table_offset}\n%%EOF"
            )
            .unwrap();
            out.extend_from_slice(xref_tbl.as_bytes());
            out
        };

        // 1. False `stream\n` (and `>> stream\n`) inside preceding object's literal string
        // must NOT swallow the subsequent 20 KiB /XRef stream (+ 20 KiB /ObjStm = 40 KiB > 32 KiB).
        for payload in [" stream\n", ">> stream\n"] {
            let bypass1_bomb = build_hybrid_pdf(Some(payload), "", false, 2900, 20 * 1024);
            let err = extract_pdf_pages_pure_rust_with_decompress_cap(
                &bypass1_bomb,
                "xref_false_stream_bomb.pdf",
                10,
                500_000,
                32 * 1024,
            )
            .expect_err("preceding object literal `( stream\\n)` must not bypass /XRef audit");
            assert!(matches!(err, ConnectorError::PdfLimitExceeded(_)));
            assert!(
                extract_pdf_metadata_strings_with_cap(&bypass1_bomb, 32 * 1024).is_none(),
                "metadata cap must also fail closed on false stream bypass"
            );
        }

        // 1b. Malformed preceding object with unclosed `(` must not blind Step 2 fallback
        // to the subsequent /XRef stream.
        {
            let mut malformed_prefix =
                build_hybrid_pdf(Some("unclosed_paren"), "", false, 2900, 20 * 1024);
            if let Some(pos) = find_subslice(&malformed_prefix, 0, b"(unclosed_paren)") {
                // Remove the closing `)` so object 8 has an unclosed literal string.
                let close_pos = pos + b"(unclosed_paren".len();
                malformed_prefix[close_pos] = b' ';
            }
            let err = extract_pdf_pages_pure_rust_with_decompress_cap(
                &malformed_prefix,
                "xref_malformed_prefix_bomb.pdf",
                10,
                500_000,
                32 * 1024,
            )
            .expect_err("malformed unclosed `(` in preceding object must not bypass /XRef audit");
            assert!(matches!(err, ConnectorError::PdfLimitExceeded(_)));
        }

        // 2. False `obj` inside /XRef dictionary string (`/Producer (hello obj world)`)
        // must NOT split the /XRef dictionary and bypass the audit.
        for extra in [
            "/Producer (hello obj world) ",
            "/Producer (hello 1 0 obj world) ",
            "/Note (1 0 obj << /A 1 % )\n",
        ] {
            let bypass2_bomb = build_hybrid_pdf(None, extra, false, 2900, 20 * 1024);
            let err = extract_pdf_pages_pure_rust_with_decompress_cap(
                &bypass2_bomb,
                "xref_false_obj_bomb.pdf",
                10,
                500_000,
                32 * 1024,
            )
            .expect_err("literal `obj` inside /XRef dictionary must not bypass /XRef audit");
            assert!(matches!(err, ConnectorError::PdfLimitExceeded(_)));
            assert!(
                extract_pdf_metadata_strings_with_cap(&bypass2_bomb, 32 * 1024).is_none(),
                "metadata cap must also fail closed on false obj bypass"
            );
        }

        // 3a. Hybrid /XRefStm with indirect `/Length 10 0 R` exceeding cumulative budget
        // (~20 KiB /XRef + ~20 KiB /ObjStm = ~40 KiB > 32 KiB) must be rejected.
        let hybrid_indirect_len_bomb = build_hybrid_pdf(None, "", true, 2900, 20 * 1024);
        let err = extract_pdf_pages_pure_rust_with_decompress_cap(
            &hybrid_indirect_len_bomb,
            "hybrid_indirect_len_bomb.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect_err("hybrid /XRefStm with indirect /Length exceeding budget must fail");
        assert!(matches!(err, ConnectorError::PdfLimitExceeded(_)));
        assert!(
            extract_pdf_metadata_strings_with_cap(&hybrid_indirect_len_bomb, 32 * 1024).is_none(),
            "metadata cap must also fail closed on hybrid indirect /Length bomb"
        );

        // 3b. Hybrid /XRefStm with indirect `/Length 10 0 R` + /ObjStm within 32 KiB budget
        // (~20 KiB /XRef + ~4 KiB /ObjStm = ~24 KiB <= 32 KiB) must succeed on page extraction.
        let hybrid_indirect_len_ok = build_hybrid_pdf(None, "", true, 2900, 4 * 1024);
        let pages = extract_pdf_pages_pure_rust_with_decompress_cap(
            &hybrid_indirect_len_ok,
            "hybrid_indirect_len_ok.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect("hybrid /XRefStm with indirect /Length within cap must succeed");
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].raw_text, "Hybrid Valid Text");

        // 3c. Valid hybrid /XRefStm + /ObjStm within 32 KiB budget succeeds and resolves Type 2
        // compressed object 6 (/Info) referenced via /XRefStm.
        let hybrid_valid_ok = build_hybrid_pdf(None, "", false, 2900, 4 * 1024);
        let pages = extract_pdf_pages_pure_rust_with_decompress_cap(
            &hybrid_valid_ok,
            "hybrid_valid_ok.pdf",
            10,
            500_000,
            32 * 1024,
        )
        .expect("valid hybrid /XRefStm within cap must succeed");
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].raw_text, "Hybrid Valid Text");
        let meta = extract_pdf_metadata_strings_with_cap(&hybrid_valid_ok, 32 * 1024)
            .expect("valid hybrid /XRefStm metadata extraction within cap must succeed");
        assert!(
            meta.iter().any(|s| s.contains("Hybrid XRefStm Title")),
            "hybrid /XRefStm Type 2 object 6 in /ObjStm must be resolved: {meta:?}"
        );

        // 4. Corrupt indirect compressed /ToUnicode stream skipped by pre-pass should fall back
        // to lopdf's standard encoding via `get_font_encoding_with_limit` rather than aborting.
        {
            use lopdf::{dictionary, Object, Stream};
            let mut doc = PdfDocument::with_version("1.5");
            let pages_id = doc.new_object_id();
            let corrupt_tu_id = doc.add_object(Stream::new(
                dictionary! { "Filter" => "FlateDecode" },
                b"not-valid-zlib-bytes".to_vec(),
            ));
            let font_id = doc.add_object(dictionary! {
                "Type" => "Font",
                "Subtype" => "Type1",
                "ToUnicode" => corrupt_tu_id,
            });
            let resources_id = doc.add_object(dictionary! {
                "Font" => dictionary! { "F1" => font_id },
            });
            let content_id = doc.add_object(Stream::new(
                dictionary! {},
                b"BT /F1 12 Tf (Fallback Ok) Tj ET".to_vec(),
            ));
            let page_id = doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Resources" => resources_id,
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
            let catalog_id = doc.add_object(dictionary! {
                "Type" => "Catalog",
                "Pages" => pages_id,
            });
            doc.trailer.set("Root", catalog_id);
            let mut pdf_bytes = Vec::new();
            doc.save_to(&mut pdf_bytes).unwrap();

            let pages = extract_pdf_pages_pure_rust_with_decompress_cap(
                &pdf_bytes,
                "corrupt_indirect_tounicode.pdf",
                10,
                500_000,
                32 * 1024,
            )
            .expect("corrupt indirect ToUnicode stream should fall back to standard encoding");
            assert_eq!(pages.len(), 1);
            assert_eq!(pages[0].raw_text, "Fallback Ok");
        }
    }

    #[test]
    fn pdf_xref_audit_linear_time_indirect_stored_block_and_nul_ws_aw008() {
        use flate2::write::{DeflateEncoder, ZlibEncoder};
        use flate2::Compression;
        use std::fmt::Write as FmtWrite;

        let adler32 = |chunks: &[&[u8]]| -> u32 {
            const MOD: u32 = 65521;
            let mut s1: u32 = 1;
            let mut s2: u32 = 0;
            for chunk in chunks {
                for &b in *chunk {
                    s1 = (s1 + u32::from(b)) % MOD;
                    s2 = (s2 + s1) % MOD;
                }
            }
            (s2 << 16) | s1
        };

        // 1. O(N) scan time on 5 MiB adversarial inputs, judged against a 16x smaller input on
        // the same machine. A fixed limit in seconds measures the CI runner, not the algorithm.
        const SIZE_RATIO: u32 = 16;
        let five_mib = 5 * 1024 * 1024;
        let build_adv = |prefix: &[u8], pattern: &[u8], size: usize| -> Vec<u8> {
            let mut buf = Vec::with_capacity(size + 64);
            buf.extend_from_slice(prefix);
            while buf.len() < size {
                buf.extend_from_slice(pattern);
            }
            buf
        };

        let timed_scan = |label: &str, payload: &[u8]| -> Duration {
            let start = Instant::now();
            let res =
                audit_xref_streams_before_load(payload, label, MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES)
                    .expect("adversarial non-XRef scan must succeed");
            let elapsed = start.elapsed();
            assert_eq!(res, 0, "{label} should decompress 0 bytes");
            elapsed
        };

        let dict_prefix: &'static [u8] = b"%PDF-1.5\n% /Type /XRef\n1 0 obj << /A 1 >>\n";
        // (label, prefix, repeated pattern, suffix)
        type AdversarialCase = (&'static str, &'static [u8], &'static [u8], &'static [u8]);
        let cases: [AdversarialCase; 4] = [
            ("comment_stream", dict_prefix, b"% stream\n", b""),
            ("gt_stream", dict_prefix, b">> stream\n", b""),
            (
                "obj_line",
                b"%PDF-1.5\n% /Type /XRef\n( ",
                b"1 0 obj ",
                b" >> stream\n",
            ),
            (
                "nested_unclosed",
                b"%PDF-1.5\n% /Type /XRef\n1 0 obj << ( ",
                b"2 0 obj << ( >> stream\n",
                b"",
            ),
        ];
        for (label, prefix, pattern, suffix) in cases {
            let build = |size: usize| {
                let mut buf = build_adv(prefix, pattern, size);
                buf.extend_from_slice(suffix);
                buf
            };
            let small = build(five_mib / SIZE_RATIO as usize);
            let small_time = (0..3).map(|_| timed_scan(label, &small)).min().unwrap();
            let full_time = timed_scan(label, &build(five_mib));
            // Linear work takes about 16x as long on the full input and quadratic work about
            // 256x. 64x sits between them; the 1s floor absorbs pauses in very fast scans.
            let limit = (small_time * SIZE_RATIO * 4).max(Duration::from_secs(1));
            assert!(
                full_time < limit,
                "{label} is not linear: 5 MiB took {full_time:?} (limit {limit:?}), \
                 a {SIZE_RATIO}x smaller input took {small_time:?}"
            );
        }

        // Helper for building a 75 MiB /Type /XRef + 70 MiB /ObjStm hybrid PDF.
        let build_large_hybrid_bomb = |xref_compressed: &[u8],
                                       length_expr: &str,
                                       sep_before_stream: &[u8]|
         -> Vec<u8> {
            let mut objstm_plain = b"6 0 << /Title (Large Bomb) /Pad (".to_vec();
            objstm_plain.resize(objstm_plain.len() + 70 * 1024 * 1024, b'P');
            objstm_plain.extend_from_slice(b") >>");
            let mut objstm_enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            objstm_enc.write_all(&objstm_plain).unwrap();
            let objstm_compressed = objstm_enc.finish().unwrap();

            let mut out = Vec::new();
            out.extend_from_slice(b"%PDF-1.5\n");
            let mut offsets: BTreeMap<u32, usize> = BTreeMap::new();

            let mut push_obj = |id: u32, body: &[u8]| {
                offsets.insert(id, out.len());
                out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
                out.extend_from_slice(body);
                out.extend_from_slice(b"\nendobj\n");
            };

            push_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>");
            push_obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            push_obj(
                    3,
                    b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /MediaBox [0 0 612 792] >>",
                );
            push_obj(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
            push_obj(
                5,
                b"<< /Length 31 >>\nstream\nBT /F1 12 Tf (Valid Text) Tj ET\nendstream",
            );

            let mut objstm_bytes = Vec::new();
            objstm_bytes.extend_from_slice(
                format!(
                    "<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length {} >>\nstream\n",
                    objstm_compressed.len()
                )
                .as_bytes(),
            );
            objstm_bytes.extend_from_slice(&objstm_compressed);
            objstm_bytes.extend_from_slice(b"\nendstream");
            push_obj(7, &objstm_bytes);

            push_obj(10, format!("{}", xref_compressed.len()).as_bytes());

            let mut xref_obj = Vec::new();
            xref_obj.extend_from_slice(
                    format!(
                        "<< /Type /XRef /Size 100 /Index [6 1] /W [1 4 2] /Filter /FlateDecode /Length {length_expr} >>"
                    )
                    .as_bytes(),
                );
            xref_obj.extend_from_slice(sep_before_stream);
            xref_obj.extend_from_slice(b"stream\n");
            xref_obj.extend_from_slice(xref_compressed);
            xref_obj.extend_from_slice(b"\nendstream");
            push_obj(9, &xref_obj);

            let xref_stm_offset = offsets[&9];
            let xref_table_offset = out.len();
            let mut xref_tbl = String::from("xref\n0 11\n0000000000 65535 f \n");
            for id in 1u32..=10 {
                if let Some(off) = offsets.get(&id) {
                    writeln!(xref_tbl, "{off:010} 00000 n ").unwrap();
                } else {
                    writeln!(xref_tbl, "0000000000 65535 f ").unwrap();
                }
            }
            writeln!(
                    xref_tbl,
                    "trailer\n<< /Size 11 /Root 1 0 R /Info 6 0 R /XRefStm {xref_stm_offset} >>\nstartxref\n{xref_table_offset}\n%%EOF"
                )
                .unwrap();
            out.extend_from_slice(xref_tbl.as_bytes());
            out
        };

        // 2. Indirect `/Length 10 0 R` + RFC 1951 non-final stored block containing `\nendstream\nendobj\n`
        // inside a 75 MiB `/Type /XRef` + 70 MiB `/ObjStm` -> Err(ConnectorError::PdfLimitExceeded(_)).
        let stored_spoof = b"\nendstream\nendobj\n";
        let xref_zeros = vec![0u8; 75 * 1024 * 1024];
        let mut stored_zlib = Vec::new();
        stored_zlib.extend_from_slice(&[0x78, 0x01]);
        let stored_len = stored_spoof.len() as u16;
        stored_zlib.push(0x00); // BFINAL=0, BTYPE=00 (stored block)
        stored_zlib.extend_from_slice(&stored_len.to_le_bytes());
        stored_zlib.extend_from_slice(&(!stored_len).to_le_bytes());
        stored_zlib.extend_from_slice(stored_spoof);
        {
            let mut def = DeflateEncoder::new(&mut stored_zlib, Compression::fast());
            def.write_all(&xref_zeros).unwrap();
            def.finish().unwrap();
        }
        let checksum = adler32(&[stored_spoof, &xref_zeros]);
        stored_zlib.extend_from_slice(&checksum.to_be_bytes());

        let stored_indirect_bomb = build_large_hybrid_bomb(&stored_zlib, "10 0 R", b"\n");
        let err =
            extract_pdf_pages_pure_rust(&stored_indirect_bomb, "stored_indirect.pdf", 10, 500_000)
                .expect_err(
                    "indirect /Length + DEFLATE stored-block endstream spoof must fail cap",
                );
        assert!(
            matches!(err, ConnectorError::PdfLimitExceeded(_)),
            "expected PdfLimitExceeded, got {err:?}"
        );

        // Also test probing fallback when indirect /Length points to missing object 99 0 R.
        let stored_unresolvable_bomb = build_large_hybrid_bomb(&stored_zlib, "99 0 R", b"\n");
        let audited_unresolvable = audit_xref_streams_before_load(
            &stored_unresolvable_bomb,
            "stored_unresolvable.pdf",
            MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES,
        )
        .expect("audit should succeed with remaining budget");
        assert!(
            audited_unresolvable >= 75 * 1024 * 1024,
            "expected >= 75 MiB audited via probing, got {audited_unresolvable}"
        );
        let err_probe = extract_pdf_pages_pure_rust(
            &stored_unresolvable_bomb,
            "stored_unresolvable.pdf",
            10,
            500_000,
        )
        .expect_err("unresolvable indirect /Length + stored-block endstream probe must fail cap");
        assert!(
            matches!(err_probe, ConnectorError::PdfLimitExceeded(_)),
            "expected PdfLimitExceeded, got {err_probe:?}"
        );

        // 3. NUL (`0x00`) PDF whitespace (`>>\0stream\n` and `>>\0\nstream\n`) on 75 MiB `/Type /XRef` + 70 MiB `/ObjStm`.
        let mut plain_xref = Vec::with_capacity(7 + 75 * 1024 * 1024);
        plain_xref.push(2u8);
        plain_xref.extend_from_slice(&7u32.to_be_bytes());
        plain_xref.extend_from_slice(&0u16.to_be_bytes());
        plain_xref.resize(7 + 75 * 1024 * 1024, 0u8);
        let mut plain_xref_enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        plain_xref_enc.write_all(&plain_xref).unwrap();
        let plain_xref_zlib = plain_xref_enc.finish().unwrap();

        for nul_sep in [&b"\0"[..], &b"\0\n"[..]] {
            let nul_bomb = build_large_hybrid_bomb(
                &plain_xref_zlib,
                &format!("{}", plain_xref_zlib.len()),
                nul_sep,
            );
            let err_nul = extract_pdf_pages_pure_rust(&nul_bomb, "nul_ws.pdf", 10, 500_000)
                .expect_err("NUL whitespace before stream must not bypass /XRef audit");
            assert!(
                matches!(err_nul, ConnectorError::PdfLimitExceeded(_)),
                "expected PdfLimitExceeded, got {err_nul:?}"
            );
            assert!(
                extract_pdf_metadata_strings(&nul_bomb).is_none(),
                "metadata inspection must also fail closed on NUL whitespace /XRef bomb"
            );
        }
    }

    #[test]
    fn pdftotext_preaudit_blocks_bombs_pipes_stdin_caps_stdout_and_reaps_child_vb_h53() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use lopdf::{dictionary, Object, SaveOptions, Stream};

        // 1. Multi-page FlateDecode PDF bomb (3 pages x 20 KiB = 60 KiB > 32 KiB cap)
        //    MUST be blocked by run_pdftotext_fallback_with_decompress_cap BEFORE invoking pdftotext.
        let mut doc = PdfDocument::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let resources_id = doc.add_object(dictionary! {
            "Font" => dictionary! { "F1" => font_id },
        });
        let raw_stream = format!(
            "BT /F1 12 Tf 72 720 Td (BOMB{}) Tj ET",
            " ".repeat(20 * 1024)
        );
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw_stream.as_bytes()).unwrap();
        let compressed = enc.finish().unwrap();
        let mut kids = Vec::new();
        for _ in 0..3 {
            let cid = doc.add_object(Stream::new(
                dictionary! { "Filter" => "FlateDecode" },
                compressed.clone(),
            ));
            let pid = doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Contents" => cid,
                "Resources" => resources_id,
                "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            });
            kids.push(pid.into());
        }
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => kids,
                "Count" => 3,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        let mut multipage_bomb = Vec::new();
        doc.save_to(&mut multipage_bomb).unwrap();

        let err = run_pdftotext_fallback_with_decompress_cap(
            &multipage_bomb,
            "pdftotext_bomb.pdf",
            10,
            100_000,
            32 * 1024,
        )
        .expect_err("pdftotext pre-audit must reject multi-page Flate bomb before exec");
        assert!(
            matches!(err, ConnectorError::PdfLimitExceeded(_)),
            "expected PdfLimitExceeded, got {err:?}"
        );

        // 2. Multi-/ObjStm cumulative bomb blocked before pdftotext.
        let mut objstm_doc = PdfDocument::with_version("1.5");
        let p_id = objstm_doc.new_object_id();
        let c_id = objstm_doc.add_object(Stream::new(dictionary! {}, b"BT (ok) Tj ET".to_vec()));
        let pg_id = objstm_doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => p_id,
            "Contents" => c_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        objstm_doc.objects.insert(
            p_id,
            Object::Dictionary(
                dictionary! { "Type" => "Pages", "Kids" => vec![pg_id.into()], "Count" => 1 },
            ),
        );
        let mut info = dictionary! { "Title" => Object::string_literal("ObjStm Bomb") };
        for i in 0..3 {
            let d = objstm_doc
                .add_object(dictionary! { "Pad" => Object::string_literal("Z".repeat(20 * 1024)) });
            info.set(format!("E{i}"), d);
        }
        let info_id = objstm_doc.add_object(info);
        let cat_id = objstm_doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => p_id });
        objstm_doc.trailer.set("Root", cat_id);
        objstm_doc.trailer.set("Info", info_id);
        let save_opts = SaveOptions::builder()
            .use_object_streams(true)
            .use_xref_streams(true)
            .max_objects_per_stream(1)
            .compression_level(1)
            .build();
        let mut objstm_bomb = Vec::new();
        objstm_doc
            .save_with_options(&mut objstm_bomb, save_opts)
            .unwrap();
        let err_objstm = run_pdftotext_fallback_with_decompress_cap(
            &objstm_bomb,
            "objstm_bomb.pdf",
            10,
            100_000,
            32 * 1024,
        )
        .expect_err("pdftotext pre-audit must reject multi-ObjStm bomb");
        assert!(matches!(err_objstm, ConnectorError::PdfLimitExceeded(_)));

        // 3. Broken-xref PDF carrying a raw FlateDecode bomb still blocked via raw-stream fallback audit.
        let mut broken_bomb = Vec::new();
        broken_bomb.extend_from_slice(b"%PDF-1.5\n1 0 obj\n<< /Filter /FlateDecode /Length ");
        broken_bomb.extend_from_slice(format!("{}", compressed.len()).as_bytes());
        broken_bomb.extend_from_slice(b" >>\nstream\n");
        broken_bomb.extend_from_slice(&compressed);
        broken_bomb
            .extend_from_slice(b"\nendstream\nendobj\n2 0 obj\n<< /Filter /FlateDecode /Length ");
        broken_bomb.extend_from_slice(format!("{}", compressed.len()).as_bytes());
        broken_bomb.extend_from_slice(b" >>\nstream\n");
        broken_bomb.extend_from_slice(&compressed);
        broken_bomb.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        let err_broken = run_pdftotext_fallback_with_decompress_cap(
            &broken_bomb,
            "broken_xref_bomb.pdf",
            10,
            100_000,
            32 * 1024,
        )
        .expect_err("broken-xref raw Flate bomb must still be caught by pre-audit");
        assert!(matches!(err_broken, ConnectorError::PdfLimitExceeded(_)));

        // 4. Default stdout cap is strictly bounded (32 MiB instead of ~200 MiB).
        let default_stdout_cap = ((DEFAULT_MAX_PDF_CHARS.saturating_mul(4)).saturating_add(4096)
            as u64)
            .min(MAX_PDFTOTEXT_STDOUT_BYTES);
        assert_eq!(default_stdout_cap, 32 * 1024 * 1024);

        // 5. Positive stdin pipe test & char cap when pdftotext is installed.
        if pdftotext_available() {
            let valid_pdf = build_minimal_test_pdf("CAG Stdin Pipe Report FY 2025-26");
            let pages = run_pdftotext_fallback(&valid_pdf, "stdin_pipe.pdf", 10, 10_000)
                .expect("pdftotext via stdin pipe must succeed");
            assert_eq!(pages.len(), 1);
            assert!(
                pages[0].raw_text.contains("CAG Stdin Pipe Report"),
                "got: {:?}",
                pages[0].raw_text
            );

            let err_chars = run_pdftotext_fallback(&valid_pdf, "tiny_cap.pdf", 10, 5)
                .expect_err("max_pdf_chars cap must reject excess extracted text");
            assert!(matches!(err_chars, ConnectorError::PdfLimitExceeded(_)));
        }

        // 6. ChildProcessGuard Drop kills & reaps running child promptly with zero zombie leak.
        #[cfg(unix)]
        {
            if let Ok(child) = Command::new("sleep")
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                let start = Instant::now();
                {
                    let _guard = ChildProcessGuard::new(child);
                }
                assert!(
                    start.elapsed() < Duration::from_secs(5),
                    "ChildProcessGuard drop must kill & reap promptly"
                );
            }
        }
    }

    #[test]
    fn csv_col_cap_and_csv_html_materialized_byte_caps_vb_h54() {
        // 1. CSV header exceeding MAX_CSV_COLS (2,048) returns SizeLimitExceeded.
        let wide_hdr = (0..=MAX_CSV_COLS)
            .map(|i| format!("c{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let wide_hdr_csv = format!("{wide_hdr}\n1\n");
        let err_hdr = parse_csv_bytes(wide_hdr_csv.as_bytes(), "wide_hdr.csv", 100)
            .expect_err("CSV with > MAX_CSV_COLS headers must fail");
        assert!(matches!(err_hdr, ConnectorError::SizeLimitExceeded(_)));

        // 2. CSV data row exceeding MAX_CSV_COLS returns SizeLimitExceeded.
        let wide_row = (0..=MAX_CSV_COLS)
            .map(|_| "1")
            .collect::<Vec<_>>()
            .join(",");
        let wide_row_csv = format!("a,b\n{wide_row}\n");
        let err_row = parse_csv_bytes(wide_row_csv.as_bytes(), "wide_row.csv", 100)
            .expect_err("CSV data row with > MAX_CSV_COLS columns must fail");
        assert!(matches!(err_row, ConnectorError::SizeLimitExceeded(_)));

        // 3. CSV flexible(true) memory amplification: 2,000 headers x 34 bytes (~68 KiB/row)
        //    x 1,100 tiny 2-byte rows (~75 KiB raw) -> > 64 MiB materialized -> SizeLimitExceeded.
        let amp_hdr = (0..2_000)
            .map(|i| format!("header_column_padding_name_{i:04}"))
            .collect::<Vec<_>>()
            .join(",");
        let mut amp_csv = String::with_capacity(amp_hdr.len() + 3_000);
        amp_csv.push_str(&amp_hdr);
        amp_csv.push('\n');
        for _ in 0..1_100 {
            amp_csv.push_str("1\n");
        }
        let err_csv_amp = parse_csv_bytes(amp_csv.as_bytes(), "amp.csv", 5_000)
            .expect_err("CSV materialized bytes > 64 MiB must fail");
        assert!(matches!(err_csv_amp, ConnectorError::SizeLimitExceeded(_)));

        // 4. HTML colspan=64 x rowspan=64 memory amplification in extract_tables_scraper -> SizeLimitExceeded.
        let big_cell = "H".repeat(4_096);
        let mut amp_html = String::from("<table><tr>");
        for _ in 0..8 {
            amp_html.push_str(&format!(
                "<th colspan=\"64\" rowspan=\"64\">{big_cell}</th>"
            ));
        }
        amp_html.push_str("</tr>");
        for _ in 0..40 {
            amp_html.push_str("<tr><td>x</td></tr>");
        }
        amp_html.push_str("</table>");
        let err_html_amp = parse_html_bytes(amp_html.as_bytes(), "amp.html", 1_000)
            .expect_err("HTML colspan*rowspan materialized bytes > 64 MiB must fail");
        assert!(matches!(err_html_amp, ConnectorError::SizeLimitExceeded(_)));

        // 5. HTML generic table header-clone amplification in parse_html_bytes -> SizeLimitExceeded.
        let mut hdr_amp_html = String::from("<table><thead><tr>");
        for i in 0..64 {
            hdr_amp_html.push_str(&format!("<th>h{i:02}_{big_cell}</th>"));
        }
        hdr_amp_html.push_str("</tr></thead><tbody>");
        let row_64: String = "<td>1</td>".repeat(64);
        for _ in 0..270 {
            hdr_amp_html.push_str("<tr>");
            hdr_amp_html.push_str(&row_64);
            hdr_amp_html.push_str("</tr>");
        }
        hdr_amp_html.push_str("</tbody></table>");
        let err_hdr_amp = parse_html_bytes(hdr_amp_html.as_bytes(), "hdr_amp.html", 1_000)
            .expect_err("HTML generic record materialization > 64 MiB must fail");
        assert!(matches!(err_hdr_amp, ConnectorError::SizeLimitExceeded(_)));
    }

    #[test]
    fn indirect_length_index_handles_lowercase_s_before_obj_vb_m77() {
        // Token ending in lowercase 's' (e.g. `false`) right before `10 0 obj` must advance by 1,
        // NOT skip 6 bytes across `10 0`.
        let pdf_false = b"%PDF-1.5\n1 0 obj\nfalse\n10 0 obj\n500\nendobj\n";
        let idx1 = IndirectLengthIndex::build(pdf_false);
        assert_eq!(idx1.candidates((10, 0)), vec![500]);

        // Lowercase 's' immediately preceding `<<` must not desynchronize `dict_depth`.
        let pdf_dict = b"%PDF-1.5\ns<< /Key (val) >>\n11 0 obj\n777\nendobj\n";
        let idx2 = IndirectLengthIndex::build(pdf_dict);
        assert_eq!(idx2.candidates((11, 0)), vec![777]);
    }

    #[test]
    fn html_legacy_encoding_and_cga_null_re_crore_vb_m81() {
        // 1. Windows-1252 HTML preserves en-dash (0x96) and e-acute (0xe9) without U+FFFD corruption.
        let cp1252_html = b"<html><body><p>NH\x9644 Caf\xe9</p></body></html>";
        let vis_cp1252 = extract_html_visible_text(cp1252_html, 4096);
        assert!(
            vis_cp1252.contains("NH\u{2013}44 Caf\u{00e9}"),
            "Windows-1252 HTML should decode cleanly, got: {vis_cp1252:?}"
        );
        assert!(!vis_cp1252.contains('\u{fffd}'));

        // 2. UTF-16LE BOM HTML parses tables and visible text cleanly (including WAF block pages).
        let mut u16_table = vec![0xFF, 0xFE];
        for u in
            "<table><tr><th>Dept</th><th>Amount</th></tr><tr><td>Rail</td><td>900</td></tr></table>"
                .encode_utf16()
        {
            u16_table.extend_from_slice(&u.to_le_bytes());
        }
        let (rows, _, _) = parse_html_bytes(&u16_table, "u16.html", 50).expect("parse utf16 html");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get("Dept"), Some(&json!("Rail")));
        assert_eq!(rows[0].get("Amount"), Some(&json!("900")));

        let mut u16_waf = vec![0xFF, 0xFE];
        for u in
            "<html><title>Access Denied</title><body>Access Denied</body></html>".encode_utf16()
        {
            u16_waf.extend_from_slice(&u.to_le_bytes());
        }
        let waf_vis = extract_html_visible_text(&u16_waf, 2048);
        assert!(waf_vis.to_ascii_lowercase().contains("access denied"));

        // 3. CGA monthly accounts HTML sets `re_crore` to Null (never fabricates be_crore).
        let cga_html = b"<table><tr><td>Budget Estimates 2024-25</td><td>Actuals upto January, 2025</td><td>%</td><td>COPPY**</td></tr>\
            <tr><td>1</td><td>Revenue Expenditure</td><td>37,00,000</td><td>28,00,000</td><td>75.68%</td><td>74.10%</td></tr></table>";
        let (cga_recs, _, _) =
            parse_html_bytes(cga_html, "https://cga.nic.in/monthly.html", 100).unwrap();
        assert_eq!(cga_recs.len(), 1);
        assert_eq!(cga_recs[0].get("be_crore"), Some(&json!(3700000.0)));
        assert_eq!(
            cga_recs[0].get("re_crore"),
            Some(&Value::Null),
            "CGA monthly accounts must emit null re_crore rather than fabricating be_crore"
        );
    }

    #[test]
    fn parse_xlsx_rejects_duplicate_and_shadowing_zip_members_vb_l51() {
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";
        let wb = format!(
            r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>"#
        );
        let rels = format!(
            r#"<?xml version="1.0"?><Relationships xmlns="{pkg_rns}"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#
        );
        let sheet = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
            <row r="1"><c r="A1" t="inlineStr"><is><t>Dept</t></is></c><c r="B1" t="inlineStr"><is><t>Amt</t></is></c></row>
            <row r="2"><c r="A2" t="inlineStr"><is><t>Health</t></is></c><c r="B2"><v>100</v></c></row>
            </sheetData></worksheet>"#
        );

        // 1. Exact duplicate member name (patched in-place).
        let mut cur_dup = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_dup);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(sheet.as_bytes()).unwrap();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(b"<?xml version=\"1.0\"?><sst/>").unwrap();
            zw.start_file("xl/sharedStrinXX.xml", opts).unwrap();
            zw.write_all(b"<?xml version=\"1.0\"?><sst/>").unwrap();
            zw.finish().unwrap();
        }
        let mut dup_bytes = cur_dup.into_inner();
        let needle = b"xl/sharedStrinXX.xml";
        let repl = b"xl/sharedStrings.xml";
        for i in 0..=dup_bytes.len().saturating_sub(needle.len()) {
            if &dup_bytes[i..i + needle.len()] == needle {
                dup_bytes[i..i + needle.len()].copy_from_slice(repl);
            }
        }
        let err_dup = parse_xlsx_bytes(
            &dup_bytes,
            "dup.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect_err("XLSX with exact duplicate ZIP member names must be rejected");
        assert!(matches!(err_dup, ConnectorError::UnsafeArchivePath(_)));

        // 2. Normalized shadowing alias (`./xl/sharedStrings.xml`).
        let mut cur_alias = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_alias);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(sheet.as_bytes()).unwrap();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(b"<?xml version=\"1.0\"?><sst/>").unwrap();
            zw.start_file("./xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(b"<?xml version=\"1.0\"?><sst/>").unwrap();
            zw.finish().unwrap();
        }
        let err_alias = parse_xlsx_bytes(
            &cur_alias.into_inner(),
            "alias.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect_err("XLSX with ./-shadowing ZIP member names must be rejected");
        assert!(matches!(err_alias, ConnectorError::UnsafeArchivePath(_)));
    }

    #[test]
    fn worldbank_procnotices_percent_encodes_notice_id_vb_l52() {
        let wb_json = serde_json::to_vec(&json!({
            "procnotices": [
                {
                    "id": "OP001/../admin?x=1#frag",
                    "bid_reference_no": "IN-WB-01",
                    "procurement_method_code": "RFB",
                    "agency_name": "Assam PWD",
                    "notice_text": "<div>Ref: IN-WB-01</div><h3>Awarded Bidder(s)</h3><p>Name: Alpha Civil (123456)</p>"
                },
                {
                    "id": "OP-002_clean",
                    "bid_reference_no": "IN-WB-02",
                    "procurement_method_code": "RFB",
                    "agency_name": "Assam PWD",
                    "notice_text": "<div>Ref: IN-WB-02</div><h3>Awarded Bidder(s)</h3><p>Name: Beta Civil (654321)</p>"
                }
            ]
        }))
        .unwrap();
        let parsed = parse_json_bytes(&wb_json, "https://projects.worldbank.org/api", 100).unwrap();
        assert_eq!(parsed.records.len(), 2);
        let crafted_url = parsed.records[0]
            .get("source_url")
            .and_then(Value::as_str)
            .expect("source_url");
        assert_eq!(
            crafted_url,
            "https://projects.worldbank.org/en/projects-operations/procurement-detail/OP001%2F%2E%2E%2Fadmin%3Fx%3D1%23frag"
        );
        let clean_url = parsed.records[1]
            .get("source_url")
            .and_then(Value::as_str)
            .expect("source_url");
        assert_eq!(
            clean_url,
            "https://projects.worldbank.org/en/projects-operations/procurement-detail/OP-002_clean"
        );
    }

    #[test]
    fn pdf_preaudit_abbreviated_indirect_filter_raw_image_and_form_do_vb2_awd_h22() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use lopdf::{dictionary, Object, Stream};

        let compress_zlib = |data: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };

        let big_page_stream = format!(
            "BT /F1 12 Tf 72 720 Td (BOMB{}) Tj ET",
            " ".repeat(20 * 1024)
        );
        let big_compressed = compress_zlib(big_page_stream.as_bytes());
        let small_compressed = compress_zlib(b"BT /F1 12 Tf 72 720 Td (Small OK) Tj ET");

        // Helper building a 3-page PDF with a custom /Filter Object on each page content stream.
        let build_filtered_pdf = |pages: usize,
                                  payload: &[u8],
                                  make_filter: &dyn Fn(&mut PdfDocument) -> Object|
         -> Vec<u8> {
            let mut doc = PdfDocument::with_version("1.5");
            let pages_id = doc.new_object_id();
            let font_id = doc.add_object(dictionary! {
                "Type" => "Font",
                "Subtype" => "Type1",
                "BaseFont" => "Helvetica",
            });
            let resources_id = doc.add_object(dictionary! {
                "Font" => dictionary! { "F1" => font_id },
            });
            let mut kids = Vec::new();
            for _ in 0..pages {
                let filt_obj = make_filter(&mut doc);
                let cid = doc.add_object(Stream::new(
                    dictionary! { "Filter" => filt_obj },
                    payload.to_vec(),
                ));
                let pid = doc.add_object(dictionary! {
                    "Type" => "Page",
                    "Parent" => pages_id,
                    "Contents" => cid,
                    "Resources" => resources_id,
                    "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
                });
                kids.push(pid.into());
            }
            doc.objects.insert(
                pages_id,
                Object::Dictionary(dictionary! {
                    "Type" => "Pages",
                    "Kids" => kids,
                    "Count" => pages as i64,
                }),
            );
            let catalog_id = doc.add_object(dictionary! {
                "Type" => "Catalog",
                "Pages" => pages_id,
            });
            doc.trailer.set("Root", catalog_id);
            let mut out = Vec::new();
            doc.save_to(&mut out).unwrap();
            out
        };

        // 1. Abbreviated `/Filter /Fl` (3 x 20 KiB = 60 KiB > 32 KiB cap) must be blocked!
        let fl_bomb = build_filtered_pdf(3, &big_compressed, &|_| Object::Name(b"Fl".to_vec()));
        let err_fl = run_pdftotext_fallback_with_decompress_cap(
            &fl_bomb,
            "fl_bomb.pdf",
            10,
            100_000,
            32 * 1024,
        )
        .expect_err("abbreviated /Filter /Fl bomb must be rejected before pdftotext");
        assert!(matches!(err_fl, ConnectorError::PdfLimitExceeded(_)));

        // Control: small valid `/Filter /Fl` PDF passes pre-audit cleanly.
        let fl_ok = build_filtered_pdf(1, &small_compressed, &|_| Object::Name(b"Fl".to_vec()));
        audit_pdf_before_pdftotext(&fl_ok, "fl_ok.pdf", 10, 32 * 1024)
            .expect("small valid /Filter /Fl PDF must pass pre-audit");

        // 2. Indirect `/Filter 6 0 R` and `/Filter [6 0 R]` array (resolving to `/FlateDecode` / `/Fl`)
        //    must be resolved and enforced against cumulative cap!
        let ind_bomb = build_filtered_pdf(3, &big_compressed, &|doc| {
            let f_id = doc.add_object(Object::Name(b"FlateDecode".to_vec()));
            Object::Reference(f_id)
        });
        let err_ind = run_pdftotext_fallback_with_decompress_cap(
            &ind_bomb,
            "ind_filter_bomb.pdf",
            10,
            100_000,
            32 * 1024,
        )
        .expect_err("indirect /Filter bomb must be rejected before pdftotext");
        assert!(matches!(err_ind, ConnectorError::PdfLimitExceeded(_)));

        let ind_arr_bomb = build_filtered_pdf(3, &big_compressed, &|doc| {
            let f_id = doc.add_object(Object::Name(b"Fl".to_vec()));
            Object::Array(vec![Object::Reference(f_id)])
        });
        let err_ind_arr = run_pdftotext_fallback_with_decompress_cap(
            &ind_arr_bomb,
            "ind_arr_filter_bomb.pdf",
            10,
            100_000,
            32 * 1024,
        )
        .expect_err("indirect /Filter [N 0 R] -> /Fl bomb must be rejected before pdftotext");
        assert!(matches!(err_ind_arr, ConnectorError::PdfLimitExceeded(_)));

        let ind_ok = build_filtered_pdf(1, &small_compressed, &|doc| {
            let f_id = doc.add_object(Object::Name(b"Fl".to_vec()));
            Object::Reference(f_id)
        });
        audit_pdf_before_pdftotext(&ind_ok, "ind_ok.pdf", 10, 32 * 1024)
            .expect("small valid indirect /Filter PDF must pass pre-audit");

        // 3. Fail closed when a non-image stream fails filter resolution or decompression.
        let bad_filter_pdf = build_filtered_pdf(1, &small_compressed, &|_| {
            Object::Name(b"UnknownCustomFilter".to_vec())
        });
        let err_bad_filt =
            audit_pdf_before_pdftotext(&bad_filter_pdf, "bad_filt.pdf", 10, 32 * 1024)
                .expect_err("unknown filter on non-image stream must fail closed");
        assert!(matches!(err_bad_filt, ConnectorError::PdfLimitExceeded(_)));

        let dangling_filter_pdf =
            build_filtered_pdf(1, &small_compressed, &|_| Object::Reference((999, 0)));
        let err_dangling =
            audit_pdf_before_pdftotext(&dangling_filter_pdf, "dangling_filt.pdf", 10, 32 * 1024)
                .expect_err("dangling indirect /Filter must fail closed");
        assert!(matches!(err_dangling, ConnectorError::PdfLimitExceeded(_)));

        // Control: legitimate `/Subtype /Image` XObject with `/Filter /DCTDecode` (not referenced
        // as page `/Contents`) still passes pre-audit cleanly.
        {
            let mut img_doc = PdfDocument::with_version("1.5");
            let pages_id = img_doc.new_object_id();
            let img_id = img_doc.add_object(Stream::new(
                dictionary! {
                    "Type" => "XObject",
                    "Subtype" => "Image",
                    "Width" => 1,
                    "Height" => 1,
                    "Filter" => "DCTDecode",
                },
                vec![0xff, 0xd8, 0xff, 0xd9],
            ));
            let res_id = img_doc.add_object(dictionary! {
                "XObject" => dictionary! { "Im0" => img_id },
            });
            let cid = img_doc.add_object(Stream::new(
                dictionary! {},
                b"q /Im0 Do Q BT (Image Page OK) Tj ET".to_vec(),
            ));
            let pid = img_doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Contents" => cid,
                "Resources" => res_id,
                "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            });
            img_doc.objects.insert(
                pages_id,
                Object::Dictionary(dictionary! {
                    "Type" => "Pages",
                    "Kids" => vec![pid.into()],
                    "Count" => 1,
                }),
            );
            let cat_id =
                img_doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
            img_doc.trailer.set("Root", cat_id);
            let mut img_pdf = Vec::new();
            img_doc.save_to(&mut img_pdf).unwrap();
            audit_pdf_before_pdftotext(&img_pdf, "valid_image.pdf", 10, 32 * 1024).expect(
                "valid PDF containing a /Subtype /Image DCTDecode XObject must pass pre-audit",
            );
        }

        // 4. Malformed-xref raw-stream fallback must NOT skip `/Subtype /Image` streams and must
        //    normalize `/Filter /Fl` + fail closed on unresolvable indirect `/Filter`.
        let mut raw_spoof_img = Vec::new();
        for obj_num in 1..=2 {
            raw_spoof_img.extend_from_slice(
                format!(
                    "%PDF-1.5\n{obj_num} 0 obj\n<< /Subtype /Image /Filter /Fl /Length {} >>\nstream\n",
                    big_compressed.len()
                )
                .as_bytes(),
            );
            raw_spoof_img.extend_from_slice(&big_compressed);
            raw_spoof_img.extend_from_slice(b"\nendstream\nendobj\n");
        }
        raw_spoof_img.extend_from_slice(b"%%EOF\n");
        let err_raw_img = run_pdftotext_fallback_with_decompress_cap(
            &raw_spoof_img,
            "broken_spoof_img.pdf",
            10,
            100_000,
            32 * 1024,
        )
        .expect_err("malformed-xref /Subtype /Image + /Filter /Fl bomb must be caught");
        assert!(matches!(err_raw_img, ConnectorError::PdfLimitExceeded(_)));

        let mut raw_indirect_filt = Vec::new();
        raw_indirect_filt.extend_from_slice(
            format!(
                "%PDF-1.5\n1 0 obj\n<< /Filter 6 0 R /Length {} >>\nstream\n",
                small_compressed.len()
            )
            .as_bytes(),
        );
        raw_indirect_filt.extend_from_slice(&small_compressed);
        raw_indirect_filt
            .extend_from_slice(b"\nendstream\nendobj\n6 0 obj\n/FlateDecode\nendobj\n%%EOF\n");
        let err_raw_ind =
            audit_pdf_before_pdftotext(&raw_indirect_filt, "raw_ind.pdf", 10, 32 * 1024)
                .expect_err("malformed-xref unresolvable indirect /Filter must fail closed");
        assert!(matches!(err_raw_ind, ConnectorError::PdfLimitExceeded(_)));

        // 5. `/Subtype /Form` XObject `Do` amplification ("PDF billion laughs") + cycle detection.
        let build_form_laughs_pdf = |levels: usize, fanout: usize, leaf_pad: usize| -> Vec<u8> {
            let mut doc = PdfDocument::with_version("1.5");
            let pages_id = doc.new_object_id();
            let font_id = doc.add_object(dictionary! {
                "Type" => "Font",
                "Subtype" => "Type1",
                "BaseFont" => "Helvetica",
            });
            let leaf_bytes = format!("BT /F1 12 Tf (X{}) Tj ET", "A".repeat(leaf_pad));
            let mut prev_form_id = doc.add_object(Stream::new(
                dictionary! {
                    "Type" => "XObject",
                    "Subtype" => "Form",
                    "BBox" => vec![0.into(), 0.into(), 100.into(), 100.into()],
                    "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
                },
                leaf_bytes.into_bytes(),
            ));
            for lvl in 1..=levels {
                let name = format!("F{lvl}");
                let body = format!("/{name} Do\n").repeat(fanout);
                prev_form_id = doc.add_object(Stream::new(
                    dictionary! {
                        "Type" => "XObject",
                        "Subtype" => "Form",
                        "BBox" => vec![0.into(), 0.into(), 100.into(), 100.into()],
                        "Resources" => dictionary! {
                            "XObject" => dictionary! { name => prev_form_id },
                        },
                    },
                    body.into_bytes(),
                ));
            }
            let page_body = "/Top Do\n".repeat(fanout);
            let cid = doc.add_object(Stream::new(dictionary! {}, page_body.into_bytes()));
            let res_id = doc.add_object(dictionary! {
                "Font" => dictionary! { "F1" => font_id },
                "XObject" => dictionary! { "Top" => prev_form_id },
            });
            let pid = doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Contents" => cid,
                "Resources" => res_id,
                "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            });
            doc.objects.insert(
                pages_id,
                Object::Dictionary(dictionary! {
                    "Type" => "Pages",
                    "Kids" => vec![pid.into()],
                    "Count" => 1,
                }),
            );
            let cat_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
            doc.trailer.set("Root", cat_id);
            let mut out = Vec::new();
            doc.save_to(&mut out).unwrap();
            out
        };

        // 4 levels x fanout 10 = 10,000+ Form Do invocations -> trips MAX_PDF_FORM_DO_INVOCATIONS
        // even under full 128 MiB cap!
        let laughs_pdf = build_form_laughs_pdf(3, 10, 64);
        let err_laughs = audit_pdf_before_pdftotext(
            &laughs_pdf,
            "billion_laughs.pdf",
            10,
            MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES,
        )
        .expect_err("exponential Form XObject Do bomb must be blocked");
        assert!(matches!(err_laughs, ConnectorError::PdfLimitExceeded(_)));

        // Flat repetition: 1 level x fanout 10 of 4 KiB Form = 40 KiB > 32 KiB cap.
        let flat_amp_pdf = build_form_laughs_pdf(0, 10, 4 * 1024);
        let err_flat =
            audit_pdf_before_pdftotext(&flat_amp_pdf, "flat_form_amp.pdf", 10, 32 * 1024)
                .expect_err("repeated Form XObject Do byte expansion must be blocked");
        assert!(matches!(err_flat, ConnectorError::PdfLimitExceeded(_)));

        // Control: legitimate single Form XObject invocation passes cleanly.
        let valid_form_pdf = build_form_laughs_pdf(0, 1, 256);
        audit_pdf_before_pdftotext(&valid_form_pdf, "valid_form.pdf", 10, 32 * 1024)
            .expect("valid single Form XObject invocation must pass pre-audit");

        // Cyclic Form XObject (`F1` -> `F2` -> `F1`) must fail closed immediately.
        {
            let mut cyc_doc = PdfDocument::with_version("1.5");
            let pages_id = cyc_doc.new_object_id();
            let f1_id = cyc_doc.new_object_id();
            let f2_id = cyc_doc.new_object_id();
            cyc_doc.objects.insert(
                f1_id,
                Object::Stream(Stream::new(
                    dictionary! {
                        "Type" => "XObject",
                        "Subtype" => "Form",
                        "BBox" => vec![0.into(), 0.into(), 100.into(), 100.into()],
                        "Resources" => dictionary! { "XObject" => dictionary! { "F2" => f2_id } },
                    },
                    b"/F2 Do".to_vec(),
                )),
            );
            cyc_doc.objects.insert(
                f2_id,
                Object::Stream(Stream::new(
                    dictionary! {
                        "Type" => "XObject",
                        "Subtype" => "Form",
                        "BBox" => vec![0.into(), 0.into(), 100.into(), 100.into()],
                        "Resources" => dictionary! { "XObject" => dictionary! { "F1" => f1_id } },
                    },
                    b"/F1 Do".to_vec(),
                )),
            );
            let cid = cyc_doc.add_object(Stream::new(dictionary! {}, b"/F1 Do".to_vec()));
            let pid = cyc_doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Contents" => cid,
                "Resources" => dictionary! { "XObject" => dictionary! { "F1" => f1_id } },
                "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            });
            cyc_doc.objects.insert(
                pages_id,
                Object::Dictionary(dictionary! {
                    "Type" => "Pages",
                    "Kids" => vec![pid.into()],
                    "Count" => 1,
                }),
            );
            let cat_id =
                cyc_doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
            cyc_doc.trailer.set("Root", cat_id);
            let mut cyc_pdf = Vec::new();
            cyc_doc.save_to(&mut cyc_pdf).unwrap();
            let err_cyc = audit_pdf_before_pdftotext(&cyc_pdf, "cyclic_form.pdf", 10, 32 * 1024)
                .expect_err("cyclic Form XObject Do reference must fail closed");
            assert!(matches!(err_cyc, ConnectorError::PdfLimitExceeded(_)));
        }
    }

    #[test]
    fn encrypted_pdf_multi_objstm_cumulative_cap_and_valid_small_vb2_awd_h23() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use lopdf::{dictionary, EncryptionState, EncryptionVersion, Object, Permissions, Stream};

        let compress_zlib = |data: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };

        // Helper building a genuine empty-user-password RC4-128 encrypted PDF with `num_objstms`
        // compressed `/ObjStm` streams, each decompressing to ~`pad_per_objstm` bytes, indexed via
        // a PDF 1.5 `/Type /XRef` stream (with optional hex-escaped `/#45ncrypt` key and optional
        // omission of `/Type /ObjStm` on the container dicts).
        let build_encrypted_objstm_pdf = |num_objstms: usize,
                                          pad_per_objstm: usize,
                                          hex_escape_encrypt: bool,
                                          omit_objstm_type: bool|
         -> Vec<u8> {
            let file_id = b"0123456789abcdef".to_vec();
            let mut stub_doc = PdfDocument::with_version("1.5");
            stub_doc.trailer.set(
                "ID",
                Object::Array(vec![
                    Object::string_literal(file_id.clone()),
                    Object::string_literal(file_id.clone()),
                ]),
            );
            let state = EncryptionState::try_from(EncryptionVersion::V2 {
                document: &stub_doc,
                owner_password: "owner",
                user_password: "",
                key_length: 128,
                permissions: Permissions::all(),
            })
            .expect("build encryption state");
            let encrypt_dict = state.encode().expect("encode encrypt dict");

            let mut out = Vec::new();
            out.extend_from_slice(b"%PDF-1.5\n");
            let mut normal_offsets: BTreeMap<u32, usize> = BTreeMap::new();
            let mut compressed_entries: BTreeMap<u32, (u32, u16)> = BTreeMap::new();

            let mut write_obj = |out: &mut Vec<u8>, id: u32, raw_body: &[u8]| {
                normal_offsets.insert(id, out.len());
                out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
                out.extend_from_slice(raw_body);
                out.extend_from_slice(b"\nendobj\n");
            };

            // Encrypt a lopdf Object using the exact RC4-128 per-object key.
            let enc_stream_bytes = |obj_id: u32, plain_bytes: Vec<u8>| -> Vec<u8> {
                let mut obj = Object::Stream(Stream::new(dictionary! {}, plain_bytes));
                lopdf::encryption::encrypt_object(&state, (obj_id, 0), &mut obj)
                    .expect("encrypt stream");
                match obj {
                    Object::Stream(st) => st.content,
                    _ => unreachable!(),
                }
            };

            // 1: Catalog, 2: Pages, 3: Page, 4: Contents, 5: Font, 6: Encrypt dict
            write_obj(&mut out, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
            write_obj(&mut out, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            write_obj(
                    &mut out,
                    3,
                    b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
                );
            let content_plain = b"BT /F1 12 Tf 72 720 Td (Encrypted PDF OK) Tj ET".to_vec();
            let content_enc = enc_stream_bytes(4, content_plain);
            let mut obj4 = format!("<< /Length {} >>\nstream\n", content_enc.len()).into_bytes();
            obj4.extend_from_slice(&content_enc);
            obj4.extend_from_slice(b"\nendstream");
            write_obj(&mut out, 4, &obj4);
            write_obj(
                &mut out,
                5,
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            );

            // Write /Encrypt dict (unencrypted!) as object 6.
            let mut enc_buf = Vec::new();
            {
                let mut tmp = PdfDocument::with_version("1.5");
                tmp.objects.insert((6, 0), Object::Dictionary(encrypt_dict));
                tmp.save_to(&mut enc_buf).unwrap();
            }
            let start_6 = enc_buf
                .windows(8)
                .position(|w| w == b"6 0 obj\n")
                .map(|p| p + 8)
                .unwrap();
            let end_6 = enc_buf[start_6..]
                .windows(7)
                .position(|w| w == b"\nendobj")
                .map(|p| start_6 + p)
                .unwrap();
            write_obj(&mut out, 6, &enc_buf[start_6..end_6]);

            // Objects 10..(10 + num_objstms): compressed ObjStm containers, each holding member
            // object `(100 + i)`.
            for i in 0..num_objstms {
                let container_id = 10 + i as u32;
                let member_id = 100 + i as u32;
                let header_idx = format!("{member_id} 0 ");
                let first = header_idx.len();
                let body = format!("<< /Pad ({}) >>", "E".repeat(pad_per_objstm));
                let mut plain_objstm = header_idx.into_bytes();
                plain_objstm.extend_from_slice(body.as_bytes());
                let compressed_objstm = compress_zlib(&plain_objstm);
                let encrypted_objstm = enc_stream_bytes(container_id, compressed_objstm);
                let type_clause = if omit_objstm_type {
                    ""
                } else {
                    "/Type /ObjStm "
                };
                let mut st_obj = format!(
                        "<< {type_clause}/N 1 /First {first} /Filter /FlateDecode /Length {} >>\nstream\n",
                        encrypted_objstm.len()
                    )
                    .into_bytes();
                st_obj.extend_from_slice(&encrypted_objstm);
                st_obj.extend_from_slice(b"\nendstream");
                write_obj(&mut out, container_id, &st_obj);
                compressed_entries.insert(member_id, (container_id, 0));
            }

            // Write /Type /XRef stream as object `xref_id`.
            let xref_id = 200u32;
            let xref_offset = out.len();
            normal_offsets.insert(xref_id, xref_offset);
            let size = xref_id + 1;
            let mut xref_plain = Vec::with_capacity((size as usize) * 7);
            for id in 0..size {
                if let Some(&off) = normal_offsets.get(&id) {
                    xref_plain.push(1u8);
                    xref_plain.extend_from_slice(&(off as u32).to_be_bytes());
                    xref_plain.extend_from_slice(&0u16.to_be_bytes());
                } else if let Some(&(cont, idx)) = compressed_entries.get(&id) {
                    xref_plain.push(2u8);
                    xref_plain.extend_from_slice(&cont.to_be_bytes());
                    xref_plain.extend_from_slice(&idx.to_be_bytes());
                } else {
                    xref_plain.extend_from_slice(&[0u8; 7]);
                }
            }
            let xref_stream_data = if omit_objstm_type {
                // Also test uncompressed /Type /XRef stream path!
                xref_plain
            } else {
                compress_zlib(&xref_plain)
            };
            let filter_clause = if omit_objstm_type {
                ""
            } else {
                "/Filter /FlateDecode "
            };
            let encrypt_key = if hex_escape_encrypt {
                "/#45ncrypt"
            } else {
                "/Encrypt"
            };
            let hex_id: String = file_id.iter().map(|b| format!("{b:02x}")).collect();
            let mut xref_obj = format!(
                    "{xref_id} 0 obj\n<< /Type /XRef /Size {size} /W [1 4 2] /Root 1 0 R {encrypt_key} 6 0 R /ID [<{hex_id}> <{hex_id}>] {filter_clause}/Length {} >>\nstream\n",
                    xref_stream_data.len()
                )
                .into_bytes();
            xref_obj.extend_from_slice(&xref_stream_data);
            xref_obj.extend_from_slice(b"\nendstream\nendobj\n");
            out.extend_from_slice(&xref_obj);
            out.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
            out
        };

        // 1. Valid small encrypted PDF (2 small ObjStms of 512 bytes each) under 64 KiB cap
        //    must continue to load and extract decrypted text cleanly!
        let valid_enc = build_encrypted_objstm_pdf(2, 512, false, false);
        let pages = extract_pdf_pages_pure_rust_with_decompress_cap(
            &valid_enc,
            "valid_enc.pdf",
            10,
            10_000,
            64 * 1024,
        )
        .expect("valid small encrypted PDF must succeed");
        assert_eq!(pages.len(), 1);
        assert!(
            pages[0].raw_text.contains("Encrypted PDF OK"),
            "unexpected decrypted text: {:?}",
            pages[0].raw_text
        );

        // 2. Encrypted multi-ObjStm bomb: 4 ObjStms x 40 KiB = 160 KiB > 64 KiB cap (each < 64 KiB
        //    individually, so unscaled lopdf load_encrypted_document would unpack all 160 KiB!).
        let bomb_enc = build_encrypted_objstm_pdf(4, 40 * 1024, false, false);
        let err_bomb = load_pdf_document_bounded(&bomb_enc, "enc_objstm_bomb.pdf", 64 * 1024)
            .expect_err("encrypted multi-ObjStm bomb must fail with PdfLimitExceeded");
        assert!(
            matches!(err_bomb, ConnectorError::PdfLimitExceeded(_)),
            "expected PdfLimitExceeded, got {err_bomb:?}"
        );

        // 3. Evasion variant: hex-escaped `/#45ncrypt` + uncompressed `/XRef` + omitted `/Type /ObjStm`
        //    must ALSO be detected via Type-2 XRef entries and rejected!
        let stealth_bomb_enc = build_encrypted_objstm_pdf(4, 40 * 1024, true, true);
        let err_stealth =
            load_pdf_document_bounded(&stealth_bomb_enc, "enc_stealth_bomb.pdf", 64 * 1024)
                .expect_err("hex-escaped /#45ncrypt + untyped ObjStm bomb must fail closed");
        assert!(
            matches!(err_stealth, ConnectorError::PdfLimitExceeded(_)),
            "expected PdfLimitExceeded, got {err_stealth:?}"
        );
    }

    #[test]
    fn materialized_entry_overhead_and_cell_cap_csv_xlsx_html_vb2_awd_h24() {
        // 1. CSV: 2,048 short 2-byte headers x 600 tiny "1\n" rows (~1.23M cells; raw hdr+val text
        //    would be only ~4.9 MiB << 64 MiB without structural overhead, yet blows up BTreeMap RAM).
        let mut csv_buf = String::with_capacity(10_000);
        for i in 0..MAX_CSV_COLS {
            if i > 0 {
                csv_buf.push(',');
            }
            let a = (b'a' + (i / 100) as u8) as char;
            csv_buf.push(a);
            csv_buf.push_str(&format!("{:02}", i % 100));
        }
        csv_buf.push('\n');
        for _ in 0..600 {
            csv_buf.push_str("1\n");
        }
        let err_csv = parse_csv_bytes(csv_buf.as_bytes(), "short_hdr_amp.csv", 5_000)
            .expect_err("short-header flexible CSV exceeding cell/overhead cap must fail");
        assert!(
            matches!(err_csv, ConnectorError::SizeLimitExceeded(_)),
            "expected SizeLimitExceeded, got {err_csv:?}"
        );

        // 2. XLSX: 1,100 short headers x 1,000 single-cell rows (1.1M materialized entries, raw
        //    text only ~4 MiB << 64 MiB without overhead/cell cap).
        let mut sheet_xml = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1">"#,
        );
        for i in 0..1_100 {
            sheet_xml.push_str(&format!(r#"<c t="inlineStr"><is><t>c{i}</t></is></c>"#));
        }
        sheet_xml.push_str("</row>");
        for r in 2..=1_001 {
            sheet_xml.push_str(&format!(r#"<row r="{r}"><c r="A{r}"><v>1</v></c></row>"#));
        }
        sheet_xml.push_str("</sheetData></worksheet>");
        let xlsx_bytes = make_xlsx(&[("Sheet1", &sheet_xml)], "worksheets/");
        let err_xlsx = parse_xlsx_bytes(
            &xlsx_bytes,
            "sparse_amp.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            5_000,
            None,
        )
        .expect_err("sparse wide XLSX exceeding cell/overhead cap must fail");
        assert!(
            matches!(err_xlsx, ConnectorError::SizeLimitExceeded(_)),
            "expected SizeLimitExceeded, got {err_xlsx:?}"
        );

        // 3. HTML: colspan="64" rowspan="64" empty/1-byte cells repeated across rows (tiny text
        //    bytes << 64 MiB, yet > 1,000,000 materialized cells / > 64 MiB structural overhead).
        let mut html = String::from("<table>");
        for _ in 0..300 {
            html.push_str("<tr>");
            for _ in 0..8 {
                html.push_str("<td colspan=\"64\" rowspan=\"64\">1</td>");
            }
            html.push_str("</tr>");
            for _ in 0..7 {
                html.push_str("<tr><td>x</td></tr>");
            }
        }
        html.push_str("</table>");
        let err_html = parse_html_bytes(html.as_bytes(), "span_cells_amp.html", 10_000)
            .expect_err("HTML colspan/rowspan cell amplification must fail");
        assert!(
            matches!(err_html, ConnectorError::SizeLimitExceeded(_)),
            "expected SizeLimitExceeded, got {err_html:?}"
        );
    }

    #[test]
    fn pdf_tounicode_cmap_amplification_aborts_immediately_vb2_awd_h25() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use lopdf::{dictionary, Object, Stream};

        let compress_zlib = |data: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };

        // 1. Amplification bomb: 1-byte code `<01>` maps to 256 UTF-16 'A's (max allowed by
        //    ISO 32000-1 dstString = 512 bytes); content stream repeats `0x01` 20,000 times ->
        //    5,120,000 chars if unchunked/unbounded, while `max_pdf_chars = 5_000`. Must abort
        //    promptly with `PdfLimitExceeded`!
        let target_hex = "0041".repeat(256);
        let cmap_bomb = format!(
            "/CIDInit /ProcSet findresource begin\n\
             12 dict begin\n\
             begincmap\n\
             /CMapName /BombCMap def\n\
             /CMapType 2 def\n\
             1 begincodespacerange\n<00> <FF>\nendcodespacerange\n\
             1 beginbfchar\n<01> <{target_hex}>\nendbfchar\n\
             endcmap\n\
             CMapName currentdict /CMap defineresource pop\n\
             end\n\
             end\n"
        );
        let mut bomb_doc = PdfDocument::with_version("1.5");
        let pages_id = bomb_doc.new_object_id();
        let tu_id = bomb_doc.add_object(Stream::new(
            dictionary! { "Filter" => "FlateDecode" },
            compress_zlib(cmap_bomb.as_bytes()),
        ));
        let font_id = bomb_doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type0",
            "BaseFont" => "BombFont",
            "Encoding" => "Identity-H",
            "ToUnicode" => tu_id,
        });
        let mut content_bytes = b"BT /F1 12 Tf (".to_vec();
        content_bytes.resize(content_bytes.len() + 20_000, 0x01u8);
        content_bytes.extend_from_slice(b") Tj ET");
        let cid = bomb_doc.add_object(Stream::new(
            dictionary! { "Filter" => "FlateDecode" },
            compress_zlib(&content_bytes),
        ));
        let pid = bomb_doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => cid,
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        bomb_doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![pid.into()],
                "Count" => 1,
            }),
        );
        let cat_id = bomb_doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        bomb_doc.trailer.set("Root", cat_id);
        let mut bomb_pdf = Vec::new();
        bomb_doc.save_to(&mut bomb_pdf).unwrap();

        let err = extract_pdf_pages_pure_rust(&bomb_pdf, "tounicode_bomb.pdf", 10, 5_000)
            .expect_err("ToUnicode CMap amplification must abort immediately on max_pdf_chars");
        assert!(
            matches!(err, ConnectorError::PdfLimitExceeded(_)),
            "expected PdfLimitExceeded, got {err:?}"
        );

        // 2. Control: valid 2-byte Identity-H CID CMap crossing chunk boundaries (> 4,096 bytes)
        //    must decode every 2-byte code accurately with zero corruption / replacement chars.
        let cmap_2byte = "/CIDInit /ProcSet findresource begin\n\
             12 dict begin\n\
             begincmap\n\
             /CMapName /Cid2Byte def\n\
             /CMapType 2 def\n\
             1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
             2 beginbfchar\n<0001> <0041>\n<0002> <0042>\nendbfchar\n\
             endcmap\n\
             CMapName currentdict /CMap defineresource pop\n\
             end\n\
             end\n";
        let mut cid_doc = PdfDocument::with_version("1.5");
        let pages_id2 = cid_doc.new_object_id();
        let tu_id2 =
            cid_doc.add_object(Stream::new(dictionary! {}, cmap_2byte.as_bytes().to_vec()));
        let font_id2 = cid_doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type0",
            "BaseFont" => "Cid2ByteFont",
            "Encoding" => "Identity-H",
            "ToUnicode" => tu_id2,
        });
        // 3,000 2-byte CIDs = 6,000 bytes (crosses multiple chunks) alternating <0001> ('A') and <0002> ('B').
        let mut hex_str = String::with_capacity(3_000 * 4);
        for i in 0..3_000 {
            hex_str.push_str(if i % 2 == 0 { "0001" } else { "0002" });
        }
        let cid_content = format!("BT /F1 12 Tf <{hex_str}> Tj ET");
        let cid2 = cid_doc.add_object(Stream::new(dictionary! {}, cid_content.into_bytes()));
        let pid2 = cid_doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id2,
            "Contents" => cid2,
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id2 } },
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        cid_doc.objects.insert(
            pages_id2,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![pid2.into()],
                "Count" => 1,
            }),
        );
        let cat_id2 = cid_doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id2 });
        cid_doc.trailer.set("Root", cat_id2);
        let mut cid_pdf = Vec::new();
        cid_doc.save_to(&mut cid_pdf).unwrap();

        let pages = extract_pdf_pages_pure_rust(&cid_pdf, "cid_2byte.pdf", 10, 50_000)
            .expect("valid 2-byte CID CMap crossing chunk boundaries must succeed");
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].raw_text.len(), 3_000);
        assert_eq!(pages[0].raw_text, "AB".repeat(1_500));

        // 3. Exact boundary check: 5-char text with trailing ET newline passes `max_pdf_chars = 5`.
        let exact_pdf = build_minimal_test_pdf("Hello");
        let exact_pages = extract_pdf_pages_pure_rust(&exact_pdf, "exact5.pdf", 10, 5)
            .expect("exact 5-char page text must succeed with max_pdf_chars = 5");
        assert_eq!(exact_pages[0].raw_text, "Hello");
    }

    #[test]
    fn parse_xlsx_bytes_with_none_budget_enforces_cumulative_ratio_vb2_awd_l09() {
        // Construct an XLSX with 4 worksheets whose individual decompressed XML sizes are each
        // ~24 KiB (< MIN_RATIO_CHECK_BYTES = 64 KiB, so per-member ratio checks never fire),
        // while their cumulative decompressed size (~96 KiB) exceeds `max_compression_ratio = 5.0`
        // relative to the tiny compressed `.xlsx` bytes!
        let pad_comment = "A".repeat(24 * 1024);
        let empty_sheet = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><!-- {pad_comment} --><sheetData/></worksheet>"#
        );
        let data_sheet = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><!-- {pad_comment} --><sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>col_a</t></is></c><c r="B1" t="inlineStr"><is><t>col_b</t></is></c></row>
<row r="2"><c r="A2" t="inlineStr"><is><t>ok</t></is></c><c r="B2"><v>42</v></c></row>
</sheetData></worksheet>"#
        );
        let xlsx_bytes = make_xlsx(
            &[
                ("Empty1", &empty_sheet),
                ("Empty2", &empty_sheet),
                ("Empty3", &empty_sheet),
                ("Data", &data_sheet),
            ],
            "worksheets/",
        );
        assert!(
            xlsx_bytes.len() < 4_000,
            "compressed xlsx should be small (got {} bytes)",
            xlsx_bytes.len()
        );

        let err = parse_xlsx_bytes(
            &xlsx_bytes,
            "cum_ratio.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            5.0,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect_err(
            "parse_xlsx_bytes(..., budget: None) must enforce cumulative compression ratio",
        );
        assert!(
            matches!(err, ConnectorError::CompressionRatioExceeded(_)),
            "expected CompressionRatioExceeded, got {err:?}"
        );

        // Control: raising max_compression_ratio above the archive's actual cumulative ratio succeeds.
        let parsed = parse_xlsx_bytes(
            &xlsx_bytes,
            "cum_ratio_ok.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            200.0,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect("parse_xlsx_bytes within ratio limit must succeed");
        assert_eq!(parsed.records.len(), 1);
    }

    #[test]
    fn w3_h12_unencrypted_pdf_multi_objstm_indirect_length_bomb_capped() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;

        let compress_zlib = |data: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };

        // Build an UNENCRYPTED PDF with `num_objstms` compressed `/ObjStm` containers (objects
        // `10..10+K`), each holding a length integer `100+i` (`4`) plus a `pad_per_objstm`-byte
        // dict, referenced by `K` tiny normal streams (`20..20+K`) via indirect `/Length (100+i) 0 R`.
        let build_unencrypted_indirect_len_objstm_pdf = |num_objstms: usize,
                                                         pad_per_objstm: usize,
                                                         omit_objstm_type: bool|
         -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"%PDF-1.5\n");
            let mut normal_offsets: BTreeMap<u32, usize> = BTreeMap::new();
            let mut compressed_entries: BTreeMap<u32, (u32, u16)> = BTreeMap::new();

            let mut write_obj = |out: &mut Vec<u8>, id: u32, raw_body: &[u8]| {
                normal_offsets.insert(id, out.len());
                out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
                out.extend_from_slice(raw_body);
                out.extend_from_slice(b"\nendobj\n");
            };

            write_obj(&mut out, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
            write_obj(&mut out, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            write_obj(
                    &mut out,
                    3,
                    b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
                );
            let page_stream = b"BT /F1 12 Tf 72 720 Td (Unencrypted Indirect OK) Tj ET";
            write_obj(
                &mut out,
                4,
                format!(
                    "<< /Length {} >>\nstream\n{}\nendstream",
                    page_stream.len(),
                    std::str::from_utf8(page_stream).unwrap()
                )
                .as_bytes(),
            );
            write_obj(
                &mut out,
                5,
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            );

            for i in 0..num_objstms {
                let container_id = 10 + i as u32;
                let len_obj_id = 100 + i as u32;
                let pad_obj_id = 150 + i as u32;
                let dummy_stream_id = 20 + i as u32;

                let obj_len_str = "4 ";
                let pad_offset = obj_len_str.len();
                let header_idx = format!("{len_obj_id} 0 {pad_obj_id} {pad_offset} ");
                let first = header_idx.len();
                let pad_body = format!("<< /Pad ({}) >>", "U".repeat(pad_per_objstm));
                let mut plain_objstm = header_idx.into_bytes();
                plain_objstm.extend_from_slice(obj_len_str.as_bytes());
                plain_objstm.extend_from_slice(pad_body.as_bytes());
                let compressed = compress_zlib(&plain_objstm);
                let type_clause = if omit_objstm_type {
                    ""
                } else {
                    "/Type /ObjStm "
                };
                let mut st_obj = format!(
                        "<< {type_clause}/N 2 /First {first} /Filter /FlateDecode /Length {} >>\nstream\n",
                        compressed.len()
                    )
                    .into_bytes();
                st_obj.extend_from_slice(&compressed);
                st_obj.extend_from_slice(b"\nendstream");
                write_obj(&mut out, container_id, &st_obj);

                // Stream whose indirect `/Length` resolves into `container_id` during lopdf's
                // `load_objects_raw`, bypassing `defer_objstm_filter` if unscaled.
                let trigger_body =
                    format!("<< /Length {len_obj_id} 0 R >>\nstream\nTEST\nendstream");
                write_obj(&mut out, dummy_stream_id, trigger_body.as_bytes());

                compressed_entries.insert(len_obj_id, (container_id, 0));
                compressed_entries.insert(pad_obj_id, (container_id, 1));
            }

            let xref_id = 200u32;
            let xref_offset = out.len();
            normal_offsets.insert(xref_id, xref_offset);
            let size = xref_id + 1;
            let mut xref_plain = Vec::with_capacity((size as usize) * 7);
            for id in 0..size {
                if let Some(&off) = normal_offsets.get(&id) {
                    xref_plain.push(1u8);
                    xref_plain.extend_from_slice(&(off as u32).to_be_bytes());
                    xref_plain.extend_from_slice(&0u16.to_be_bytes());
                } else if let Some(&(cont, idx)) = compressed_entries.get(&id) {
                    xref_plain.push(2u8);
                    xref_plain.extend_from_slice(&cont.to_be_bytes());
                    xref_plain.extend_from_slice(&idx.to_be_bytes());
                } else {
                    xref_plain.extend_from_slice(&[0u8; 7]);
                }
            }
            let xref_compressed = compress_zlib(&xref_plain);
            let mut xref_obj = format!(
                    "{xref_id} 0 obj\n<< /Type /XRef /Size {size} /W [1 4 2] /Root 1 0 R /Filter /FlateDecode /Length {} >>\nstream\n",
                    xref_compressed.len()
                )
                .into_bytes();
            xref_obj.extend_from_slice(&xref_compressed);
            xref_obj.extend_from_slice(b"\nendstream\nendobj\n");
            out.extend_from_slice(&xref_obj);
            out.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
            out
        };

        // 1. Positive control: 2 small unencrypted ObjStms (512B each) referenced via indirect
        //    `/Length` succeed under 64 KiB cap and extract text cleanly.
        let valid_pdf = build_unencrypted_indirect_len_objstm_pdf(2, 512, false);
        let pages = extract_pdf_pages_pure_rust_with_decompress_cap(
            &valid_pdf,
            "unenc_ind_ok.pdf",
            10,
            10_000,
            64 * 1024,
        )
        .expect("valid small unencrypted indirect-length ObjStm PDF must succeed");
        assert_eq!(pages.len(), 1);
        assert!(pages[0].raw_text.contains("Unencrypted Indirect OK"));

        // 2. Typed `/Type /ObjStm` multi-container bomb: 4 x 40 KiB = 160 KiB > 64 KiB cap.
        let bomb_typed = build_unencrypted_indirect_len_objstm_pdf(4, 40 * 1024, false);
        let err_typed = load_pdf_document_bounded(&bomb_typed, "unenc_typed_bomb.pdf", 64 * 1024)
            .expect_err("unencrypted multi-ObjStm indirect /Length bomb must fail");
        assert!(
            matches!(err_typed, ConnectorError::PdfLimitExceeded(_)),
            "expected PdfLimitExceeded, got {err_typed:?}"
        );

        // 3. Untyped container bomb (omits `/Type /ObjStm` so `defer_objstm_filter` does not rename
        //    it): 4 x 40 KiB = 160 KiB > 64 KiB cap must ALSO fail with PdfLimitExceeded.
        let bomb_untyped = build_unencrypted_indirect_len_objstm_pdf(4, 40 * 1024, true);
        let err_untyped =
            load_pdf_document_bounded(&bomb_untyped, "unenc_untyped_bomb.pdf", 64 * 1024)
                .expect_err("untyped multi-ObjStm indirect /Length bomb must fail");
        assert!(
            matches!(err_untyped, ConnectorError::PdfLimitExceeded(_)),
            "expected PdfLimitExceeded, got {err_untyped:?}"
        );
    }

    #[test]
    fn w3_h13_unbalanced_paren_before_hybrid_trailer_encrypt_enforces_objstm_cap() {
        use std::fmt::Write as _;

        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use lopdf::{dictionary, EncryptionState, EncryptionVersion, Object, Permissions, Stream};

        let compress_zlib = |data: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };

        let build_hybrid_encrypted_pdf = |num_objstms: usize,
                                          pad_per_objstm: usize,
                                          hex_escape_encrypt: bool|
         -> Vec<u8> {
            let file_id = b"fedcba9876543210".to_vec();
            let mut stub_doc = PdfDocument::with_version("1.5");
            stub_doc.trailer.set(
                "ID",
                Object::Array(vec![
                    Object::string_literal(file_id.clone()),
                    Object::string_literal(file_id.clone()),
                ]),
            );
            let state = EncryptionState::try_from(EncryptionVersion::V2 {
                document: &stub_doc,
                owner_password: "owner",
                user_password: "",
                key_length: 128,
                permissions: Permissions::all(),
            })
            .expect("build encryption state");
            let encrypt_dict = state.encode().expect("encode encrypt dict");

            let mut out = Vec::new();
            out.extend_from_slice(b"%PDF-1.5\n");
            let mut normal_offsets: BTreeMap<u32, usize> = BTreeMap::new();
            let mut compressed_entries: BTreeMap<u32, (u32, u16)> = BTreeMap::new();

            let mut write_obj = |out: &mut Vec<u8>, id: u32, raw_body: &[u8]| {
                normal_offsets.insert(id, out.len());
                out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
                out.extend_from_slice(raw_body);
                out.extend_from_slice(b"\nendobj\n");
            };
            let enc_stream_bytes = |obj_id: u32, plain_bytes: Vec<u8>| -> Vec<u8> {
                let mut obj = Object::Stream(Stream::new(dictionary! {}, plain_bytes));
                lopdf::encryption::encrypt_object(&state, (obj_id, 0), &mut obj)
                    .expect("encrypt stream");
                match obj {
                    Object::Stream(st) => st.content,
                    _ => unreachable!(),
                }
            };

            write_obj(&mut out, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
            write_obj(&mut out, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            write_obj(
                    &mut out,
                    3,
                    b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
                );
            let content_enc =
                enc_stream_bytes(4, b"BT /F1 12 Tf 72 720 Td (Hybrid Enc OK) Tj ET".to_vec());
            let mut obj4 = format!("<< /Length {} >>\nstream\n", content_enc.len()).into_bytes();
            obj4.extend_from_slice(&content_enc);
            obj4.extend_from_slice(b"\nendstream");
            write_obj(&mut out, 4, &obj4);
            write_obj(
                &mut out,
                5,
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            );

            let mut enc_buf = Vec::new();
            {
                let mut tmp = PdfDocument::with_version("1.5");
                tmp.objects.insert((6, 0), Object::Dictionary(encrypt_dict));
                tmp.save_to(&mut enc_buf).unwrap();
            }
            let start_6 = enc_buf
                .windows(8)
                .position(|w| w == b"6 0 obj\n")
                .map(|p| p + 8)
                .unwrap();
            let end_6 = enc_buf[start_6..]
                .windows(7)
                .position(|w| w == b"\nendobj")
                .map(|p| start_6 + p)
                .unwrap();
            write_obj(&mut out, 6, &enc_buf[start_6..end_6]);

            for i in 0..num_objstms {
                let container_id = 10 + i as u32;
                let member_id = 30 + i as u32;
                let header_idx = format!("{member_id} 0 ");
                let first = header_idx.len();
                let body = format!("<< /Pad ({}) >>", "H".repeat(pad_per_objstm));
                let mut plain = header_idx.into_bytes();
                plain.extend_from_slice(body.as_bytes());
                let encrypted = enc_stream_bytes(container_id, compress_zlib(&plain));
                let mut st_obj = format!(
                        "<< /Type /ObjStm /N 1 /First {first} /Filter /FlateDecode /Length {} >>\nstream\n",
                        encrypted.len()
                    )
                    .into_bytes();
                st_obj.extend_from_slice(&encrypted);
                st_obj.extend_from_slice(b"\nendstream");
                write_obj(&mut out, container_id, &st_obj);
                compressed_entries.insert(member_id, (container_id, 0));
            }

            // Hybrid `/XRefStm` holds ONLY Type-2 compressed entries (no `/Encrypt` here!).
            let xref_stm_id = 20u32;
            let xref_stm_offset = out.len();
            let mut xref_stm_plain = Vec::new();
            for i in 0..num_objstms {
                let member_id = 30 + i as u32;
                let (cont, idx) = compressed_entries[&member_id];
                xref_stm_plain.push(2u8);
                xref_stm_plain.extend_from_slice(&cont.to_be_bytes());
                xref_stm_plain.extend_from_slice(&idx.to_be_bytes());
            }
            let xref_stm_compressed = compress_zlib(&xref_stm_plain);
            let mut xref_stm_obj = format!(
                    "<< /Type /XRef /Size 40 /Index [30 {num_objstms}] /W [1 4 2] /Filter /FlateDecode /Length {} >>\nstream\n",
                    xref_stm_compressed.len()
                )
                .into_bytes();
            xref_stm_obj.extend_from_slice(&xref_stm_compressed);
            xref_stm_obj.extend_from_slice(b"\nendstream");
            write_obj(&mut out, xref_stm_id, &xref_stm_obj);

            // Inject an unreferenced stray `(` immediately before classic `xref` + `trailer`
            // so `paren_depth > 0` while scanning `trailer << /Encrypt 6 0 R ... >>`!
            out.extend_from_slice(b"(\n");

            let xref_table_offset = out.len();
            let mut xref_tbl = String::from("xref\n0 21\n0000000000 65535 f \n");
            for id in 1u32..=20 {
                if let Some(&off) = normal_offsets.get(&id) {
                    writeln!(xref_tbl, "{off:010} 00000 n ").unwrap();
                } else {
                    writeln!(xref_tbl, "0000000000 65535 f ").unwrap();
                }
            }
            let encrypt_key = if hex_escape_encrypt {
                "/#45ncrypt"
            } else {
                "/Encrypt"
            };
            let hex_id: String = file_id.iter().map(|b| format!("{b:02x}")).collect();
            writeln!(
                    xref_tbl,
                    "trailer\n<< /Size 40 /Root 1 0 R {encrypt_key} 6 0 R /ID [<{hex_id}> <{hex_id}>] /XRefStm {xref_stm_offset} >>\nstartxref\n{xref_table_offset}\n%%EOF"
                )
                .unwrap();
            out.extend_from_slice(xref_tbl.as_bytes());
            out
        };

        for (label, hex_esc) in [("plain_encrypt", false), ("hex_encrypt", true)] {
            let bomb = build_hybrid_encrypted_pdf(4, 40 * 1024, hex_esc);
            let summary = audit_raw_pdf_streams_bounded_detailed(&bomb, label, 64 * 1024, true)
                .expect("raw audit summary");
            assert!(
                summary.has_encrypt,
                "{label}: stray `(` before hybrid trailer must not hide /Encrypt"
            );
            let err = load_pdf_document_bounded(&bomb, label, 64 * 1024)
                .expect_err("stray `(` hybrid encrypted multi-ObjStm bomb must fail");
            assert!(
                matches!(err, ConnectorError::PdfLimitExceeded(_)),
                "{label}: expected PdfLimitExceeded, got {err:?}"
            );
        }

        // Positive control: small hybrid encrypted PDF with stray `(` still extracts cleanly.
        let valid = build_hybrid_encrypted_pdf(2, 512, false);
        let pages = extract_pdf_pages_pure_rust_with_decompress_cap(
            &valid,
            "hybrid_paren_ok.pdf",
            10,
            10_000,
            64 * 1024,
        )
        .expect("small hybrid encrypted PDF with stray `(` must succeed");
        assert_eq!(pages.len(), 1);
        assert!(pages[0].raw_text.contains("Hybrid Enc OK"));
    }

    #[test]
    fn w3_h14_raw_pdf_audit_name_backslash_ring_eviction_and_fail_closed() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;

        let compress_zlib = |data: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };

        let bomb_compressed = compress_zlib(&vec![b'B'; 48 * 1024]);

        // 1. Legal PDF Name containing backslash (`/A\B 0`) in poisoned `paren_depth > 0` state
        //    must NOT kill `RecentObjDict` and must catch the 48 KiB bomb under 32 KiB cap.
        let mut backslash_pdf =
            b"%PDF-1.5\n(\n7 0 obj\n<< /A\\B 0 /Filter /FlateDecode /Length ".to_vec();
        backslash_pdf.extend_from_slice(bomb_compressed.len().to_string().as_bytes());
        backslash_pdf.extend_from_slice(b" >>\nstream\n");
        backslash_pdf.extend_from_slice(&bomb_compressed);
        backslash_pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        let err_bs = audit_raw_pdf_streams_bounded(&backslash_pdf, "bs.pdf", 32 * 1024, false)
            .expect_err("PDF Name backslash in poisoned state must not skip stream audit");
        assert!(matches!(err_bs, ConnectorError::PdfLimitExceeded(_)));

        // 1b. Legal PDF Name ending with backslash before literal string (`/A\(x)`) in poisoned
        //     state drops outer `paren_depth` to 0 — `recent_obj_dicts` fallback must still catch it.
        let mut bs_paren_pdf =
            b"%PDF-1.5\n(\n7 0 obj\n<< /A\\(x) /Filter /FlateDecode /Length ".to_vec();
        bs_paren_pdf.extend_from_slice(bomb_compressed.len().to_string().as_bytes());
        bs_paren_pdf.extend_from_slice(b" >>\nstream\n");
        bs_paren_pdf.extend_from_slice(&bomb_compressed);
        bs_paren_pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        let err_bsp = audit_raw_pdf_streams_bounded(&bs_paren_pdf, "bsp.pdf", 32 * 1024, false)
            .expect_err("/A\\(x) dropping outer paren_depth must not skip stream audit");
        assert!(matches!(err_bsp, ConnectorError::PdfLimitExceeded(_)));

        // 2. 24 fake `N 0 obj <<` substrings inside `/Note (...)` of a stream dict in poisoned
        //    state must NOT evict the real stream dict from `recent_obj_dicts`.
        let mut evict_note = String::new();
        for k in 1..=24 {
            evict_note.push_str(&format!("{k} 0 obj << "));
        }
        let mut evict_pdf = format!(
            "%PDF-1.5\n(\n7 0 obj\n<< /Type /ObjStm /First 4 /N 1 /Filter /FlateDecode /Note ({evict_note}) /Length {} >>\nstream\n",
            bomb_compressed.len()
        )
        .into_bytes();
        evict_pdf.extend_from_slice(&bomb_compressed);
        evict_pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        let err_evict = audit_raw_pdf_streams_bounded(&evict_pdf, "evict.pdf", 32 * 1024, false)
            .expect_err("ring-buffer eviction via literal string must not skip stream audit");
        assert!(matches!(err_evict, ConnectorError::PdfLimitExceeded(_)));

        let summary_evict =
            audit_raw_pdf_streams_bounded_detailed(&evict_pdf, "evict.pdf", 64 * 1024, true)
                .expect("xref_only scan succeeds");
        assert_eq!(
            summary_evict.objstm_dict_count, 1,
            "eviction defense must preserve ObjStm accounting in xref_only mode"
        );
        assert!(summary_evict.total_stream_count >= 1);

        // 3. Unparseable stream dictionary preceded by `>>` MUST fail closed in `!xref_only`
        //    mode and mark `xref_w_unparsed = true` + increment `total_stream_count` in `xref_only`.
        let mut unparseable_pdf = b"%PDF-1.5\n% /Type /XRef\n(\n<< /Broken ( >>\nstream\n".to_vec();
        unparseable_pdf.extend_from_slice(&bomb_compressed);
        unparseable_pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        let err_unp =
            audit_raw_pdf_streams_bounded(&unparseable_pdf, "unparseable.pdf", 32 * 1024, false)
                .expect_err("unparseable stream dict in !xref_only mode must fail closed");
        assert!(matches!(err_unp, ConnectorError::PdfLimitExceeded(_)));

        let sum_unp = audit_raw_pdf_streams_bounded_detailed(
            &unparseable_pdf,
            "unparseable.pdf",
            32 * 1024,
            true,
        )
        .expect("xref_only summary");
        assert!(sum_unp.xref_w_unparsed);
        assert!(sum_unp.total_stream_count >= 1);

        // 4. Positive control: benign literal string containing `stream\n` (not preceded by `>>`)
        //    must NOT falsely fail closed.
        let clean_prose_pdf =
            b"%PDF-1.5\n1 0 obj\n<< /Title (A river stream\nflows cleanly) >>\nendobj\n%%EOF\n";
        let audited = audit_raw_pdf_streams_bounded(clean_prose_pdf, "clean.pdf", 32 * 1024, false)
            .expect("benign prose `stream\\n` inside string literal must succeed");
        assert_eq!(audited, 0);
    }

    #[test]
    fn w3_h15_pdftotext_preaudit_catches_non_identity_tounicode_and_form_font_image_spoof() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use lopdf::{dictionary, Object, Stream};

        let compress_zlib = |data: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };

        let make_cmap_bytes = |pad_bytes: usize| -> Vec<u8> {
            let pad = " ".repeat(pad_bytes);
            let cmap = format!(
                "/CIDInit /ProcSet findresource begin\n\
                 12 dict begin\n\
                 begincmap\n\
                 /CMapName /WinAnsiToUni def\n\
                 /CMapType 2 def\n\
                 1 begincodespacerange\n<00> <FF>\nendcodespacerange\n\
                 1 beginbfchar\n<41> <0041>\nendbfchar\n\
                 {pad}\n\
                 endcmap\n\
                 CMapName currentdict /CMap defineresource pop\n\
                 end\nend\n"
            );
            compress_zlib(cmap.as_bytes())
        };

        // 1. `/Encoding /WinAnsiEncoding` + `/ToUnicode` stream spoofed with `/Subtype /Image`
        //    decompressing to 48 KiB (> 32 KiB cap) MUST be rejected by `audit_pdf_before_pdftotext`.
        let mut doc1 = PdfDocument::with_version("1.5");
        let pages_id = doc1.new_object_id();
        let tu_img_id = doc1.add_object(Stream::new(
            dictionary! {
                "Subtype" => "Image",
                "Filter" => "FlateDecode",
            },
            make_cmap_bytes(48 * 1024),
        ));
        let font_id = doc1.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
            "Encoding" => "WinAnsiEncoding",
            "ToUnicode" => tu_img_id,
        });
        let content_id = doc1.add_object(Stream::new(
            dictionary! {},
            b"BT /F1 12 Tf (A) Tj ET".to_vec(),
        ));
        let page_id = doc1.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content_id,
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        doc1.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1,
            }),
        );
        let cat_id = doc1.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        doc1.trailer.set("Root", cat_id);
        let mut pdf1 = Vec::new();
        doc1.save_to(&mut pdf1).unwrap();

        let err1 = audit_pdf_before_pdftotext(&pdf1, "winansi_tu_img.pdf", 10, 32 * 1024)
            .expect_err("WinAnsiEncoding /ToUnicode spoofed with /Subtype /Image must fail");
        assert!(matches!(err1, ConnectorError::PdfLimitExceeded(_)));

        // 2. Two distinct `/WinAnsiEncoding` fonts sharing one 20 KiB `/ToUnicode` stream
        //    (cumulatively 40 KiB > 32 KiB cap) must be charged per font and rejected.
        let mut doc2 = PdfDocument::with_version("1.5");
        let pages_id2 = doc2.new_object_id();
        let shared_tu = doc2.add_object(Stream::new(
            dictionary! { "Filter" => "FlateDecode" },
            make_cmap_bytes(20 * 1024),
        ));
        let f_a = doc2.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
            "Encoding" => "WinAnsiEncoding",
            "ToUnicode" => shared_tu,
        });
        let f_b = doc2.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Courier",
            "Encoding" => "WinAnsiEncoding",
            "ToUnicode" => shared_tu,
        });
        let cid2 = doc2.add_object(Stream::new(
            dictionary! {},
            b"BT /FA 12 Tf (A) Tj /FB 12 Tf (A) Tj ET".to_vec(),
        ));
        let pid2 = doc2.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id2,
            "Contents" => cid2,
            "Resources" => dictionary! { "Font" => dictionary! { "FA" => f_a, "FB" => f_b } },
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        doc2.objects.insert(
            pages_id2,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![pid2.into()],
                "Count" => 1,
            }),
        );
        let cat2 = doc2.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id2 });
        doc2.trailer.set("Root", cat2);
        let mut pdf2 = Vec::new();
        doc2.save_to(&mut pdf2).unwrap();

        let err2 = audit_pdf_before_pdftotext(&pdf2, "shared_winansi_tu.pdf", 10, 32 * 1024)
            .expect_err("shared /ToUnicode across distinct WinAnsi fonts exceeding cap must fail");
        assert!(matches!(err2, ConnectorError::PdfLimitExceeded(_)));

        // 3. Form XObject-scoped font with `/Encoding /WinAnsiEncoding` + `/ToUnicode` spoofed
        //    with `/Subtype /Image` (48 KiB > 32 KiB cap) MUST be caught.
        let mut doc3 = PdfDocument::with_version("1.5");
        let pages_id3 = doc3.new_object_id();
        let form_tu_id = doc3.add_object(Stream::new(
            dictionary! {
                "Subtype" => "Image",
                "Filter" => "FlateDecode",
            },
            make_cmap_bytes(48 * 1024),
        ));
        let form_font_id = doc3.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
            "Encoding" => "WinAnsiEncoding",
            "ToUnicode" => form_tu_id,
        });
        let form_id = doc3.add_object(Stream::new(
            dictionary! {
                "Type" => "XObject",
                "Subtype" => "Form",
                "BBox" => vec![0.into(), 0.into(), 100.into(), 100.into()],
                "Resources" => dictionary! { "Font" => dictionary! { "FF" => form_font_id } },
            },
            b"BT /FF 12 Tf (A) Tj ET".to_vec(),
        ));
        let cid3 = doc3.add_object(Stream::new(dictionary! {}, b"/Fm1 Do".to_vec()));
        let pid3 = doc3.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id3,
            "Contents" => cid3,
            "Resources" => dictionary! { "XObject" => dictionary! { "Fm1" => form_id } },
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        doc3.objects.insert(
            pages_id3,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![pid3.into()],
                "Count" => 1,
            }),
        );
        let cat3 = doc3.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id3 });
        doc3.trailer.set("Root", cat3);
        let mut pdf3 = Vec::new();
        doc3.save_to(&mut pdf3).unwrap();

        let err3 = audit_pdf_before_pdftotext(&pdf3, "form_font_tu_img.pdf", 10, 32 * 1024)
            .expect_err("Form XObject font /ToUnicode spoofed with /Subtype /Image must fail");
        assert!(matches!(err3, ConnectorError::PdfLimitExceeded(_)));

        // 4. Positive control: valid WinAnsi font with small 1 KiB /ToUnicode + separate real
        //    48 KiB `/Subtype /Image` XObject succeeds cleanly under 32 KiB cap.
        let mut doc4 = PdfDocument::with_version("1.5");
        let pages_id4 = doc4.new_object_id();
        let small_tu = doc4.add_object(Stream::new(
            dictionary! { "Filter" => "FlateDecode" },
            make_cmap_bytes(1024),
        ));
        let real_img = doc4.add_object(Stream::new(
            dictionary! {
                "Type" => "XObject",
                "Subtype" => "Image",
                "Width" => 128,
                "Height" => 128,
                "ColorSpace" => "DeviceGray",
                "BitsPerComponent" => 8,
                "Filter" => "FlateDecode",
            },
            compress_zlib(&vec![0xABu8; 48 * 1024]),
        ));
        let ok_font = doc4.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
            "Encoding" => "WinAnsiEncoding",
            "ToUnicode" => small_tu,
        });
        let cid4 = doc4.add_object(Stream::new(
            dictionary! {},
            b"BT /F1 12 Tf (A) Tj ET /Im1 Do".to_vec(),
        ));
        let pid4 = doc4.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id4,
            "Contents" => cid4,
            "Resources" => dictionary! {
                "Font" => dictionary! { "F1" => ok_font },
                "XObject" => dictionary! { "Im1" => real_img },
            },
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        doc4.objects.insert(
            pages_id4,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![pid4.into()],
                "Count" => 1,
            }),
        );
        let cat4 = doc4.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id4 });
        doc4.trailer.set("Root", cat4);
        let mut pdf4 = Vec::new();
        doc4.save_to(&mut pdf4).unwrap();

        audit_pdf_before_pdftotext(&pdf4, "winansi_ok_with_real_img.pdf", 10, 32 * 1024)
            .expect("small WinAnsi /ToUnicode + real /Subtype /Image must pass audit");
    }

    #[test]
    fn w3_h16_xlsx_tenders_awards_join_enforces_materialized_bytes_and_row_caps() {
        use zip::write::SimpleFileOptions;

        let build_ocds_xlsx = |sst_xml: Option<&str>,
                               tenders_xml: &str,
                               awards_xml: &str|
         -> Vec<u8> {
            let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
            let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
            let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";
            let wb = format!(
                r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="tenders" sheetId="1" r:id="rId1"/><sheet name="awards" sheetId="2" r:id="rId2"/></sheets></workbook>"#
            );
            let rels = format!(
                r#"<?xml version="1.0"?><Relationships xmlns="{pkg_rns}"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>"#
            );
            let mut cur = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                let opts = SimpleFileOptions::default();
                zw.start_file("xl/workbook.xml", opts).unwrap();
                zw.write_all(wb.as_bytes()).unwrap();
                zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
                zw.write_all(rels.as_bytes()).unwrap();
                if let Some(sst) = sst_xml {
                    zw.start_file("xl/sharedStrings.xml", opts).unwrap();
                    zw.write_all(sst.as_bytes()).unwrap();
                }
                zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
                zw.write_all(tenders_xml.as_bytes()).unwrap();
                zw.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
                zw.write_all(awards_xml.as_bytes()).unwrap();
                zw.finish().unwrap();
            }
            cur.into_inner()
        };

        // 1. Memory amplification bomb: 1 shared string of 400 KB; 10 tenders sharing ocid "X";
        //    20 awards sharing ocid "X" referencing SST #0 (~8 MB materialized in `awards` << 64 MiB),
        //    which amplifies to 10 * 20 * 400 KB = 80 MB > 64 MiB during join while using < 500 entries!
        let big_str = "A".repeat(400_000);
        let sst_xml = format!(
            r#"<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>{big_str}</t></si></sst>"#
        );
        let mut tenders_xml = String::from(
            r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ocid</t></is></c><c r="B1" t="inlineStr"><is><t>tender/title</t></is></c></row>"#,
        );
        for r in 2..=11 {
            tenders_xml.push_str(&format!(
                r#"<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>ocds-amp-X</t></is></c><c r="B{r}" t="inlineStr"><is><t>Road {r}</t></is></c></row>"#
            ));
        }
        tenders_xml.push_str("</sheetData></worksheet>");

        let mut awards_xml = String::from(
            r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ocid</t></is></c><c r="B1" t="inlineStr"><is><t>awards/0/note</t></is></c></row>"#,
        );
        for r in 2..=21 {
            awards_xml.push_str(&format!(
                r#"<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>ocds-amp-X</t></is></c><c r="B{r}" t="s"><v>0</v></c></row>"#
            ));
        }
        awards_xml.push_str("</sheetData></worksheet>");

        let amp_xlsx = build_ocds_xlsx(Some(&sst_xml), &tenders_xml, &awards_xml);
        let err_amp = parse_xlsx_bytes(
            &amp_xlsx,
            "amp_join.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            1000.0,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            None,
        )
        .expect_err("ambiguous workbook must fail before multiplying award rows");
        assert!(
            matches!(err_amp, ConnectorError::Parse(ref msg) if msg.contains("Ambiguous XLSX award join"))
        );

        // Verify the byte budget independently on a valid one-to-one join
        // now that the many-to-many fixture is rejected before allocation.
        let award = json!({"awards/0/note":big_str});
        let mut used_bytes = DEFAULT_MAX_XLSX_MATERIALIZED_BYTES - 100;
        let mut base = Map::new();
        assert!(matches!(
            merge_award_rows_into_base(
                &mut base,
                &[award.as_object().unwrap()],
                &mut 0,
                &mut used_bytes,
                DEFAULT_MAX_XLSX_MATERIALIZED_BYTES
            ),
            Err(ConnectorError::SizeLimitExceeded(_))
        ));
        assert!(base.is_empty());

        // 2. `max_parse_rows` enforced on `orphan_ocid_order` (2 tenders + 2 orphan awards = 4 > 3).
        let t_two = r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>ocid</t></is></c><c r="B1" t="inlineStr"><is><t>tender/title</t></is></c></row>
<row r="2"><c r="A2" t="inlineStr"><is><t>T1</t></is></c><c r="B2" t="inlineStr"><is><t>One</t></is></c></row>
<row r="3"><c r="A3" t="inlineStr"><is><t>T2</t></is></c><c r="B3" t="inlineStr"><is><t>Two</t></is></c></row>
</sheetData></worksheet>"#;
        let a_orphan = r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>ocid</t></is></c><c r="B1" t="inlineStr"><is><t>awards/0/id</t></is></c></row>
<row r="2"><c r="A2" t="inlineStr"><is><t>O1</t></is></c><c r="B2" t="inlineStr"><is><t>A1</t></is></c></row>
<row r="3"><c r="A3" t="inlineStr"><is><t>O2</t></is></c><c r="B3" t="inlineStr"><is><t>A2</t></is></c></row>
</sheetData></worksheet>"#;
        let orphan_xlsx = build_ocds_xlsx(None, t_two, a_orphan);
        let err_orphan = parse_xlsx_bytes(
            &orphan_xlsx,
            "orphan_cap.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            3,
            None,
        )
        .expect_err("orphan_ocid_order exceeding max_parse_rows must fail");
        assert!(matches!(err_orphan, ConnectorError::RowLimitExceeded(_)));

        // 3. `max_parse_rows` enforced on `unkeyed_awards` (2 tenders + 2 unkeyed awards = 4 > 3).
        let a_unkeyed = r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>ocid</t></is></c><c r="B1" t="inlineStr"><is><t>awards/0/id</t></is></c></row>
<row r="2"><c r="A2" t="inlineStr"><is><t></t></is></c><c r="B2" t="inlineStr"><is><t>U1</t></is></c></row>
<row r="3"><c r="A3" t="inlineStr"><is><t></t></is></c><c r="B3" t="inlineStr"><is><t>U2</t></is></c></row>
</sheetData></worksheet>"#;
        let unkeyed_xlsx = build_ocds_xlsx(None, t_two, a_unkeyed);
        let err_unkeyed = parse_xlsx_bytes(
            &unkeyed_xlsx,
            "unkeyed_cap.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            3,
            None,
        )
        .expect_err("unkeyed_awards exceeding max_parse_rows must fail");
        assert!(matches!(err_unkeyed, ConnectorError::RowLimitExceeded(_)));

        // 4. Positive control: max_parse_rows = 4 accepts 2 tenders + 2 unkeyed awards = 4 rows.
        let ok_joined = parse_xlsx_bytes(
            &unkeyed_xlsx,
            "unkeyed_ok.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            4,
            None,
        )
        .expect("4 joined rows within max_parse_rows = 4 must succeed");
        assert_eq!(ok_joined.records.len(), 4);
    }

    #[test]
    fn csv_sniffer_tie_breaking_trailing_semi_and_trailing_empty_header_pr292() {
        // 1. 1-comma Indian numbers (`12,345`) in TSV must NOT tie-break to `,`
        let tsv = b"Department, State\tamount_inr\nAssam PWD\t12,345\nKerala PWD\t23,456\n";
        assert_eq!(
            sniff_csv_delimiter_from_sample(std::str::from_utf8(tsv).unwrap()),
            b'\t'
        );
        assert!(looks_like_csv_bytes(tsv));
        let (rows, _) = parse_csv_bytes(tsv, "indian.tsv", 10).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["Department, State"], "Assam PWD");
        assert_eq!(rows[0]["amount_inr"], "12,345");

        // 2. 1-comma Indian numbers in semicolon CSV must NOT tie-break to `,`
        let semi_1comma = b"Department, State;amount_inr\nAssam PWD;12,345\nKerala PWD;23,456\n";
        assert_eq!(
            sniff_csv_delimiter_from_sample(std::str::from_utf8(semi_1comma).unwrap()),
            b';'
        );
        let (srows, _) = parse_csv_bytes(semi_1comma, "indian.csv", 10).unwrap();
        assert_eq!(srows[0]["amount_inr"], "12,345");

        // 3. Semicolon CSV with trailing empty `;` on data rows must still sniff `;`
        let trailing_semi =
            b"Dept, Region;Facility;Amount\nHealth, Urban;Clinic;500;\nEdu, Rural;School;400;\n";
        assert_eq!(
            sniff_csv_delimiter_from_sample(std::str::from_utf8(trailing_semi).unwrap()),
            b';'
        );
        assert!(looks_like_csv_bytes(trailing_semi));
        let (trows, _) = parse_csv_bytes(trailing_semi, "semi.csv", 10).unwrap();
        assert_eq!(trows.len(), 2);
        assert_eq!(trows[0]["Facility"], "Clinic");
        assert_eq!(trows[0]["Amount"], "500");

        // 4. Valid CSV with trailing empty header column parses cleanly when trailing cell is empty,
        //    and fails closed when unquoted grouping commas shift data into that unnamed column.
        let valid_trailing_hdr = b"buyer,amount_inr,bid_count,\nOffice,1000,2,\nDept,2000,3\n";
        let (vrows, _) = parse_csv_bytes(valid_trailing_hdr, "trailing.csv", 10).unwrap();
        assert_eq!(vrows.len(), 2);
        assert_eq!(vrows[0]["amount_inr"], "1000");
        assert_eq!(vrows[0]["bid_count"], "2");

        let shifted_trailing_hdr = b"buyer,amount_inr,bid_count,\nOffice,12,345,2\n";
        assert!(matches!(
            parse_csv_bytes(shifted_trailing_hdr, "shifted.csv", 10),
            Err(ConnectorError::Parse(_))
        ));
    }

    #[test]
    fn csv_sep_directive_post_comments_blanks_and_indic_utf8_16k_boundary_pr293() {
        // 1. `sep=;` followed by `#` comment line
        let sep_comment =
            b"sep=;\r\n# Generated by Treasury Portal\r\nBuyer;Amount\r\nHealth;1,23,456\r\n";
        assert!(looks_like_csv_bytes(sep_comment));
        let (rows, _) = parse_csv_bytes(sep_comment, "export.csv", 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["Buyer"], "Health");
        assert_eq!(rows[0]["Amount"], "1,23,456");

        // 2. `sep=;` followed by whitespace-only blank line
        let sep_blank = b"sep=;\r\n   \r\nBuyer;Amount\r\nPWD;9,87,654\r\n";
        assert!(looks_like_csv_bytes(sep_blank));
        let (brows, _) = parse_csv_bytes(sep_blank, "export_blank.csv", 10).unwrap();
        assert_eq!(brows.len(), 1);
        assert_eq!(brows[0]["Buyer"], "PWD");
        assert_eq!(brows[0]["Amount"], "9,87,654");

        // 3. >16 KiB UTF-8 Devanagari CSV whose 16_384-byte boundary splits a 3-byte char
        //    must trim the trailing incomplete UTF-8 sequence instead of mojibake fallback.
        for pad in 0..3 {
            let mut big = String::from("#विभाग");
            big.push_str(&"a".repeat(pad));
            big.push_str(",राशि\n");
            while big.len() < 17_000 {
                big.push_str("लोक निर्माण विभाग,125000\n");
            }
            assert!(
                looks_like_csv_bytes(big.as_bytes()),
                "UTF-8 Indic CSV must be detected even when 16 KiB cuts mid-codepoint (pad={pad})"
            );
        }
    }

    #[test]
    fn non_ocds_records_with_releases_empty_jsonl_records_and_row_index_pr294() {
        // 1. Non-OCDS `{"records": [{"releases": [...]}]}` must NOT be misclassified as OCDS and wiped
        let non_ocds = json!({
            "records": [{
                "scheme": "PMGSY",
                "state": "Assam",
                "amount": 500,
                "releases": [{"tranche": 1, "date": "2024-05-01"}]
            }]
        });
        let raw = serde_json::to_vec(&non_ocds).unwrap();
        let parsed = parse_json_bytes(&raw, "funds.json", 10).unwrap();
        assert_eq!(parsed.format, "json");
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0]["scheme"], "PMGSY");
        assert_eq!(parsed.records[0]["state"], "Assam");
        assert_eq!(parsed.records[0]["amount"], 500);

        let (jsonl_rows, _, jsonl_fmt) = parse_jsonl_bytes(&raw, "funds.jsonl", 10).unwrap();
        assert_eq!(jsonl_fmt, "jsonl");
        assert_eq!(jsonl_rows.len(), 1);
        assert_eq!(jsonl_rows[0]["records"][0]["scheme"], "PMGSY");

        // 2. Empty `{"records": []}` in JSONL yields 0 rows instead of emitting a garbage envelope row
        let empty_jsonl = b"{\"version\":\"1.1\",\"records\":[]}\n{\"records\":[]}\n";
        let (empty_rows, _, _) = parse_jsonl_bytes(empty_jsonl, "empty.jsonl", 10).unwrap();
        assert!(empty_rows.is_empty());

        // 3. Multi-line JSONL packages with `null` placeholders and blank lines keep unique, monotonic source_row_index
        let multi_jsonl = concat!(
            "\n",
            "{\"records\":[null,{\"ocid\":\"ocds-1\",\"tender\":{\"id\":\"T1\"}}]}\n",
            "{\"records\":[{\"ocid\":\"ocds-2\",\"tender\":{\"id\":\"T2\"}}]}\n",
            "{\"ocid\":\"ocds-3\",\"tender\":{\"id\":\"T3\"}}\n"
        );
        let (mrows, _, fmt) = parse_jsonl_bytes(multi_jsonl.as_bytes(), "multi.jsonl", 10).unwrap();
        assert_eq!(fmt, "ocds_jsonl");
        assert_eq!(mrows.len(), 3);
        let indices: Vec<i64> = mrows
            .iter()
            .map(|r| r["source_row_index"].as_i64().unwrap())
            .collect();
        assert!(
            indices.windows(2).all(|w| w[0] < w[1]),
            "source_row_index must be strictly increasing without collisions: {indices:?}"
        );
    }

    #[test]
    fn xlsx_extlst_row_elements_outside_sheetdata_do_not_fail_pr296() {
        let sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:x14="http://schemas.microsoft.com/office/spreadsheetml/2009/9/main">
            <sheetData>
                <row r="1"><c r="A1" t="inlineStr"><is><t>Dept</t></is></c><c r="B1" t="inlineStr"><is><t>Amount</t></is></c></row>
                <row r="2"><c r="A2" t="inlineStr"><is><t>Health</t></is></c><c r="B2"><v>4500</v></c></row>
            </sheetData>
            <extLst><ext uri="{00000000-0000-0000-0000-000000000000}"><x14:row r="1"/></ext></extLst>
        </worksheet>"#;
        let xlsx = make_xlsx(&[("Data", sheet)], "worksheets/");
        let parsed = parse_xlsx_bytes(
            &xlsx,
            "extlst.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            100,
            None,
        )
        .expect("<x14:row/> inside <extLst> outside <sheetData> must be ignored");
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0]["Dept"], "Health");
        assert_eq!(parsed.records[0]["Amount"], "4500");
    }

    #[test]
    fn spreadsheet_award_base_status_multi_supplier_and_formatting_equivalence_pr298() {
        // 1. `award_status` and `award/status` on base must conflict with opposing `awards/0/status`
        for alias in ["award_status", "award/status"] {
            let mut base = json!({"ocid": "ocds-stat-1", "awards/0/id": "A1"});
            base[alias] = json!("cancelled");
            let incoming =
                json!({"ocid": "ocds-stat-1", "awards/0/id": "A1", "awards/0/status": "active"});
            assert!(
                matches!(
                    joined_awards(base, &[incoming]),
                    Err(ConnectorError::Parse(_))
                ),
                "{alias} on base must conflict with awards/0/status"
            );
        }

        // 2. Numeric & case formatting equivalence (`250` vs `250.00`, `active` vs `Active`)
        let base_fmt = json!({
            "ocid": "ocds-fmt-1",
            "awards/0/id": "A1",
            "awards/0/value/amount": "250",
            "awards/0/value/currency": "INR",
            "award_status": "Active"
        });
        let row_fmt = json!({
            "ocid": "ocds-fmt-1",
            "awards/0/id": "A1",
            "awards/0/value/amount": "250.00",
            "awards/0/value/currency": "inr",
            "awards/0/status": "active",
            "awards/0/suppliers/0/id": "S1",
            "awards/0/suppliers/0/name": "Alpha Infra"
        });
        let out_fmt = joined_awards(base_fmt, &[row_fmt]).expect("equivalent formats must merge");
        assert_eq!(out_fmt["total_award_value_inr"], 250.0);

        // 3. Multi-supplier OCDS award rows sharing the same award ID preserve all distinct suppliers
        let s1 = json!({
            "ocid": "ocds-cons-1",
            "awards/0/id": "A1",
            "awards/0/value/amount": "250",
            "awards/0/value/currency": "INR",
            "awards/0/status": "active",
            "awards/0/suppliers/0/id": "S1",
            "awards/0/suppliers/0/name": "Alpha Infra",
            "awards/0/suppliers/0/value/amount": "150"
        });
        let s2 = json!({
            "ocid": "ocds-cons-1",
            "awards/0/id": "A1",
            "awards/0/value/amount": "250.00",
            "awards/0/value/currency": "INR",
            "awards/0/status": "Active",
            "awards/0/suppliers/0/id": "S2",
            "awards/0/suppliers/0/name": "Beta Builders",
            "awards/0/suppliers/0/value/amount": "100"
        });
        let out_cons =
            joined_awards(json!({}), &[s1, s2]).expect("multi-supplier award must merge");
        assert_eq!(out_cons["total_award_value_inr"], 250.0);
        let sups = out_cons["awards"][0]["suppliers"].as_array().unwrap();
        assert_eq!(sups.len(), 2);
        assert_eq!(sups[0]["name"], "Alpha Infra");
        assert_eq!(sups[1]["name"], "Beta Builders");
    }

    #[test]
    fn orphan_awards_keyed_by_tender_id_and_empty_tender_id_conflict_guarded_pr299() {
        // 1. Orphan awards sharing an OCID with distinct tender/id must NOT merge into one tender
        let tenders_empty = r#"<worksheet><sheetData>
            <row><c t="inlineStr"><is><t>ocid</t></is></c><c t="inlineStr"><is><t>tender/id</t></is></c></row>
        </sheetData></worksheet>"#;
        let awards_orphan = r#"<worksheet><sheetData>
            <row><c t="inlineStr"><is><t>ocid</t></is></c><c t="inlineStr"><is><t>tender/id</t></is></c><c t="inlineStr"><is><t>awards/0/id</t></is></c><c t="inlineStr"><is><t>awards/0/value/amount</t></is></c><c t="inlineStr"><is><t>awards/0/value/currency</t></is></c></row>
            <row><c t="inlineStr"><is><t>ocds-orph</t></is></c><c t="inlineStr"><is><t>T1</t></is></c><c t="inlineStr"><is><t>A1</t></is></c><c><v>100</v></c><c t="inlineStr"><is><t>INR</t></is></c></row>
            <row><c t="inlineStr"><is><t>ocds-orph</t></is></c><c t="inlineStr"><is><t>T2</t></is></c><c t="inlineStr"><is><t>A2</t></is></c><c><v>200</v></c><c t="inlineStr"><is><t>INR</t></is></c></row>
        </sheetData></worksheet>"#;
        let wb_orphan = make_xlsx(
            &[("tenders", tenders_empty), ("awards", awards_orphan)],
            "worksheets/",
        );
        let parsed = parse_xlsx_bytes(
            &wb_orphan,
            "orphans.xlsx",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            100,
            None,
        )
        .unwrap();
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.records[0]["tender_id"], "T1");
        assert_eq!(parsed.records[0]["total_award_value_inr"], 100.0);
        assert_eq!(parsed.records[1]["tender_id"], "T2");
        assert_eq!(parsed.records[1]["total_award_value_inr"], 200.0);

        // 2. Unique-OCID tender with empty tender/id must reject awards with conflicting tender/ids
        let tenders_blank_id = r#"<worksheet><sheetData>
            <row><c t="inlineStr"><is><t>ocid</t></is></c><c t="inlineStr"><is><t>tender/id</t></is></c></row>
            <row><c t="inlineStr"><is><t>ocds-uniq</t></is></c><c t="inlineStr"><is><t></t></is></c></row>
        </sheetData></worksheet>"#;
        let awards_conflict = r#"<worksheet><sheetData>
            <row><c t="inlineStr"><is><t>ocid</t></is></c><c t="inlineStr"><is><t>tender/id</t></is></c><c t="inlineStr"><is><t>awards/0/id</t></is></c><c t="inlineStr"><is><t>awards/0/value/amount</t></is></c></row>
            <row><c t="inlineStr"><is><t>ocds-uniq</t></is></c><c t="inlineStr"><is><t>T1</t></is></c><c t="inlineStr"><is><t>A1</t></is></c><c><v>100</v></c></row>
            <row><c t="inlineStr"><is><t>ocds-uniq</t></is></c><c t="inlineStr"><is><t>T2</t></is></c><c t="inlineStr"><is><t>A2</t></is></c><c><v>200</v></c></row>
        </sheetData></worksheet>"#;
        let wb_conflict = make_xlsx(
            &[("tenders", tenders_blank_id), ("awards", awards_conflict)],
            "worksheets/",
        );
        assert!(matches!(
            parse_xlsx_bytes(
                &wb_conflict,
                "conflict.xlsx",
                DEFAULT_MAX_DECOMPRESSED_BYTES,
                DEFAULT_MAX_COMPRESSION_RATIO,
                DEFAULT_MAX_ZIP_MEMBERS,
                100,
                None,
            ),
            Err(ConnectorError::Parse(_))
        ));

        // 3. Unique-OCID tender with empty tender/id must reject an award whose tender/id belongs to another tender
        let tenders_other_owner = r#"<worksheet><sheetData>
            <row><c t="inlineStr"><is><t>ocid</t></is></c><c t="inlineStr"><is><t>tender/id</t></is></c></row>
            <row><c t="inlineStr"><is><t>ocds-uniq</t></is></c><c t="inlineStr"><is><t></t></is></c></row>
            <row><c t="inlineStr"><is><t>ocds-other</t></is></c><c t="inlineStr"><is><t>T-OTHER</t></is></c></row>
        </sheetData></worksheet>"#;
        let awards_steal = r#"<worksheet><sheetData>
            <row><c t="inlineStr"><is><t>ocid</t></is></c><c t="inlineStr"><is><t>tender/id</t></is></c><c t="inlineStr"><is><t>awards/0/id</t></is></c><c t="inlineStr"><is><t>awards/0/value/amount</t></is></c></row>
            <row><c t="inlineStr"><is><t>ocds-uniq</t></is></c><c t="inlineStr"><is><t>T-OTHER</t></is></c><c t="inlineStr"><is><t>A1</t></is></c><c><v>500</v></c></row>
        </sheetData></worksheet>"#;
        let wb_steal = make_xlsx(
            &[("tenders", tenders_other_owner), ("awards", awards_steal)],
            "worksheets/",
        );
        assert!(matches!(
            parse_xlsx_bytes(
                &wb_steal,
                "steal.xlsx",
                DEFAULT_MAX_DECOMPRESSED_BYTES,
                DEFAULT_MAX_COMPRESSION_RATIO,
                DEFAULT_MAX_ZIP_MEMBERS,
                100,
                None,
            ),
            Err(ConnectorError::Parse(_))
        ));
    }

    #[test]
    fn cga_revised_estimates_spacer_cells_split_banner_and_yoy_tables_pr320_pr321() {
        // 1. Post-Union-Budget CGA table with Revised Estimates, blank layout spacer, and footnote marker
        let re_html = br#"<table>
            <tr><th>Sr.</th><th>Heads</th><th></th><th>Budget Estimates 2024-25</th><th>Revised Estimates 2024-25</th><th>Actuals up to February, 2025</th><th>%</th><th>COPPY**</th></tr>
            <tr><td>1</td><td>Revenue Expenditure</td><td></td><td>10,00,000*</td><td>10,50,000</td><td>8,20,000</td><td>82.0%</td><td>78.5%</td></tr>
        </table>"#;
        let (re_rows, _, _) =
            parse_html_bytes(re_html, "https://cga.nic.in/feb2025.html", 50).unwrap();
        assert_eq!(re_rows.len(), 1);
        assert_eq!(re_rows[0]["be_crore"], json!(1_000_000.0));
        assert_eq!(re_rows[0]["re_crore"], json!(1_050_000.0));
        assert_eq!(re_rows[0]["actual_crore"], json!(820_000.0));
        assert_eq!(re_rows[0]["coppy_pct"], json!(78.5));
        assert_eq!(re_rows[0]["months_elapsed_fy"], json!(11));

        // 2. Split banner + data CGA tables on cga.nic.in must succeed instead of hard-failing
        let split_html = br#"
            <table><tr><td>Union Government Monthly Accounts: Budget Estimates 2024-25 vs Actuals up to December, 2024</td></tr></table>
            <table>
                <tr><td>1</td><td>Revenue Expenditure</td><td>10,00,000</td><td>7,50,000</td><td>75.0%</td><td>72.0%</td></tr>
            </table>"#;
        let (split_rows, _, _) =
            parse_html_bytes(split_html, "https://cga.nic.in/split.html", 50).unwrap();
        assert_eq!(split_rows.len(), 1);
        assert_eq!(split_rows[0]["fiscal_year"], "FY 2024-25");
        assert_eq!(split_rows[0]["months_elapsed_fy"], json!(9));
        assert_eq!(split_rows[0]["be_crore"], json!(1_000_000.0));
        assert_eq!(split_rows[0]["actual_crore"], json!(750_000.0));

        // 3. Valid YoY comparative CGA table with 2 consecutive fiscal years & matching month periods
        let yoy_html = br#"<table>
            <tr><th>Sr.</th><th>Heads</th><th>Budget Estimates 2023-24</th><th>Actuals up to December, 2023</th><th>Budget Estimates 2024-25</th><th>Actuals up to December, 2024</th><th>%</th><th>COPPY**</th></tr>
            <tr><td>1</td><td>Revenue Expenditure</td><td>9,00,000</td><td>6,50,000</td><td>10,00,000</td><td>7,50,000</td><td>75.0%</td><td>72.2%</td></tr>
        </table>"#;
        let (yoy_rows, _, _) =
            parse_html_bytes(yoy_html, "https://cga.nic.in/yoy.html", 50).unwrap();
        assert_eq!(yoy_rows.len(), 1);
        assert_eq!(yoy_rows[0]["fiscal_year"], "FY 2024-25");
        assert_eq!(yoy_rows[0]["months_elapsed_fy"], json!(9));
        assert_eq!(yoy_rows[0]["report_period"], "December 2024");
        assert_eq!(yoy_rows[0]["be_crore"], json!(1_000_000.0));
        assert_eq!(yoy_rows[0]["actual_crore"], json!(750_000.0));
        assert_eq!(yoy_rows[0]["coppy_pct"], json!(72.2));
    }

    #[test]
    fn csv_materialized_cap_scales_for_large_dense_exports_while_blocking_bombs() {
        // Dense ~20 MiB procurement-style CSV (> 1M cells and > 64 MiB with 64B structural overhead)
        // must succeed under proportional scaling, while small amplification bombs stay blocked.
        let cols = 28usize;
        let rows_count = 36_000usize; // 1,008,000 cells (> 1_000_000 base cap)
        let header = (0..cols)
            .map(|c| format!("col_{c:02}"))
            .collect::<Vec<_>>()
            .join(",");
        let data_row = (0..cols)
            .map(|c| format!("val_{c:02}_1234567890"))
            .collect::<Vec<_>>()
            .join(",");
        let mut buf = String::with_capacity((data_row.len() + 1) * (rows_count + 2));
        buf.push_str(&header);
        buf.push('\n');
        for _ in 0..rows_count {
            buf.push_str(&data_row);
            buf.push('\n');
        }
        assert!(buf.len() > 15 * 1024 * 1024);
        let (rows, _) =
            parse_csv_bytes(buf.as_bytes(), "dense_tenders.csv", DEFAULT_MAX_PARSE_ROWS)
                .expect("large dense procurement CSV must not hit small-file 64 MiB / 1M cell cap");
        assert_eq!(rows.len(), rows_count);
    }

    #[test]
    fn cli01_audit_pdf_for_scan_render_blocks_mediabox_and_image_flate_bombs() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;

        let build_pdf_with_objs = |objects: &[Vec<u8>]| -> Vec<u8> {
            let mut out = b"%PDF-1.4\n".to_vec();
            let mut offsets = Vec::with_capacity(objects.len() + 1);
            offsets.push(0usize);
            for (idx, body) in objects.iter().enumerate() {
                offsets.push(out.len());
                out.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
                out.extend_from_slice(body);
                out.extend_from_slice(b"\nendobj\n");
            }
            let xref_pos = out.len();
            out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
            out.extend_from_slice(b"0000000000 65535 f \n");
            for off in offsets.iter().skip(1) {
                out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
            out.extend_from_slice(
                format!(
                    "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
                    objects.len() + 1
                )
                .as_bytes(),
            );
            out
        };

        // 1. Valid A4 PDF passes scan-render pre-audit.
        let valid_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>".to_vec(),
        ]);
        audit_pdf_for_scan_render(&valid_pdf, "valid.pdf", &[1], 200, 20)
            .expect("normal A4 page must pass scan-render audit");

        // 2. Giant /MediaBox raster bomb passes pdftotext audit but MUST fail scan-render audit.
        let giant_box_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 500000 500000] >>".to_vec(),
        ]);
        let err_box = audit_pdf_for_scan_render(&giant_box_pdf, "giant_box.pdf", &[1], 200, 20)
            .expect_err("CLI-01: giant /MediaBox must be blocked before pdftoppm");
        assert!(matches!(err_box, ConnectorError::PdfLimitExceeded(_)));

        // 3. /Subtype /Image /FlateDecode bomb (skipped by pdftotext audit) MUST fail scan-render audit.
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
        let zeros = vec![0u8; 70 * 1024 * 1024]; // > 64 MiB decompressed, compresses to ~70 KiB
        enc.write_all(&zeros).unwrap();
        let compressed = enc.finish().unwrap();
        assert!(compressed.len() < 256 * 1024);

        let mut img_stream = format!(
            "<< /Type /XObject /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed.len()
        )
        .into_bytes();
        img_stream.extend_from_slice(&compressed);
        img_stream.extend_from_slice(b"\nendstream");

        let img_bomb_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 4 0 R >> >> >>".to_vec(),
            img_stream,
        ]);
        // Confirm pdftotext pre-audit intentionally ignores Image XObjects while scan-render catches it.
        audit_pdf_before_pdftotext(
            &img_bomb_pdf,
            "img_bomb.pdf",
            20,
            MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES,
        )
        .expect("pdftotext audit skips /Subtype /Image");
        let err_img = audit_pdf_for_scan_render(&img_bomb_pdf, "img_bomb.pdf", &[1], 200, 20)
            .expect_err(
                "CLI-01: /Subtype /Image /FlateDecode bomb must be blocked before pdftoppm",
            );
        assert!(matches!(err_img, ConnectorError::PdfLimitExceeded(_)));
    }

    #[test]
    fn rev_r04_audit_pdf_for_scan_render_scopes_images_per_target_page_and_walks_form_and_smask() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;

        let build_pdf_with_objs = |objects: &[Vec<u8>]| -> Vec<u8> {
            let mut out = b"%PDF-1.4\n".to_vec();
            let mut offsets = Vec::with_capacity(objects.len() + 1);
            offsets.push(0usize);
            for (idx, body) in objects.iter().enumerate() {
                offsets.push(out.len());
                out.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
                out.extend_from_slice(body);
                out.extend_from_slice(b"\nendobj\n");
            }
            let xref_pos = out.len();
            out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
            out.extend_from_slice(b"0000000000 65535 f \n");
            for off in offsets.iter().skip(1) {
                out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
            out.extend_from_slice(
                format!(
                    "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
                    objects.len() + 1
                )
                .as_bytes(),
            );
            out
        };

        let make_compressed_zeros = |size: usize| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
            let zeros = vec![0u8; size];
            enc.write_all(&zeros).unwrap();
            enc.finish().unwrap()
        };

        let make_img_obj = |compressed: &[u8], extra_dict: &str| -> Vec<u8> {
            let mut s = format!(
                "<< /Type /XObject /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Filter /FlateDecode {extra_dict} /Length {} >>\nstream\n",
                compressed.len()
            )
            .into_bytes();
            s.extend_from_slice(compressed);
            s.extend_from_slice(b"\nendstream");
            s
        };

        // 1. Multi-page scanned PDF: 8 pages x 12 MiB RGB FlateDecode = 96 MiB total (> 64 MiB
        //    global cap), while each page is well within 64 MiB. Both page-1-only and multi-page
        //    requests must PASS.
        let page_12mb = make_compressed_zeros(12 * 1024 * 1024);
        let mut objects: Vec<Vec<u8>> = Vec::new();
        objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()); // 1
        let kids: Vec<String> = (0..8).map(|i| format!("{} 0 R", 3 + i * 2)).collect();
        objects
            .push(format!("<< /Type /Pages /Kids [{}] /Count 8 >>", kids.join(" ")).into_bytes()); // 2
        for i in 0..8 {
            let img_obj_no = 4 + i * 2;
            objects.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 {img_obj_no} 0 R >> >> >>"
                )
                .into_bytes(),
            );
            objects.push(make_img_obj(&page_12mb, ""));
        }
        let multipage_scan = build_pdf_with_objs(&objects);
        audit_pdf_for_scan_render(&multipage_scan, "scan_8p.pdf", &[1], 200, 20)
            .expect("REV-R04: requesting page 1 of an 8-page 96 MiB scanned PDF must pass");
        audit_pdf_for_scan_render(
            &multipage_scan,
            "scan_8p.pdf",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            200,
            20,
        )
        .expect("REV-R04: per-page 64 MiB cap allows 8x12 MiB scanned pages");

        // 2. Oversized /Image bomb hidden inside a /Subtype /Form XObject on page 2:
        //    requesting page 1 passes, requesting page 2 fails closed with PdfLimitExceeded.
        let bomb_70mb = make_compressed_zeros(70 * 1024 * 1024);
        let small_1kb = make_compressed_zeros(1024);
        let form_bomb_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),                                 // 1
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".to_vec(),                   // 2
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 5 0 R >> >> >>".to_vec(), // 3 (page 1)
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Fm0 6 0 R >> >> >>".to_vec(), // 4 (page 2)
            make_img_obj(&small_1kb, ""),                                                  // 5 (page 1 clean img)
            b"<< /Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /ImBomb 7 0 R >> >> /Length 0 >>\nstream\n\nendstream".to_vec(), // 6 (page 2 Form)
            make_img_obj(&bomb_70mb, ""),                                                  // 7 (Form -> Image bomb)
        ]);
        audit_pdf_for_scan_render(&form_bomb_pdf, "form_bomb.pdf", &[1], 200, 20)
            .expect("REV-R04: clean page 1 must pass despite unrequested bomb on page 2");
        let err_form = audit_pdf_for_scan_render(&form_bomb_pdf, "form_bomb.pdf", &[2], 200, 20)
            .expect_err("REV-R04: /Form-nested image bomb on requested page 2 must fail");
        assert!(matches!(err_form, ConnectorError::PdfLimitExceeded(_)));

        // 3. Oversized /SMask image bomb attached to a small image on page 2 + cyclic /Form on page 1:
        let smask_and_cycle_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),                                 // 1
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".to_vec(),                   // 2
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /FmCycle 5 0 R >> >> >>".to_vec(), // 3 (page 1 cyclic Form)
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /ImMasked 6 0 R >> >> >>".to_vec(), // 4 (page 2 SMask bomb)
            b"<< /Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /Self 5 0 R >> >> /Length 0 >>\nstream\n\nendstream".to_vec(), // 5 (self-referencing Form)
            make_img_obj(&small_1kb, "/SMask 7 0 R"),                                      // 6 (small image w/ SMask)
            make_img_obj(&bomb_70mb, ""),                                                  // 7 (70 MiB SMask bomb)
        ]);
        audit_pdf_for_scan_render(&smask_and_cycle_pdf, "smask_cycle.pdf", &[1], 200, 20).expect(
            "REV-R04: cyclic /Form XObject on page 1 must terminate cleanly via visited set",
        );
        let err_smask =
            audit_pdf_for_scan_render(&smask_and_cycle_pdf, "smask_cycle.pdf", &[2], 200, 20)
                .expect_err("REV-R04: /SMask image bomb on requested page 2 must fail");
        assert!(matches!(err_smask, ConnectorError::PdfLimitExceeded(_)));
    }

    #[test]
    fn audit_pdf_for_scan_render_blocks_broken_xref_missing_dims_nonflate_sum_decodeparms_extgstate_and_type3(
    ) {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;

        let build_pdf_with_objs = |objects: &[Vec<u8>]| -> Vec<u8> {
            let mut out = b"%PDF-1.4\n".to_vec();
            let mut offsets = Vec::with_capacity(objects.len() + 1);
            offsets.push(0usize);
            for (idx, body) in objects.iter().enumerate() {
                offsets.push(out.len());
                out.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
                out.extend_from_slice(body);
                out.extend_from_slice(b"\nendobj\n");
            }
            let xref_pos = out.len();
            out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
            out.extend_from_slice(b"0000000000 65535 f \n");
            for off in offsets.iter().skip(1) {
                out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
            out.extend_from_slice(
                format!(
                    "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
                    objects.len() + 1
                )
                .as_bytes(),
            );
            out
        };

        let zlib_bytes = |data: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };

        // 1. Broken `startxref` / unparseable PDF must FAIL CLOSED (never return Ok(())).
        let broken_xref_pdf = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 500000 500000] >>\nendobj\n\
trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n1\n%%EOF\n";
        let err_xref = audit_pdf_for_scan_render(broken_xref_pdf, "broken_xref.pdf", &[1], 200, 20)
            .expect_err("broken startxref must fail closed in audit_pdf_for_scan_render");
        assert!(
            matches!(
                err_xref,
                ConnectorError::Parse(_) | ConnectorError::PdfLimitExceeded(_)
            ),
            "{err_xref:?}"
        );
        let unparseable_pdf = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
trailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\nnot_a_number\n";
        let err_unparseable =
            audit_pdf_for_scan_render(unparseable_pdf, "unparseable.pdf", &[1], 200, 20)
                .expect_err("unparseable PDF must fail closed with ConnectorError::Parse");
        assert!(
            matches!(err_unparseable, ConnectorError::Parse(_)),
            "{err_unparseable:?}"
        );

        // 2. Image XObject omitting /Width or /Height must FAIL CLOSED with ConnectorError::Parse.
        let missing_w_img =
            b"<< /Type /XObject /Subtype /Image /Height 100 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Length 4 >>\nstream\nabcd\nendstream".to_vec();
        let missing_w_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 4 0 R >> >> >>".to_vec(),
            missing_w_img,
        ]);
        let err_missing_w = audit_pdf_for_scan_render(&missing_w_pdf, "no_w.pdf", &[1], 200, 20)
            .expect_err("image omitting /Width must fail closed");
        assert!(
            matches!(err_missing_w, ConnectorError::Parse(_)),
            "{err_missing_w:?}"
        );

        let missing_h_img =
            b"<< /Type /XObject /Subtype /Image /Width 100 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Length 4 >>\nstream\nabcd\nendstream".to_vec();
        let missing_h_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 4 0 R >> >> >>".to_vec(),
            missing_h_img,
        ]);
        let err_missing_h = audit_pdf_for_scan_render(&missing_h_pdf, "no_h.pdf", &[1], 200, 20)
            .expect_err("image omitting /Height must fail closed");
        assert!(
            matches!(err_missing_h, ConnectorError::Parse(_)),
            "{err_missing_h:?}"
        );

        // 3. Two distinct 48 MiB /DCTDecode images on one page (96 MiB > 64 MiB per-page cap)
        //    must be rejected via cumulative `est_bytes` charging even though `decoded_len == 0`.
        let dct_48mb = b"<< /Type /XObject /Subtype /Image /Width 4000 /Height 4000 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Filter /DCTDecode /Length 4 >>\nstream\n\xFF\xD8\xFF\xD9\nendstream".to_vec();
        let dct_single_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 4 0 R >> >> >>".to_vec(),
            dct_48mb.clone(),
        ]);
        audit_pdf_for_scan_render(&dct_single_pdf, "dct_single.pdf", &[1], 200, 20)
            .expect("single 48 MiB /DCTDecode image fits within 64 MiB page budget");

        let dct_multi_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 4 0 R /Im1 5 0 R >> >> >>".to_vec(),
            dct_48mb.clone(),
            dct_48mb,
        ]);
        let err_dct_multi =
            audit_pdf_for_scan_render(&dct_multi_pdf, "dct_multi.pdf", &[1], 200, 20)
                .expect_err("cumulative est_bytes across multiple /DCTDecode images must fail");
        assert!(
            matches!(err_dct_multi, ConnectorError::PdfLimitExceeded(_)),
            "{err_dct_multi:?}"
        );

        // 4. Mixed filter chain [/FlateDecode /DCTDecode] preserves sliced /DecodeParms[..1]:
        //    - Valid PNG-Up predictor row decodes cleanly.
        //    - Oversized PNG predictor /Columns row allocation in /DecodeParms[0] is caught
        //      (proving /DecodeParms was sliced & preserved rather than stripped).
        let png_up_row = zlib_bytes(&[2u8, 1, 2, 3, 4]);
        let mut mixed_ok_img = format!(
            "<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /BitsPerComponent 8 /ColorSpace /DeviceGray /Filter [/FlateDecode /DCTDecode] /DecodeParms [<< /Predictor 12 /Columns 4 >> null] /Length {} >>\nstream\n",
            png_up_row.len()
        )
        .into_bytes();
        mixed_ok_img.extend_from_slice(&png_up_row);
        mixed_ok_img.extend_from_slice(b"\nendstream");
        let mixed_ok_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 4 0 R >> >> >>".to_vec(),
            mixed_ok_img,
        ]);
        audit_pdf_for_scan_render(&mixed_ok_pdf, "mixed_ok.pdf", &[1], 200, 20)
            .expect("valid mixed [/FlateDecode /DCTDecode] with sliced /DecodeParms must pass");

        let mut mixed_bomb_img = format!(
            "<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /BitsPerComponent 8 /ColorSpace /DeviceGray /Filter [/FlateDecode /DCTDecode] /DecodeParms [<< /Predictor 12 /Columns 100000000 >> null] /Length {} >>\nstream\n",
            png_up_row.len()
        )
        .into_bytes();
        mixed_bomb_img.extend_from_slice(&png_up_row);
        mixed_bomb_img.extend_from_slice(b"\nendstream");
        let mixed_bomb_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 4 0 R >> >> >>".to_vec(),
            mixed_bomb_img,
        ]);
        let err_mixed_bomb =
            audit_pdf_for_scan_render(&mixed_bomb_pdf, "mixed_bomb.pdf", &[1], 200, 20)
                .expect_err("preserved sliced /DecodeParms predictor bomb must be caught");
        assert!(
            matches!(err_mixed_bomb, ConnectorError::PdfLimitExceeded(_)),
            "{err_mixed_bomb:?}"
        );

        // 5. Image bomb hidden inside /ExtGState -> /SMask -> /G (transparency-group Form XObject).
        let zeros_70mb = vec![0u8; 70 * 1024 * 1024];
        let bomb_70mb = zlib_bytes(&zeros_70mb);
        let mut bomb_img = format!(
            "<< /Type /XObject /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Filter /FlateDecode /Length {} >>\nstream\n",
            bomb_70mb.len()
        )
        .into_bytes();
        bomb_img.extend_from_slice(&bomb_70mb);
        bomb_img.extend_from_slice(b"\nendstream");

        let extgs_bomb_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(), // 1
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(), // 2
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /ExtGState << /GS0 4 0 R >> >> >>".to_vec(), // 3
            b"<< /Type /ExtGState /SMask << /Type /Mask /S /Alpha /G 5 0 R >> >>".to_vec(), // 4
            b"<< /Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /ImBomb 6 0 R >> >> /Length 0 >>\nstream\n\nendstream".to_vec(), // 5
            bomb_img.clone(), // 6
        ]);
        let err_extgs = audit_pdf_for_scan_render(&extgs_bomb_pdf, "extgs_bomb.pdf", &[1], 200, 20)
            .expect_err("/ExtGState -> /SMask -> /G image bomb must be caught");
        assert!(
            matches!(err_extgs, ConnectorError::PdfLimitExceeded(_)),
            "{err_extgs:?}"
        );

        // 6. Image bomb hidden inside Type 3 /Font -> /Resources AND Type 3 /Font -> /CharProcs,
        //    plus cyclic Type 3 /Font terminating cleanly.
        let type3_res_bomb_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(), // 1
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(), // 2
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F3 4 0 R >> >> >>".to_vec(), // 3
            b"<< /Type /Font /Subtype /Type3 /FontBBox [0 0 100 100] /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /a 5 0 R >> /Resources << /XObject << /ImBomb 6 0 R >> >> >>".to_vec(), // 4
            b"<< /Length 0 >>\nstream\n\nendstream".to_vec(), // 5
            bomb_img.clone(), // 6
        ]);
        let err_t3_res =
            audit_pdf_for_scan_render(&type3_res_bomb_pdf, "t3_res.pdf", &[1], 200, 20)
                .expect_err("Type 3 /Font -> /Resources image bomb must be caught");
        assert!(
            matches!(err_t3_res, ConnectorError::PdfLimitExceeded(_)),
            "{err_t3_res:?}"
        );

        let type3_charproc_bomb_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(), // 1
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(), // 2
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F3 4 0 R >> >> >>".to_vec(), // 3
            b"<< /Type /Font /Subtype /Type3 /FontBBox [0 0 100 100] /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /a 5 0 R >> >>".to_vec(), // 4
            bomb_img, // 5 (CharProcs stream pointing to image bomb)
        ]);
        let err_t3_cp =
            audit_pdf_for_scan_render(&type3_charproc_bomb_pdf, "t3_cp.pdf", &[1], 200, 20)
                .expect_err("Type 3 /Font -> /CharProcs image bomb must be caught");
        assert!(
            matches!(err_t3_cp, ConnectorError::PdfLimitExceeded(_)),
            "{err_t3_cp:?}"
        );

        let type3_cycle_pdf = build_pdf_with_objs(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(), // 1
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(), // 2
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F3 4 0 R >> >> >>".to_vec(), // 3
            b"<< /Type /Font /Subtype /Type3 /FontBBox [0 0 100 100] /FontMatrix [0.001 0 0 0.001 0 0] /Resources << /Font << /Self 4 0 R >> >> /CharProcs << /a 5 0 R >> >>".to_vec(), // 4
            b"<< /Length 0 >>\nstream\n\nendstream".to_vec(), // 5
        ]);
        audit_pdf_for_scan_render(&type3_cycle_pdf, "t3_cycle.pdf", &[1], 200, 20)
            .expect("cyclic Type 3 font must terminate cleanly via visited set");
    }
}
