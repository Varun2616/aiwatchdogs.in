//! Open Contracting Data Standard (OCDS) release flattener, flat CSV/XLSX row normalizer,
//! and Indian state/UT jurisdiction inference.
//!
//! Invariants preserved across both nested JSON releases and CivicDataLab flat slash-headers:
//! - Strictly separates `release_date`, `tender_published_date`, `bid_opening_date`, and `award_date`
//!   (never maps `release.date` or `tender.datePublished` into `award_date`).
//! - `qualified_bid_count` honors explicit authoritative `numberOfQualifiedTenderers` /
//!   `qualifiedTenderers` (including `0`); otherwise ONLY derives from `bids.details` when ALL
//!   tenderers are accounted for AND every bidder has a recognized qualification/validity status
//!   (otherwise `None`, never falsely `1`).
//! - Preserves ALL awards and ALL suppliers on multi-award / multi-supplier tenders while keeping
//!   one canonical record per tender, alongside backward-compatible first-award fields.
//! - Preserves foreign/non-INR currencies in `currency`, `estimate_currency`, `award_currency`,
//!   `tender_estimate_original`, and `award_value_original`, leaving `*_inr` fields `null` whenever
//!   the currency is non-INR.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, NaiveDateTime};
use regex::Regex;
use serde_json::{Map, Number, Value};
use url::Url;

static FLAT_AWARD_IDX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^awards/(\d+)/").expect("valid static regex"));
static FLAT_SUPPLIER_IDX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^awards/(\d+)/suppliers/(\d+)/").expect("valid static regex"));
static FY_YEAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^20\d{2}$").expect("valid static regex"));
static FY_SPAN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^20\d{2}-\d{2,4}$").expect("valid static regex"));

const STATE_MARKERS: &[(&str, &str)] = &[
    ("arunachal pradesh", "State:Arunachal Pradesh"),
    ("bihar", "State:Bihar"),
    ("chhattisgarh", "State:Chhattisgarh"),
    ("goa", "State:Goa"),
    ("gujarat", "State:Gujarat"),
    ("haryana", "State:Haryana"),
    ("jharkhand", "State:Jharkhand"),
    ("karnataka", "State:Karnataka"),
    ("kerala", "State:Kerala"),
    ("maharashtra", "State:Maharashtra"),
    ("manipur", "State:Manipur"),
    ("meghalaya", "State:Meghalaya"),
    ("mizoram", "State:Mizoram"),
    ("nagaland", "State:Nagaland"),
    ("punjab", "State:Punjab"),
    ("rajasthan", "State:Rajasthan"),
    ("sikkim", "State:Sikkim"),
    ("tamil nadu", "State:Tamil Nadu"),
    ("telangana", "State:Telangana"),
    ("tripura", "State:Tripura"),
    ("uttarakhand", "State:Uttarakhand"),
    ("west bengal", "State:West Bengal"),
    ("jammu and kashmir", "UT:Jammu and Kashmir"),
    ("puducherry", "UT:Puducherry"),
    ("chandigarh", "UT:Chandigarh"),
    ("ladakh", "UT:Ladakh"),
    ("nct of delhi", "UT:Delhi"),
    ("new delhi", "UT:Delhi"),
    ("delhi", "UT:Delhi"),
    ("andaman and nicobar", "UT:Andaman and Nicobar Islands"),
    (
        "dadra and nagar haveli",
        "UT:Dadra and Nagar Haveli and Daman and Diu",
    ),
    (
        "daman and diu",
        "UT:Dadra and Nagar Haveli and Daman and Diu",
    ),
    ("lakshadweep", "UT:Lakshadweep"),
];

/// Return `true` when `value` parses as an `http://` or `https://` URL with a non-empty host.
pub(crate) fn is_http_url(value: &str) -> bool {
    match Url::parse(value.trim()) {
        Ok(u) => matches!(u.scheme(), "http" | "https") && u.host_str().is_some(),
        Err(_) => false,
    }
}

/// Convert a JSON value to a trimmed string (scalars only; objects/arrays return `""`).
pub(crate) fn val_to_str(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => String::new(),
    }
}

/// Parse a finite float from any JSON scalar, returning `default` on missing/invalid/non-finite inputs.
pub fn to_float_safe(value: Option<&Value>, default: f64) -> f64 {
    to_float_opt_strict(value).unwrap_or(default)
}

/// Strictly parse a finite float from a JSON scalar, returning `None` for empty/placeholder/non-finite inputs.
pub fn to_float_opt_strict(value: Option<&Value>) -> Option<f64> {
    let val = value?;
    match val {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => {
            let parsed = n.as_f64()?;
            if parsed.is_finite() {
                Some(parsed)
            } else {
                None
            }
        }
        Value::String(s) => {
            let mut cleaned = s.trim().replace([',', '₹', ' '], "");
            let upper = cleaned.to_ascii_uppercase();
            if upper.starts_with("INR") || upper.starts_with("RS.") {
                cleaned = cleaned[3..].to_string();
            } else if upper.starts_with("RS") {
                cleaned = cleaned[2..].to_string();
            }
            let upper_after = cleaned.to_ascii_uppercase();
            if upper_after.ends_with("INR") {
                let keep = cleaned.len().saturating_sub(3);
                cleaned.truncate(keep);
            }
            let upper_check = cleaned.to_ascii_uppercase();
            if cleaned.is_empty()
                || matches!(
                    upper_check.as_str(),
                    "--" | "-" | "NA" | "N/A" | "NULL" | "NONE"
                )
            {
                return None;
            }
            let parsed = cleaned.parse::<f64>().ok()?;
            if parsed.is_finite() {
                Some(parsed)
            } else {
                None
            }
        }
    }
}

/// Parse an optional integer from a JSON scalar (rounding finite float representations).
pub fn to_int_opt(value: Option<&Value>) -> Option<i64> {
    let val = value?;
    match val {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                return Some(i);
            }
            if let Some(u) = n.as_u64() {
                return i64::try_from(u).ok();
            }
            let f = n.as_f64()?;
            if !f.is_finite() {
                return None;
            }
            let rounded = f.round();
            // Note: `i64::MAX as f64` rounds up to `2^63` (not representable as i64),
            // so strict `<` is required to prevent silent saturation to `i64::MAX`.
            if rounded < (i64::MIN as f64) || rounded >= (i64::MAX as f64) {
                return None;
            }
            Some(rounded as i64)
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || matches!(trimmed, "--" | "-" | "NA" | "N/A" | "null" | "None")
            {
                return None;
            }
            let no_commas = trimmed.replace(',', "");
            if let Ok(i) = no_commas.parse::<i64>() {
                return Some(i);
            }
            let f = no_commas.parse::<f64>().ok()?;
            if !f.is_finite() {
                return None;
            }
            let rounded = f.round();
            if rounded < (i64::MIN as f64) || rounded >= (i64::MAX as f64) {
                return None;
            }
            Some(rounded as i64)
        }
    }
}

const IST_OFFSET_SECS: i32 = 5 * 3600 + 30 * 60;

fn ist_offset() -> FixedOffset {
    FixedOffset::east_opt(IST_OFFSET_SECS).expect("valid IST +05:30 offset")
}

/// Return `true` if an OCDS/procurement award status indicates a cancelled, unsuccessful,
/// rejected, or otherwise inactive award that must be excluded from financial exposure.
pub fn is_inactive_award_status(status: &str) -> bool {
    let low = status.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "cancel",
        "unsuccessful",
        "rejected-aoc",
        "rejected_aoc",
        "rejected-",
        "rejected_",
        "annul",
        "revok",
        "void",
        "withdraw",
        "retender",
        "re-tender",
    ];
    if PREFIXES.iter().any(|p| low.starts_with(p)) {
        return true;
    }
    matches!(
        low.as_str(),
        "cancelled"
            | "canceled"
            | "unsuccessful"
            | "rejected"
            | "revoked"
            | "void"
            | "voided"
            | "annulled"
            | "withdrawn"
            | "failed"
            | "aborted"
            | "dropped"
            | "retendered"
            | "re-tendered"
            | "superseded"
            | "terminated"
    )
}

/// Parse flexible ISO-8601 and Indian NIC/eProcure datetime strings into IST (+05:30) `NaiveDateTime`.
///
/// Timezone-aware RFC 3339 timestamps are converted to India Standard Time (`+05:30`) so they
/// align with naive Indian portal wall-clock datetimes and India's 1 April financial-year boundary.
pub fn parse_datetime_flex(value: &str) -> Option<NaiveDateTime> {
    let raw = value.trim();
    if raw.is_empty() || matches!(raw, "--" | "-" | "NA" | "N/A") {
        return None;
    }

    // 1. RFC 3339 / ISO-8601 with timezone (e.g. `2024-06-01T10:30:00Z` or `+05:30`)
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&ist_offset()).naive_local());
    }
    if let Some(prefix) = raw.strip_suffix('z') {
        let cand = format!("{prefix}+00:00");
        if let Ok(dt) = DateTime::parse_from_rfc3339(&cand) {
            return Some(dt.with_timezone(&ist_offset()).naive_local());
        }
    }

    // 2. ISO-8601 naive datetime variants (`T` separator)
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
    ] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(raw, fmt) {
            return Some(dt);
        }
    }

    // 3. Space-separated and Indian portal datetime formats
    const DT_FORMATS: &[&str] = &[
        "%d-%b-%Y %I:%M %p",
        "%d-%b-%Y %H:%M",
        "%d/%b/%Y %I:%M %p",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d %H:%M",
        "%Y-%d-%m %H:%M:%S",
        "%Y-%d-%m %H:%M",
        "%d-%m-%Y %H:%M:%S",
        "%d-%m-%Y %H:%M",
        "%d/%m/%Y %H:%M:%S",
    ];
    for fmt in DT_FORMATS {
        if let Ok(dt) = NaiveDateTime::parse_from_str(raw, fmt) {
            return Some(dt);
        }
    }

    // 4. Date-only formats
    const DATE_FORMATS: &[&str] = &[
        "%d-%b-%Y", "%d/%b/%Y", "%Y-%m-%d", "%Y/%m/%d", "%Y-%d-%m", "%d-%m-%Y", "%d/%m/%Y",
    ];
    for fmt in DATE_FORMATS {
        if let Ok(d) = NaiveDate::parse_from_str(raw, fmt) {
            return d.and_hms_opt(0, 0, 0);
        }
    }

    None
}

/// Compute whole days between `start_str` and `end_str`, returning `None` if either fails or `end < start`.
pub fn parse_iso_days(start_str: &str, end_str: &str) -> Option<i64> {
    let s = parse_datetime_flex(start_str)?;
    let e = parse_datetime_flex(end_str)?;
    if e < s {
        return None;
    }
    Some((e - s).num_days())
}

/// Infer Indian Financial Year (`"FY YYYY-YY"`, April-March) from a date string.
pub fn infer_fy_from_date(dt_val: &str, fallback: &str) -> String {
    let Some(dt) = parse_datetime_flex(dt_val) else {
        return fallback.to_string();
    };
    let fy_start = if dt.month() >= 4 {
        dt.year()
    } else {
        dt.year() - 1
    };
    let next_two = (fy_start + 1).rem_euclid(100);
    format!("FY {fy_start}-{next_two:02}")
}

/// Normalize an explicit fiscal year string or infer one from `fallback_date`.
pub fn normalize_fy(val: Option<&str>, fallback_date: &str) -> String {
    let text = val.unwrap_or("").trim();
    if !text.is_empty() {
        if FY_YEAR_RE.is_match(text) {
            if let Ok(y) = text.parse::<i32>() {
                return format!("FY {y}-{:02}", (y + 1).rem_euclid(100));
            }
        }
        if FY_SPAN_RE.is_match(text) {
            return format!("FY {text}");
        }
        return text.to_string();
    }
    infer_fy_from_date(fallback_date, "Unspecified")
}

/// Normalize procurement method codes without defaulting missing/unknown values to `"open"`.
pub(crate) fn normalize_procurement_method(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match trimmed.to_ascii_uppercase().as_str() {
        "LIB" | "LIMITED" => "limited".to_string(),
        "DC" | "DIR" | "CDS" | "SSS" | "DIRECT" => "direct".to_string(),
        _ => trimmed.to_string(),
    }
}

/// Return `true` when source provenance indicates an Indian portal/dataset or explicit INR opt-in.
fn is_indian_currency_provenance(
    source_ref: &str,
    explicit_row_jurisdiction: Option<&str>,
    package_jurisdiction: Option<&str>,
    assume_currency_inr_flag: bool,
) -> bool {
    if assume_currency_inr_flag {
        return true;
    }
    if let Some(jur) = explicit_row_jurisdiction
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let jl = jur.to_ascii_lowercase();
        return jl.starts_with("state:")
            || jl.starts_with("ut:")
            || matches!(jl.as_str(), "union of india" | "india" | "in");
    }
    if let Some(pjur) = package_jurisdiction
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let pl = pjur.to_ascii_lowercase();
        if pl.starts_with("state:")
            || pl.starts_with("ut:")
            || matches!(pl.as_str(), "india" | "in")
        {
            return true;
        }
    }
    let trimmed_ref = source_ref.trim();
    if trimmed_ref.is_empty() {
        return false;
    }
    if is_http_url(trimmed_ref) {
        if let Ok(u) = Url::parse(trimmed_ref) {
            let host = u
                .host_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .trim_end_matches('.')
                .to_string();
            let is_indian_tld = host == "in" || host.ends_with(".in");
            if host == "gov.in"
                || host.ends_with(".gov.in")
                || host == "nic.in"
                || host.ends_with(".nic.in")
                || host == "gem.gov.in"
                || host.ends_with(".gem.gov.in")
                || host == "open-contracting.in"
                || host.ends_with(".open-contracting.in")
                || (is_indian_tld
                    && (host.contains("eprocure")
                        || host.contains("etenders")
                        || host.contains("hptenders")
                        || host.contains("assamtenders")
                        || host.contains("tendersodisha")))
            {
                return true;
            }
        }
    }
    infer_ocds_jurisdiction(trimmed_ref, None) != "Union of India"
}

/// Normalize currency codes (`Rs.`, `Rupees`, `₹` -> `"INR"`).
pub fn normalize_currency(raw: Option<&Value>) -> String {
    let text = val_to_str(raw).to_ascii_uppercase();
    if text.is_empty() {
        return String::new();
    }
    if matches!(
        text.as_str(),
        "RS" | "RS." | "RUPEES" | "INDIAN RUPEES" | "₹"
    ) {
        return "INR".to_string();
    }
    text
}

/// Unwrap CivicDataLab 1-element list quirks into a JSON object reference.
pub fn unwrap_dict(value: Option<&Value>) -> Option<&Map<String, Value>> {
    let mut cur = value?;
    while let Value::Array(arr) = cur {
        cur = arr.first()?;
    }
    cur.as_object()
}

/// Normalize OCDS array fields that may be wrapped in an extra 1-element list or single object.
pub fn unwrap_list_of_dicts(value: Option<&Value>) -> Vec<&Map<String, Value>> {
    let Some(val) = value else {
        return Vec::new();
    };
    if let Value::Object(obj) = val {
        return vec![obj];
    }
    let mut cur = val;
    while let Value::Array(arr) = cur {
        if arr.len() == 1 && arr[0].is_array() {
            cur = &arr[0];
        } else {
            break;
        }
    }
    match cur {
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
        _ => Vec::new(),
    }
}

fn contains_alpha_word(haystack_lower: &str, token: &str) -> bool {
    let hay_bytes = haystack_lower.as_bytes();
    let tok_len = token.len();
    let mut offset = 0usize;
    while let Some(rel) = haystack_lower[offset..].find(token) {
        let start = offset + rel;
        let end = start + tok_len;
        let before_ok = start == 0 || !hay_bytes[start - 1].is_ascii_lowercase();
        let after_ok = end == hay_bytes.len() || !hay_bytes[end].is_ascii_lowercase();
        if before_ok && after_ok {
            return true;
        }
        offset = start + 1;
        if offset >= haystack_lower.len() {
            break;
        }
    }
    false
}

fn contains_segment_id(haystack_lower: &str, prefix: &str) -> bool {
    let hay_bytes = haystack_lower.as_bytes();
    let plen = prefix.len();
    let mut offset = 0usize;
    while let Some(rel) = haystack_lower[offset..].find(prefix) {
        let start = offset + rel;
        let end = start + plen;
        let after_ok = end == hay_bytes.len() || !hay_bytes[end].is_ascii_digit();
        if after_ok {
            return true;
        }
        offset = start + 1;
        if offset >= haystack_lower.len() {
            break;
        }
    }
    false
}

/// Infer Indian State / UT / Union jurisdiction from a URL, filename, or explicit jurisdiction tag.
pub fn infer_ocds_jurisdiction(source_ref: &str, explicit: Option<&str>) -> String {
    if let Some(exp) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return exp.to_string();
    }
    let lower = source_ref.to_ascii_lowercase();
    if lower.contains("assam") || contains_segment_id(&lower, "/publication/131") {
        return "State:Assam".to_string();
    }
    if lower.contains("himachal")
        || lower.contains("hp_health")
        || lower.contains("hp%20health")
        || lower.contains("hptenders")
        || contains_segment_id(&lower, "/publication/77")
    {
        return "State:Himachal Pradesh".to_string();
    }
    if lower.contains("odisha") || lower.contains("orissa") || lower.contains("tendersodisha") {
        return "State:Odisha".to_string();
    }
    if lower.contains("uttar pradesh")
        || lower.contains("flood-data-ecosystem-up")
        || lower.contains("all_up_tenders")
        || lower.contains("etender.up.nic.in")
    {
        return "State:Uttar Pradesh".to_string();
    }
    if lower.contains("andhra") || lower.contains("ap_child") {
        return "State:Andhra Pradesh".to_string();
    }
    if lower.contains("madhya pradesh")
        || lower.contains("mp-jjm")
        || lower.contains("mp_jjm")
        || lower.contains("mprrda")
        || lower.contains("bhopal")
    {
        return "State:Madhya Pradesh".to_string();
    }
    for &(token, label) in STATE_MARKERS {
        if contains_alpha_word(&lower, token) {
            return label.to_string();
        }
    }
    "Union of India".to_string()
}

fn opt_f64_to_value(v: Option<f64>) -> Value {
    v.and_then(Number::from_f64)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

fn opt_i64_to_value(v: Option<i64>) -> Value {
    v.map(|n| Value::Number(n.into())).unwrap_or(Value::Null)
}

fn first_non_empty<'a>(candidates: impl IntoIterator<Item = &'a str>) -> String {
    for c in candidates {
        let trimmed = c.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    String::new()
}

fn is_empty_value(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        _ => false,
    }
}

/// Return `true` if a JSON object resembles an OCDS release.
pub fn looks_like_ocds_release(obj: &Map<String, Value>) -> bool {
    let has_ocid = !val_to_str(obj.get("ocid")).is_empty();
    if !has_ocid {
        return false;
    }
    matches!(obj.get("tender"), Some(Value::Object(_) | Value::Array(_)))
        || matches!(obj.get("awards"), Some(Value::Array(_)))
        || matches!(obj.get("buyer"), Some(Value::Object(_) | Value::Array(_)))
}

/// Return `true` when column headers match CivicDataLab flat OCDS slash-header conventions.
pub fn is_ocds_flat_row(headers: &HashSet<String>) -> bool {
    const OCDS_MARKERS: &[&str] = &[
        "ocid",
        "buyer/name",
        "tender/id",
        "tender/value/amount",
        "tender/numberOfTenderers",
        "awards/0/value/amount",
    ];
    OCDS_MARKERS
        .iter()
        .filter(|&&m| headers.contains(m))
        .count()
        >= 2
}

struct ParsedAward {
    id: String,
    status: String,
    is_active: bool,
    date: String,
    value: Option<f64>,
    currency: String,
    value_inr: Option<f64>,
    suppliers: Vec<(String, String)>, // (id, name)
}

impl ParsedAward {
    fn to_value(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("id".into(), Value::String(self.id.clone()));
        if !self.status.is_empty() {
            obj.insert("status".into(), Value::String(self.status.clone()));
        }
        obj.insert("date".into(), Value::String(self.date.clone()));
        obj.insert("value".into(), opt_f64_to_value(self.value));
        obj.insert("currency".into(), Value::String(self.currency.clone()));
        obj.insert("value_inr".into(), opt_f64_to_value(self.value_inr));
        let sups: Vec<Value> = self
            .suppliers
            .iter()
            .map(|(sid, sname)| {
                let mut m = Map::new();
                m.insert("id".into(), Value::String(sid.clone()));
                m.insert("name".into(), Value::String(sname.clone()));
                Value::Object(m)
            })
            .collect();
        obj.insert("suppliers".into(), Value::Array(sups));
        Value::Object(obj)
    }
}

fn suppliers_to_value(all_suppliers: &[(String, String)]) -> Value {
    Value::Array(
        all_suppliers
            .iter()
            .map(|(sid, sname)| {
                let mut m = Map::new();
                m.insert("id".into(), Value::String(sid.clone()));
                m.insert("name".into(), Value::String(sname.clone()));
                Value::Object(m)
            })
            .collect(),
    )
}

/// Flatten an Open Contracting Data Standard (OCDS) release into a canonical procurement row.
pub fn flatten_ocds_release(
    release: &Map<String, Value>,
    package_meta: &Map<String, Value>,
    row_index: usize,
) -> Map<String, Value> {
    let empty_map = Map::new();
    let tender = unwrap_dict(release.get("tender")).unwrap_or(&empty_map);
    let buyer = unwrap_dict(release.get("buyer")).unwrap_or(&empty_map);
    let procuring_entity = unwrap_dict(tender.get("procuringEntity")).unwrap_or(&empty_map);

    let raw_awards = unwrap_list_of_dicts(release.get("awards"));
    let first_active_raw_award = raw_awards
        .iter()
        .copied()
        .find(|aw| !is_inactive_award_status(&val_to_str(aw.get("status"))))
        .unwrap_or(&empty_map);

    let release_source_url = val_to_str(release.get("source_url"));
    let pkg_source_url = val_to_str(package_meta.get("source_url"));
    let prov_ref_for_currency = first_non_empty([
        release_source_url.as_str(),
        pkg_source_url.as_str(),
        val_to_str(package_meta.get("source_ref")).as_str(),
    ]);
    let rel_jur_raw = val_to_str(release.get("jurisdiction"));
    let pkg_jur_raw = val_to_str(package_meta.get("jurisdiction"));
    let assume_flag = release.get("assume_currency_inr") == Some(&Value::Bool(true))
        || package_meta.get("assume_currency_inr") == Some(&Value::Bool(true));
    let assume_inr = is_indian_currency_provenance(
        &prov_ref_for_currency,
        (!rel_jur_raw.is_empty()).then_some(rel_jur_raw.as_str()),
        (!pkg_jur_raw.is_empty()).then_some(pkg_jur_raw.as_str()),
        assume_flag,
    );
    let mut currency_assumed_inr = false;

    let mut parsed_awards: Vec<ParsedAward> = Vec::new();
    let mut all_supplier_dicts: Vec<(String, String)> = Vec::new();
    let mut seen_supplier_keys: HashSet<(String, String)> = HashSet::new();
    let mut all_supplier_names: Vec<String> = Vec::new();
    let mut seen_supplier_names: HashSet<String> = HashSet::new();
    let mut inr_award_values: Vec<f64> = Vec::new();

    for aw in &raw_awards {
        let aw_status = val_to_str(aw.get("status"));
        let is_active = !is_inactive_award_status(&aw_status);
        if !is_active {
            continue;
        }
        let aw_id = val_to_str(aw.get("id"));
        let aw_val_obj = unwrap_dict(aw.get("value")).unwrap_or(&empty_map);
        let aw_cur_raw = normalize_currency(aw_val_obj.get("currency"));
        let aw_amt_opt = to_float_opt_strict(aw_val_obj.get("amount"));
        let aw_assumed_inr = aw_cur_raw.is_empty() && aw_amt_opt.is_some() && assume_inr;
        if aw_assumed_inr {
            currency_assumed_inr = true;
        }
        let aw_is_inr = aw_cur_raw == "INR" || (aw_cur_raw.is_empty() && assume_inr);
        let aw_effective_cur = if !aw_cur_raw.is_empty() {
            aw_cur_raw
        } else if aw_assumed_inr {
            "INR".to_string()
        } else {
            String::new()
        };
        let aw_val_inr = match aw_amt_opt {
            Some(v) if v > 0.0 && aw_is_inr => Some(v),
            _ => None,
        };
        if let Some(v) = aw_val_inr {
            inr_award_values.push(v);
        }
        let aw_cp = unwrap_dict(aw.get("contractPeriod")).unwrap_or(&empty_map);
        let aw_date = first_non_empty([
            val_to_str(aw.get("date")).as_str(),
            val_to_str(aw_cp.get("startDate")).as_str(),
        ]);

        let mut aw_suppliers: Vec<(String, String)> = Vec::new();
        for sup in unwrap_list_of_dicts(aw.get("suppliers")) {
            let sname = val_to_str(sup.get("name"));
            let sid = val_to_str(sup.get("id"));
            if sname.is_empty() && sid.is_empty() {
                continue;
            }
            aw_suppliers.push((sid.clone(), sname.clone()));
            let skey = (sid.to_ascii_lowercase(), sname.to_ascii_lowercase());
            if seen_supplier_keys.insert(skey) {
                all_supplier_dicts.push((sid.clone(), sname.clone()));
            }
            let display = if !sname.is_empty() { sname } else { sid };
            if seen_supplier_names.insert(display.to_ascii_lowercase()) {
                all_supplier_names.push(display);
            }
        }

        parsed_awards.push(ParsedAward {
            id: aw_id,
            status: aw_status,
            is_active,
            date: aw_date,
            value: aw_amt_opt,
            currency: aw_effective_cur,
            value_inr: aw_val_inr,
            suppliers: aw_suppliers,
        });
    }

    let first_award_parsed = parsed_awards.first();
    let first_supplier: Option<&(String, String)> = first_award_parsed
        .and_then(|a| a.suppliers.first())
        .or_else(|| all_supplier_dicts.first());
    let total_award_value_inr: Option<f64> = if inr_award_values.is_empty() {
        None
    } else {
        Some(inr_award_values.iter().sum())
    };

    let bids_obj = unwrap_dict(release.get("bids")).unwrap_or(&empty_map);
    let bids_details: &[Value] = {
        let mut cur = bids_obj.get("details");
        while let Some(Value::Array(arr)) = cur {
            if arr.len() == 1 && arr[0].is_array() {
                cur = Some(&arr[0]);
            } else {
                break;
            }
        }
        match cur {
            Some(Value::Array(arr)) => arr.as_slice(),
            _ => &[],
        }
    };

    let period = unwrap_dict(tender.get("tenderPeriod")).unwrap_or(&empty_map);
    let tender_published_date = val_to_str(tender.get("datePublished"));
    let start_date = first_non_empty([
        val_to_str(period.get("startDate")).as_str(),
        tender_published_date.as_str(),
    ]);
    let end_date = val_to_str(period.get("endDate"));
    let bid_opening_obj = unwrap_dict(tender.get("bidOpening")).unwrap_or(&empty_map);
    let bid_opening_date = first_non_empty([
        val_to_str(bid_opening_obj.get("date")).as_str(),
        val_to_str(tender.get("bidOpeningDate")).as_str(),
    ]);
    let release_date = val_to_str(release.get("date"));

    let inverted_window = match (
        parse_datetime_flex(&start_date),
        parse_datetime_flex(&end_date),
    ) {
        (Some(s), Some(e)) => e < s,
        _ => false,
    };
    let mut bid_window_days = parse_iso_days(&start_date, &end_date);
    if bid_window_days.is_none() && !inverted_window {
        bid_window_days = to_int_opt(period.get("durationInDays")).filter(|&d| d >= 0);
    }

    let mut bid_count = to_int_opt(tender.get("numberOfTenderers")).filter(|&n| n >= 0);
    if (bid_count.is_none() || bid_count == Some(0)) && !bids_details.is_empty() {
        bid_count = Some(bids_details.len() as i64);
    }

    let tender_val_obj = unwrap_dict(tender.get("value")).unwrap_or(&empty_map);
    let tender_amount_opt = to_float_opt_strict(tender_val_obj.get("amount"));
    let est_cur_raw = normalize_currency(tender_val_obj.get("currency"));
    let est_assumed_inr = est_cur_raw.is_empty() && tender_amount_opt.is_some() && assume_inr;
    if est_assumed_inr {
        currency_assumed_inr = true;
    }
    let est_is_inr = est_cur_raw == "INR" || (est_cur_raw.is_empty() && assume_inr);
    let estimate_currency = if !est_cur_raw.is_empty() {
        est_cur_raw
    } else if est_assumed_inr {
        "INR".to_string()
    } else {
        String::new()
    };
    let tender_estimate_original = tender_amount_opt;
    let tender_value_inr = if est_is_inr { tender_amount_opt } else { None };

    let award_currency = first_award_parsed
        .map(|a| a.currency.clone())
        .unwrap_or_default();
    let award_value_original = first_award_parsed
        .and_then(|a| a.value)
        .filter(|&v| v > 0.0);
    let award_amount_inr = first_award_parsed.and_then(|a| a.value_inr);
    let has_award = parsed_awards.iter().any(|a| {
        a.is_active
            && (a.value.is_some_and(|v| v > 0.0)
                || !a.suppliers.is_empty()
                || !a.date.trim().is_empty()
                || !a.id.trim().is_empty())
    });
    let currency = if !award_currency.is_empty() {
        award_currency.clone()
    } else {
        estimate_currency.clone()
    };

    let mut item_category = String::new();
    if let Some(Value::Array(items)) = tender.get("items") {
        if let Some(first_item) = items.first().and_then(|v| unwrap_dict(Some(v))) {
            let item_cls = unwrap_dict(first_item.get("classification")).unwrap_or(&empty_map);
            item_category = first_non_empty([
                val_to_str(item_cls.get("description")).as_str(),
                val_to_str(first_item.get("description")).as_str(),
            ]);
        }
    }
    if item_category.is_empty() {
        let tender_cls = unwrap_dict(tender.get("classification")).unwrap_or(&empty_map);
        item_category = first_non_empty([
            val_to_str(tender_cls.get("description")).as_str(),
            val_to_str(tender.get("mainProcurementCategory")).as_str(),
            "Public Procurement",
        ]);
    }

    let source_url = [release_source_url, pkg_source_url]
        .into_iter()
        .find(|s| is_http_url(s))
        .unwrap_or_default();
    let explicit_jurisdiction = first_non_empty([rel_jur_raw.as_str(), pkg_jur_raw.as_str()]);
    let jurisdiction = infer_ocds_jurisdiction(
        if source_url.is_empty() {
            prov_ref_for_currency.as_str()
        } else {
            source_url.as_str()
        },
        (!explicit_jurisdiction.is_empty()).then_some(explicit_jurisdiction.as_str()),
    );

    // Strictly genuine award/contract dates ONLY; never map release.date or datePublished into award_date.
    let award_date = first_award_parsed
        .map(|a| a.date.clone())
        .filter(|d| !d.is_empty())
        .or_else(|| {
            parsed_awards
                .iter()
                .find(|a| !a.date.is_empty())
                .map(|a| a.date.clone())
        })
        .unwrap_or_default();

    let explicit_fy = first_non_empty([
        val_to_str(release.get("fiscal_year")).as_str(),
        val_to_str(package_meta.get("fiscal_year")).as_str(),
    ]);
    let fy_fallback_date = first_non_empty([
        award_date.as_str(),
        tender_published_date.as_str(),
        start_date.as_str(),
        bid_opening_date.as_str(),
    ]);
    let fiscal_year = normalize_fy(
        (!explicit_fy.is_empty()).then_some(explicit_fy.as_str()),
        &fy_fallback_date,
    );

    let amount_type = if award_amount_inr.is_some() || total_award_value_inr.is_some() {
        "award_value"
    } else if tender_value_inr.is_some_and(|v| v > 0.0) {
        "tender_estimate"
    } else {
        "unrecorded"
    };

    let raw_explicit_qual = tender
        .get("numberOfQualifiedTenderers")
        .filter(|v| !is_empty_value(Some(v)))
        .or_else(|| {
            tender
                .get("qualifiedTenderers")
                .filter(|v| !is_empty_value(Some(v)))
        });
    let mut qualified_bid_count = to_int_opt(raw_explicit_qual).filter(|&n| n >= 0);

    if qualified_bid_count.is_none() && !bids_details.is_empty() {
        let accounts_for_all = match bid_count {
            None => true,
            Some(bc) => (bids_details.len() as i64) >= bc,
        };
        if accounts_for_all {
            let mut all_have_known_status = true;
            let mut tech_passed: i64 = 0;
            for b in bids_details {
                let Some(bmap) = b.as_object() else {
                    all_have_known_status = false;
                    break;
                };
                let bstatus = first_non_empty([
                    val_to_str(bmap.get("status")).as_str(),
                    val_to_str(bmap.get("bidStatus")).as_str(),
                    val_to_str(bmap.get("tendererStatus")).as_str(),
                ])
                .to_ascii_lowercase();
                if bstatus.is_empty() {
                    all_have_known_status = false;
                    break;
                }
                if is_disqualified_bid_status(&bstatus) {
                    continue;
                }
                if is_qualified_bid_status(&bstatus) {
                    tech_passed += 1;
                    continue;
                }
                all_have_known_status = false;
                break;
            }
            if all_have_known_status {
                qualified_bid_count = Some(tech_passed);
            }
        }
    }

    let procurement_method_details = val_to_str(tender.get("procurementMethodDetails"));
    let exemption_reason = first_non_empty([
        val_to_str(tender.get("procurementMethodRationale")).as_str(),
        val_to_str(first_active_raw_award.get("rationale")).as_str(),
    ]);

    let first_winner_name = first_supplier
        .map(|(_, name)| name.clone())
        .unwrap_or_default();
    let first_vendor_id = first_supplier.map(|(id, _)| id.clone()).unwrap_or_default();
    let ocid = val_to_str(release.get("ocid"));
    let tender_id = first_non_empty([
        val_to_str(tender.get("id")).as_str(),
        ocid.as_str(),
        val_to_str(release.get("id")).as_str(),
    ]);
    let buyer_name = first_non_empty([
        val_to_str(buyer.get("name")).as_str(),
        val_to_str(procuring_entity.get("name")).as_str(),
    ]);
    let buyer_id = first_non_empty([
        val_to_str(buyer.get("id")).as_str(),
        val_to_str(procuring_entity.get("id")).as_str(),
    ]);
    let procurement_method =
        normalize_procurement_method(&val_to_str(tender.get("procurementMethod")));

    let mut out = Map::new();
    out.insert("ocid".into(), Value::String(ocid));
    out.insert("tender_id".into(), Value::String(tender_id));
    out.insert(
        "tender_title".into(),
        Value::String(val_to_str(tender.get("title"))),
    );
    out.insert("buyer_name".into(), Value::String(buyer_name));
    out.insert("buyer_id".into(), Value::String(buyer_id));
    out.insert(
        "procurement_method".into(),
        Value::String(procurement_method),
    );
    out.insert(
        "procurement_method_details".into(),
        Value::String(procurement_method_details),
    );
    out.insert("exemption_reason".into(), Value::String(exemption_reason));
    out.insert("bid_count".into(), opt_i64_to_value(bid_count));
    out.insert(
        "qualified_bid_count".into(),
        opt_i64_to_value(qualified_bid_count),
    );
    out.insert("release_date".into(), Value::String(release_date));
    out.insert(
        "tender_published_date".into(),
        Value::String(tender_published_date),
    );
    out.insert("tender_start_date".into(), Value::String(start_date));
    out.insert("tender_end_date".into(), Value::String(end_date));
    out.insert("bid_opening_date".into(), Value::String(bid_opening_date));
    out.insert("bid_window_days".into(), opt_i64_to_value(bid_window_days));
    out.insert(
        "award_id".into(),
        Value::String(first_award_parsed.map(|a| a.id.clone()).unwrap_or_default()),
    );
    out.insert("award_date".into(), Value::String(award_date));
    out.insert("has_award".into(), Value::Bool(has_award));
    out.insert("currency".into(), Value::String(currency));
    out.insert("estimate_currency".into(), Value::String(estimate_currency));
    out.insert("award_currency".into(), Value::String(award_currency));
    out.insert(
        "currency_assumed_inr".into(),
        Value::Bool(currency_assumed_inr),
    );
    out.insert(
        "tender_estimate_inr".into(),
        opt_f64_to_value(tender_value_inr),
    );
    out.insert(
        "tender_value_inr".into(),
        opt_f64_to_value(tender_value_inr),
    );
    out.insert(
        "tender_estimate_original".into(),
        opt_f64_to_value(tender_estimate_original),
    );
    out.insert("award_value_inr".into(), opt_f64_to_value(award_amount_inr));
    out.insert(
        "award_amount_inr".into(),
        opt_f64_to_value(award_amount_inr),
    );
    out.insert(
        "award_value_original".into(),
        opt_f64_to_value(award_value_original),
    );
    out.insert(
        "total_award_value_inr".into(),
        opt_f64_to_value(total_award_value_inr),
    );
    out.insert(
        "awards".into(),
        Value::Array(parsed_awards.iter().map(ParsedAward::to_value).collect()),
    );
    out.insert(
        "award_count".into(),
        Value::Number((parsed_awards.len() as u64).into()),
    );
    out.insert("suppliers".into(), suppliers_to_value(&all_supplier_dicts));
    out.insert(
        "all_suppliers".into(),
        Value::Array(all_supplier_names.into_iter().map(Value::String).collect()),
    );
    out.insert("amount_type".into(), Value::String(amount_type.to_string()));
    out.insert(
        "vendor_name".into(),
        Value::String(first_winner_name.clone()),
    );
    out.insert("winner_name".into(), Value::String(first_winner_name));
    out.insert("vendor_id".into(), Value::String(first_vendor_id));
    out.insert("item_category".into(), Value::String(item_category));
    out.insert("jurisdiction".into(), Value::String(jurisdiction));
    out.insert("fiscal_year".into(), Value::String(fiscal_year));
    if !source_url.is_empty() {
        out.insert("source_url".into(), Value::String(source_url));
    }
    out.insert(
        "source_row_index".into(),
        Value::Number((row_index as u64).into()),
    );
    out
}

fn is_disqualified_bid_status(bstatus: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "rejected-technical",
        "rejected_technical",
        "not admitted",
        "not-admitted",
        "not_admitted",
        "rejected-prequal",
        "rejected-eligib",
    ];
    if PREFIXES.iter().any(|p| bstatus.starts_with(p)) {
        return true;
    }
    matches!(
        bstatus,
        "disqualified"
            | "invalid"
            | "withdrawn"
            | "rejected"
            | "unqualified"
            | "non-responsive"
            | "non_responsive"
    )
}

fn is_qualified_bid_status(bstatus: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "accepted",
        "rejected-aoc",
        "rejected_aoc",
        "rejected-finance",
        "rejected_finance",
        "rejected-financial",
    ];
    if PREFIXES.iter().any(|p| bstatus.starts_with(p)) {
        return true;
    }
    matches!(bstatus, "valid" | "qualified" | "responsive")
}

fn extract_bid_opening_date_from_row(row: &Map<String, Value>) -> String {
    const KEYS: &[&str] = &[
        "bid_opening_date",
        "tender/bidOpening/date",
        "tender/bidopening/date",
        "bidOpening/date",
        "tender/milestones/0/dueDate",
        "tender/tenderPeriod/bidOpeningDate",
    ];
    for key in KEYS {
        let s = val_to_str(row.get(*key));
        if !s.is_empty() {
            return s;
        }
    }
    for (k, v) in row {
        if k.to_ascii_lowercase().replace('_', "").contains("bidopen") {
            let s = val_to_str(Some(v));
            if !s.is_empty() {
                return s;
            }
        }
    }
    String::new()
}

/// Normalize CivicDataLab flat OCDS CSV/XLSX slash-headers into canonical engine keys.
pub fn normalize_ocds_flat_row(
    row: &Map<String, Value>,
    source_ref: &str,
    row_index: usize,
) -> Map<String, Value> {
    let mut out = row.clone();

    let ocid = val_to_str(row.get("ocid"));
    let tender_id = first_non_empty([
        val_to_str(row.get("tender/id")).as_str(),
        ocid.as_str(),
        val_to_str(row.get("id")).as_str(),
    ]);
    let buyer_name = first_non_empty([
        val_to_str(row.get("buyer/name")).as_str(),
        val_to_str(row.get("tender/procuringEntity/name")).as_str(),
        val_to_str(row.get("parties/0/contactPoint/name")).as_str(),
    ]);
    let buyer_id = first_non_empty([
        val_to_str(row.get("buyer/id")).as_str(),
        val_to_str(row.get("tender/procuringEntity/id")).as_str(),
    ]);

    let row_jur = val_to_str(row.get("jurisdiction"));
    let row_source_url = val_to_str(row.get("source_url"));
    let currency_prov_ref = if is_http_url(source_ref) {
        source_ref
    } else if is_http_url(&row_source_url) {
        row_source_url.as_str()
    } else {
        source_ref
    };
    let inferred_jurisdiction = infer_ocds_jurisdiction(currency_prov_ref, None);
    let assume_flag = row.get("assume_currency_inr") == Some(&Value::Bool(true));
    let assume_inr = is_indian_currency_provenance(
        currency_prov_ref,
        (!row_jur.is_empty()).then_some(row_jur.as_str()),
        None,
        assume_flag,
    );
    let mut currency_assumed_inr = false;

    let tender_val_opt = to_float_opt_strict(row.get("tender/value/amount"));
    let est_cur_raw = normalize_currency(
        row.get("tender/value/currency")
            .filter(|v| !is_empty_value(Some(v)))
            .or_else(|| {
                row.get("estimate_currency")
                    .filter(|v| !is_empty_value(Some(v)))
            })
            .or_else(|| row.get("currency").filter(|v| !is_empty_value(Some(v)))),
    );
    let est_assumed_inr = est_cur_raw.is_empty() && tender_val_opt.is_some() && assume_inr;
    if est_assumed_inr {
        currency_assumed_inr = true;
    }
    let est_is_inr = est_cur_raw == "INR" || (est_cur_raw.is_empty() && assume_inr);
    let estimate_currency = if !est_cur_raw.is_empty() {
        est_cur_raw
    } else if est_assumed_inr {
        "INR".to_string()
    } else {
        String::new()
    };
    let tender_estimate_original = tender_val_opt;
    let tender_value_inr = if est_is_inr { tender_val_opt } else { None };

    // Collect all flat award indices awards/<N>/... and suppliers awards/<N>/suppliers/<M>/...
    let mut award_indices: BTreeSet<usize> = BTreeSet::new();
    let mut suppliers_by_award: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (k, v) in row {
        if is_empty_value(Some(v)) {
            continue;
        }
        if let Some(caps) = FLAT_SUPPLIER_IDX_RE.captures(k) {
            if let (Ok(aidx), Ok(sidx)) = (caps[1].parse::<usize>(), caps[2].parse::<usize>()) {
                award_indices.insert(aidx);
                suppliers_by_award.entry(aidx).or_default().insert(sidx);
            }
            continue;
        }
        if let Some(caps) = FLAT_AWARD_IDX_RE.captures(k) {
            if let Ok(aidx) = caps[1].parse::<usize>() {
                award_indices.insert(aidx);
            }
        }
    }

    let mut parsed_awards: Vec<ParsedAward> = Vec::new();
    let mut all_supplier_dicts: Vec<(String, String)> = Vec::new();
    let mut seen_supplier_keys: HashSet<(String, String)> = HashSet::new();
    let mut all_supplier_names: Vec<String> = Vec::new();
    let mut seen_supplier_names: HashSet<String> = HashSet::new();
    let mut inr_award_values: Vec<f64> = Vec::new();
    let mut excluded_inactive_awards: usize = 0;
    let mut award0_inactive = false;

    for aidx in award_indices {
        let prefix = format!("awards/{aidx}");
        let aw_status = first_non_empty([
            val_to_str(row.get(&format!("{prefix}/status"))).as_str(),
            if aidx == 0 {
                first_non_empty([
                    val_to_str(row.get("award_status")).as_str(),
                    val_to_str(row.get("award/status")).as_str(),
                ])
            } else {
                String::new()
            }
            .as_str(),
        ]);
        let aw_is_active = !is_inactive_award_status(&aw_status);
        if !aw_is_active {
            excluded_inactive_awards += 1;
            if aidx == 0 {
                award0_inactive = true;
            }
            continue;
        }
        let aw_id = val_to_str(row.get(&format!("{prefix}/id")));
        let aw_amt_opt = to_float_opt_strict(row.get(&format!("{prefix}/value/amount")));
        let aw_cur_raw = normalize_currency(
            row.get(&format!("{prefix}/value/currency"))
                .filter(|v| !is_empty_value(Some(v)))
                .or_else(|| {
                    row.get("award_currency")
                        .filter(|v| !is_empty_value(Some(v)))
                })
                .or_else(|| row.get("currency").filter(|v| !is_empty_value(Some(v)))),
        );
        let aw_assumed_inr = aw_cur_raw.is_empty() && aw_amt_opt.is_some() && assume_inr;
        if aw_assumed_inr {
            currency_assumed_inr = true;
        }
        let aw_is_inr = aw_cur_raw == "INR" || (aw_cur_raw.is_empty() && assume_inr);
        let aw_effective_cur = if !aw_cur_raw.is_empty() {
            aw_cur_raw
        } else if aw_assumed_inr {
            "INR".to_string()
        } else {
            String::new()
        };
        let aw_val_inr = match aw_amt_opt {
            Some(v) if v > 0.0 && aw_is_inr => Some(v),
            _ => None,
        };
        if let Some(v) = aw_val_inr {
            inr_award_values.push(v);
        }
        let aw_date_item = first_non_empty([
            val_to_str(row.get(&format!("{prefix}/date"))).as_str(),
            val_to_str(row.get(&format!("{prefix}/contractPeriod/startDate"))).as_str(),
            if aidx == 0 {
                val_to_str(row.get("award/date"))
            } else {
                String::new()
            }
            .as_str(),
        ]);

        let mut aw_suppliers: Vec<(String, String)> = Vec::new();
        if let Some(sindices) = suppliers_by_award.get(&aidx) {
            for &sidx in sindices {
                let sname = val_to_str(row.get(&format!("{prefix}/suppliers/{sidx}/name")));
                let sid = val_to_str(row.get(&format!("{prefix}/suppliers/{sidx}/id")));
                if sname.is_empty() && sid.is_empty() {
                    continue;
                }
                aw_suppliers.push((sid.clone(), sname.clone()));
                let skey = (sid.to_ascii_lowercase(), sname.to_ascii_lowercase());
                if seen_supplier_keys.insert(skey) {
                    all_supplier_dicts.push((sid.clone(), sname.clone()));
                }
                let display = if !sname.is_empty() { sname } else { sid };
                if seen_supplier_names.insert(display.to_ascii_lowercase()) {
                    all_supplier_names.push(display);
                }
            }
        }

        if !aw_id.is_empty()
            || aw_amt_opt.is_some()
            || !aw_suppliers.is_empty()
            || !aw_date_item.is_empty()
        {
            parsed_awards.push(ParsedAward {
                id: aw_id,
                status: aw_status,
                is_active: aw_is_active,
                date: aw_date_item,
                value: aw_amt_opt,
                currency: aw_effective_cur,
                value_inr: aw_val_inr,
                suppliers: aw_suppliers,
            });
        }
    }

    let first_award_parsed = parsed_awards.first();
    let award_currency = first_award_parsed
        .map(|a| a.currency.clone())
        .unwrap_or_default();
    let award_value_original = first_award_parsed
        .and_then(|a| a.value)
        .filter(|&v| v > 0.0);
    let award_amount_inr = first_award_parsed.and_then(|a| a.value_inr);
    let total_award_value_inr: Option<f64> = if inr_award_values.is_empty() {
        None
    } else {
        Some(inr_award_values.iter().sum())
    };
    let has_award = parsed_awards.iter().any(|a| {
        a.is_active
            && (a.value.is_some_and(|v| v > 0.0)
                || !a.suppliers.is_empty()
                || !a.date.trim().is_empty()
                || !a.id.trim().is_empty())
    });
    let currency = if !award_currency.is_empty() {
        award_currency.clone()
    } else {
        estimate_currency.clone()
    };

    let release_date = first_non_empty([
        val_to_str(row.get("date")).as_str(),
        val_to_str(row.get("release/date")).as_str(),
    ]);
    let tender_published_date = val_to_str(row.get("tender/datePublished"));
    let start_date = first_non_empty([
        val_to_str(row.get("tender/tenderPeriod/startDate")).as_str(),
        tender_published_date.as_str(),
    ]);
    let end_date = val_to_str(row.get("tender/tenderPeriod/endDate"));
    let bid_opening_date = extract_bid_opening_date_from_row(row);

    let inverted_window = match (
        parse_datetime_flex(&start_date),
        parse_datetime_flex(&end_date),
    ) {
        (Some(s), Some(e)) => e < s,
        _ => false,
    };
    let mut bid_window_days = parse_iso_days(&start_date, &end_date);
    if bid_window_days.is_none() && !inverted_window {
        bid_window_days =
            to_int_opt(row.get("tender/tenderPeriod/durationInDays")).filter(|&d| d >= 0);
    }

    let bid_count = to_int_opt(row.get("tender/numberOfTenderers")).filter(|&n| n >= 0);

    let cls_desc = first_non_empty([
        val_to_str(row.get("tenderclassification/description")).as_str(),
        val_to_str(row.get("tender/classification/description")).as_str(),
    ]);
    let item_category = if cls_desc.is_empty() || cls_desc.chars().count() > 80 {
        let trunc: String = cls_desc.chars().take(80).collect();
        first_non_empty([
            val_to_str(row.get("tender/items/0/classification/description")).as_str(),
            val_to_str(row.get("tender/items/0/description")).as_str(),
            val_to_str(row.get("tender/mainProcurementCategory")).as_str(),
            trunc.as_str(),
            "Public Procurement",
        ])
    } else {
        cls_desc
    };

    let first_sup = first_award_parsed
        .and_then(|a| a.suppliers.first())
        .or_else(|| all_supplier_dicts.first());
    let vendor_name = if award0_inactive {
        first_sup.map(|(_, n)| n.clone()).unwrap_or_default()
    } else {
        first_non_empty([
            first_sup.map(|(_, n)| n.as_str()).unwrap_or(""),
            val_to_str(row.get("awards/0/suppliers/0/name")).as_str(),
        ])
    };
    let vendor_id = if award0_inactive {
        first_sup.map(|(i, _)| i.clone()).unwrap_or_default()
    } else {
        first_non_empty([
            first_sup.map(|(i, _)| i.as_str()).unwrap_or(""),
            val_to_str(row.get("awards/0/suppliers/0/id")).as_str(),
        ])
    };
    let award_id = if award0_inactive {
        first_award_parsed.map(|a| a.id.clone()).unwrap_or_default()
    } else {
        first_non_empty([
            first_award_parsed.map(|a| a.id.as_str()).unwrap_or(""),
            val_to_str(row.get("awards/0/id")).as_str(),
        ])
    };
    let award_date = if award0_inactive {
        first_award_parsed
            .map(|a| a.date.clone())
            .unwrap_or_default()
    } else {
        first_non_empty([
            first_award_parsed.map(|a| a.date.as_str()).unwrap_or(""),
            val_to_str(row.get("award/date")).as_str(),
            val_to_str(row.get("awards/0/date")).as_str(),
            val_to_str(row.get("awards/0/contractPeriod/startDate")).as_str(),
        ])
    };
    let source_url = if is_http_url(source_ref) {
        source_ref.to_string()
    } else if is_http_url(&row_source_url) {
        row_source_url
    } else {
        String::new()
    };

    let set_if_empty = |map: &mut Map<String, Value>, key: &str, val: String| {
        if is_empty_value(map.get(key)) {
            map.insert(key.into(), Value::String(val));
        }
    };

    out.entry("ocid".to_string())
        .or_insert_with(|| Value::String(ocid));
    set_if_empty(&mut out, "tender_id", tender_id);
    set_if_empty(
        &mut out,
        "tender_title",
        val_to_str(row.get("tender/title")),
    );
    set_if_empty(&mut out, "buyer_name", buyer_name);
    set_if_empty(&mut out, "buyer_id", buyer_id);
    set_if_empty(
        &mut out,
        "procurement_method",
        normalize_procurement_method(&val_to_str(row.get("tender/procurementMethod"))),
    );
    set_if_empty(
        &mut out,
        "procurement_method_details",
        val_to_str(row.get("tender/procurementMethodDetails")),
    );
    set_if_empty(
        &mut out,
        "exemption_reason",
        val_to_str(row.get("tender/procurementMethodRationale")),
    );
    if !award0_inactive {
        set_if_empty(
            &mut out,
            "exemption_reason",
            val_to_str(row.get("awards/0/rationale")),
        );
    }
    if is_empty_value(out.get("bid_count"))
        || to_int_opt(out.get("bid_count")).is_some_and(|n| n < 0)
    {
        out.insert("bid_count".into(), opt_i64_to_value(bid_count));
    }
    if is_empty_value(out.get("qualified_bid_count"))
        || to_int_opt(out.get("qualified_bid_count")).is_some_and(|n| n < 0)
    {
        let raw_q = row
            .get("tender/numberOfQualifiedTenderers")
            .filter(|v| !is_empty_value(Some(v)))
            .or_else(|| {
                row.get("qualified_bid_count")
                    .filter(|v| !is_empty_value(Some(v)))
            });
        out.insert(
            "qualified_bid_count".into(),
            opt_i64_to_value(to_int_opt(raw_q).filter(|&n| n >= 0)),
        );
    }
    set_if_empty(&mut out, "release_date", release_date);
    set_if_empty(
        &mut out,
        "tender_published_date",
        tender_published_date.clone(),
    );
    set_if_empty(&mut out, "tender_start_date", start_date.clone());
    set_if_empty(&mut out, "tender_end_date", end_date);
    set_if_empty(&mut out, "bid_opening_date", bid_opening_date.clone());
    if is_empty_value(out.get("bid_window_days"))
        || to_int_opt(out.get("bid_window_days")).is_some_and(|n| n < 0)
    {
        out.insert("bid_window_days".into(), opt_i64_to_value(bid_window_days));
    }
    if excluded_inactive_awards > 0 {
        out.insert("award_id".into(), Value::String(award_id));
        out.insert("award_date".into(), Value::String(award_date.clone()));
    } else {
        set_if_empty(&mut out, "award_id", award_id);
        set_if_empty(&mut out, "award_date", award_date.clone());
    }
    out.insert("has_award".into(), Value::Bool(has_award));
    out.insert("currency".into(), Value::String(currency));
    out.insert("estimate_currency".into(), Value::String(estimate_currency));
    out.insert("award_currency".into(), Value::String(award_currency));
    out.insert(
        "currency_assumed_inr".into(),
        Value::Bool(currency_assumed_inr),
    );
    out.insert(
        "tender_estimate_inr".into(),
        opt_f64_to_value(tender_value_inr),
    );
    out.insert(
        "tender_value_inr".into(),
        opt_f64_to_value(tender_value_inr),
    );
    out.insert(
        "tender_estimate_original".into(),
        opt_f64_to_value(tender_estimate_original),
    );
    out.insert(
        "award_amount_inr".into(),
        opt_f64_to_value(award_amount_inr),
    );
    out.insert("award_value_inr".into(), opt_f64_to_value(award_amount_inr));
    out.insert(
        "award_value_original".into(),
        opt_f64_to_value(award_value_original),
    );
    out.insert(
        "total_award_value_inr".into(),
        opt_f64_to_value(total_award_value_inr),
    );
    out.insert(
        "awards".into(),
        Value::Array(parsed_awards.iter().map(ParsedAward::to_value).collect()),
    );
    out.insert(
        "award_count".into(),
        Value::Number((parsed_awards.len() as u64).into()),
    );
    out.insert("suppliers".into(), suppliers_to_value(&all_supplier_dicts));
    out.insert(
        "all_suppliers".into(),
        Value::Array(all_supplier_names.into_iter().map(Value::String).collect()),
    );
    let amount_type = if award_amount_inr.is_some() || total_award_value_inr.is_some() {
        "award_value"
    } else if tender_value_inr.is_some_and(|v| v > 0.0) {
        "tender_estimate"
    } else {
        "unrecorded"
    };
    out.insert("amount_type".into(), Value::String(amount_type.to_string()));
    if excluded_inactive_awards > 0 {
        out.insert("vendor_name".into(), Value::String(vendor_name.clone()));
        out.insert("winner_name".into(), Value::String(vendor_name));
        out.insert("vendor_id".into(), Value::String(vendor_id));
    } else {
        set_if_empty(&mut out, "vendor_name", vendor_name);
        let effective_vendor = val_to_str(out.get("vendor_name"));
        set_if_empty(&mut out, "winner_name", effective_vendor);
        set_if_empty(&mut out, "vendor_id", vendor_id);
    }
    set_if_empty(&mut out, "item_category", item_category);
    set_if_empty(&mut out, "jurisdiction", inferred_jurisdiction);
    let explicit_fy = val_to_str(row.get("fiscal_year"));
    let fy_fallback = first_non_empty([
        award_date.as_str(),
        tender_published_date.as_str(),
        start_date.as_str(),
        bid_opening_date.as_str(),
    ]);
    out.insert(
        "fiscal_year".into(),
        Value::String(normalize_fy(
            (!explicit_fy.is_empty()).then_some(explicit_fy.as_str()),
            &fy_fallback,
        )),
    );
    if !source_url.is_empty() {
        set_if_empty(&mut out, "source_url", source_url);
    }
    out.insert(
        "source_row_index".into(),
        Value::Number((row_index as u64).into()),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn as_map(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => panic!("expected object"),
        }
    }

    #[test]
    fn qualified_bid_count_requires_complete_bidder_statuses() {
        let empty = Map::new();

        // 2 bidders, one missing status -> null (never 1!)
        let rel_partial = as_map(json!({
            "ocid": "ocds-r3-003-a",
            "tender": {"id": "T1", "numberOfTenderers": 2},
            "bids": {"details": [{"id": "B1", "status": "valid"}, {"id": "B2"}]}
        }));
        let row_partial = flatten_ocds_release(&rel_partial, &empty, 1);
        assert_eq!(row_partial.get("bid_count"), Some(&json!(2)));
        assert_eq!(row_partial.get("qualified_bid_count"), Some(&Value::Null));

        // Incomplete bids.details (numberOfTenderers=3, only 1 detail) -> null!
        let rel_incomplete = as_map(json!({
            "ocid": "ocds-r3-003-b",
            "tender": {"id": "T2", "numberOfTenderers": 3},
            "bids": {"details": [{"id": "B1", "status": "valid"}]}
        }));
        assert_eq!(
            flatten_ocds_release(&rel_incomplete, &empty, 1).get("qualified_bid_count"),
            Some(&Value::Null)
        );

        // Unrecognized status -> null!
        let rel_unknown = as_map(json!({
            "ocid": "ocds-r3-003-u",
            "tender": {"id": "T2b", "numberOfTenderers": 2},
            "bids": {"details": [{"id": "B1", "status": "valid"}, {"id": "B2", "status": "pending-mystery"}]}
        }));
        assert_eq!(
            flatten_ocds_release(&rel_unknown, &empty, 1).get("qualified_bid_count"),
            Some(&Value::Null)
        );

        // Every recorded bidder has a recognized status -> accurately derived!
        let rel_complete = as_map(json!({
            "ocid": "ocds-r3-003-c",
            "tender": {"id": "T3", "numberOfTenderers": 2},
            "bids": {
                "details": [
                    {"id": "B1", "status": "valid"},
                    {"id": "B2", "status": "Rejected-Technical"}
                ]
            }
        }));
        assert_eq!(
            flatten_ocds_release(&rel_complete, &empty, 1).get("qualified_bid_count"),
            Some(&json!(1))
        );

        // Explicit authoritative numberOfQualifiedTenderers = 0 preserved!
        let rel_zero = as_map(json!({
            "ocid": "ocds-r3-003-d",
            "tender": {"id": "T4", "numberOfTenderers": 2, "numberOfQualifiedTenderers": 0}
        }));
        assert_eq!(
            flatten_ocds_release(&rel_zero, &empty, 1).get("qualified_bid_count"),
            Some(&json!(0))
        );
    }

    #[test]
    fn multi_award_multi_supplier_preserved_as_one_record() {
        let rel = as_map(json!({
            "ocid": "ocds-multi-1",
            "tender": {"id": "TM-1", "title": "District Road Works", "value": {"amount": 500000, "currency": "INR"}},
            "awards": [
                {
                    "id": "AW-1",
                    "date": "2024-06-01",
                    "value": {"amount": 100000, "currency": "INR"},
                    "suppliers": [
                        {"id": "S1", "name": "Alpha Infra"},
                        {"id": "S2", "name": "Beta Roads"}
                    ]
                },
                {
                    "id": "AW-2",
                    "date": "2024-06-05",
                    "value": {"amount": 250000, "currency": "INR"},
                    "suppliers": [{"id": "S3", "name": "Gamma Civil"}]
                }
            ]
        }));
        let rec = flatten_ocds_release(&rel, &Map::new(), 1);
        assert_eq!(rec.get("award_count"), Some(&json!(2)));
        assert_eq!(rec.get("total_award_value_inr"), Some(&json!(350000.0)));
        assert_eq!(rec.get("award_value_inr"), Some(&json!(100000.0)));
        assert_eq!(rec.get("award_amount_inr"), Some(&json!(100000.0)));
        assert_eq!(rec.get("winner_name"), Some(&json!("Alpha Infra")));
        assert_eq!(rec.get("vendor_name"), Some(&json!("Alpha Infra")));
        assert_eq!(
            rec.get("all_suppliers"),
            Some(&json!(["Alpha Infra", "Beta Roads", "Gamma Civil"]))
        );
        let awards = rec
            .get("awards")
            .and_then(Value::as_array)
            .expect("awards array");
        assert_eq!(awards.len(), 2);
        assert_eq!(awards[0].get("id"), Some(&json!("AW-1")));
        assert_eq!(awards[1].get("id"), Some(&json!("AW-2")));
    }

    #[test]
    fn non_inr_currency_never_assigned_to_inr_fields() {
        let rel = as_map(json!({
            "ocid": "ocds-fx-1",
            "tender": {"id": "TFX-1", "value": {"amount": 10000, "currency": "USD"}},
            "awards": [
                {
                    "id": "AFX-1",
                    "value": {"amount": 9500, "currency": "EUR"},
                    "suppliers": [{"id": "SF1", "name": "Euro Supply GmbH"}]
                }
            ]
        }));
        let rec = flatten_ocds_release(&rel, &Map::new(), 1);
        assert_eq!(rec.get("estimate_currency"), Some(&json!("USD")));
        assert_eq!(rec.get("award_currency"), Some(&json!("EUR")));
        assert_eq!(rec.get("currency"), Some(&json!("EUR")));
        assert_eq!(rec.get("tender_estimate_inr"), Some(&Value::Null));
        assert_eq!(rec.get("tender_value_inr"), Some(&Value::Null));
        assert_eq!(rec.get("tender_estimate_original"), Some(&json!(10000.0)));
        assert_eq!(rec.get("award_value_inr"), Some(&Value::Null));
        assert_eq!(rec.get("award_amount_inr"), Some(&Value::Null));
        assert_eq!(rec.get("total_award_value_inr"), Some(&Value::Null));
        assert_eq!(rec.get("award_value_original"), Some(&json!(9500.0)));
        assert_eq!(rec.get("has_award"), Some(&json!(true)));

        let flat_in = as_map(json!({
            "ocid": "ocds-fx-flat",
            "tender/id": "TF-2",
            "tender/value/amount": "5000",
            "tender/value/currency": "USD",
            "awards/0/value/amount": "4800",
            "awards/0/value/currency": "USD",
            "awards/0/suppliers/0/name": "Global Vendor"
        }));
        let flat = normalize_ocds_flat_row(&flat_in, "https://portal.gov.in/flat.csv", 1);
        assert_eq!(flat.get("tender_estimate_inr"), Some(&Value::Null));
        assert_eq!(flat.get("award_value_inr"), Some(&Value::Null));
        assert_eq!(flat.get("tender_estimate_original"), Some(&json!(5000.0)));
        assert_eq!(flat.get("award_value_original"), Some(&json!(4800.0)));
        assert_eq!(flat.get("estimate_currency"), Some(&json!("USD")));
        assert_eq!(flat.get("award_currency"), Some(&json!("USD")));
    }

    #[test]
    fn jurisdiction_inference_respects_word_boundaries_and_hints() {
        assert_eq!(
            infer_ocds_jurisdiction(
                "https://raw.githubusercontent.com/CivicDataLab/assam-tenders-data/abc/tenders.json",
                None
            ),
            "State:Assam"
        );
        assert_eq!(
            infer_ocds_jurisdiction("https://example.gov.in/goa-budget.csv", None),
            "State:Goa"
        );
        assert_eq!(
            infer_ocds_jurisdiction("https://example.gov.in/national-goals.csv", None),
            "Union of India"
        );
    }

    #[test]
    fn award_date_never_uses_release_date_and_flat_multi_award_works() {
        let rel = as_map(json!({
            "ocid": "ocds-date-1",
            "date": "2025-01-10T00:00:00Z",
            "tender": {
                "id": "T-DT-1",
                "datePublished": "2024-09-01T00:00:00Z",
                "value": {"amount": 250000, "currency": "INR"}
            }
        }));
        let rec = flatten_ocds_release(&rel, &Map::new(), 1);
        assert_eq!(
            rec.get("release_date"),
            Some(&json!("2025-01-10T00:00:00Z"))
        );
        assert_eq!(
            rec.get("tender_published_date"),
            Some(&json!("2024-09-01T00:00:00Z"))
        );
        assert_eq!(rec.get("award_date"), Some(&json!("")));
        assert_eq!(rec.get("amount_type"), Some(&json!("tender_estimate")));
        assert_eq!(rec.get("fiscal_year"), Some(&json!("FY 2024-25")));

        let flat_in = as_map(json!({
            "ocid": "ocds-flat-multi",
            "tender/id": "TF-MULTI",
            "buyer/name": "Assam PWD",
            "tender/value/amount": "1000000",
            "awards/0/id": "A0",
            "awards/0/value/amount": "300000",
            "awards/0/suppliers/0/id": "S1",
            "awards/0/suppliers/0/name": "Vendor One",
            "awards/1/id": "A1",
            "awards/1/value/amount": "450000",
            "awards/1/suppliers/0/id": "S2",
            "awards/1/suppliers/0/name": "Vendor Two"
        }));
        let flat = normalize_ocds_flat_row(&flat_in, "https://assam.open-contracting.in/f.csv", 2);
        assert_eq!(flat.get("award_count"), Some(&json!(2)));
        assert_eq!(flat.get("total_award_value_inr"), Some(&json!(750000.0)));
        assert_eq!(flat.get("award_value_inr"), Some(&json!(300000.0)));
        assert_eq!(
            flat.get("all_suppliers"),
            Some(&json!(["Vendor One", "Vendor Two"]))
        );
        assert_eq!(flat.get("jurisdiction"), Some(&json!("State:Assam")));
    }

    #[test]
    fn cancelled_and_unsuccessful_awards_excluded_in_nested_and_flat_ocds_d16() {
        // 1. Nested release with cancelled + unsuccessful + active replacement awards
        let rel = as_map(json!({
            "ocid": "ocds-d16-rel",
            "tender": {"id": "T-C1", "value": {"amount": 500_000, "currency": "INR"}},
            "awards": [
                {
                    "id": "AW-CANC",
                    "status": "cancelled",
                    "date": "2024-05-01",
                    "value": {"amount": 800_000, "currency": "INR"},
                    "suppliers": [{"id": "S-OLD", "name": "Cancelled Co"}]
                },
                {
                    "id": "AW-UNSUCC",
                    "status": "unsuccessful",
                    "date": "2024-05-10",
                    "value": {"amount": 750_000, "currency": "INR"},
                    "suppliers": [{"id": "S-FAIL", "name": "Failed Co"}]
                },
                {
                    "id": "AW-OK",
                    "status": "active",
                    "date": "2024-06-01",
                    "value": {"amount": 600_000, "currency": "INR"},
                    "suppliers": [{"id": "S-NEW", "name": "Active Winner Co"}]
                }
            ]
        }));
        let rec = flatten_ocds_release(&rel, &Map::new(), 1);
        assert_eq!(rec.get("award_count"), Some(&json!(1)));
        assert_eq!(rec.get("total_award_value_inr"), Some(&json!(600_000.0)));
        assert_eq!(rec.get("award_value_inr"), Some(&json!(600_000.0)));
        assert_eq!(rec.get("award_id"), Some(&json!("AW-OK")));
        assert_eq!(rec.get("award_date"), Some(&json!("2024-06-01")));
        assert_eq!(rec.get("winner_name"), Some(&json!("Active Winner Co")));
        assert_eq!(rec.get("all_suppliers"), Some(&json!(["Active Winner Co"])));
        let awards = rec.get("awards").and_then(Value::as_array).expect("awards");
        assert_eq!(awards.len(), 1);
        assert_eq!(awards[0].get("status"), Some(&json!("active")));

        // 2. All awards cancelled -> has_award=false, award values null, falls back to tender_estimate
        let rel_all_canc = as_map(json!({
            "ocid": "ocds-d16-all-canc",
            "tender": {"id": "T-C2", "value": {"amount": 400_000, "currency": "INR"}},
            "awards": [
                {
                    "id": "AW-CANC-ONLY",
                    "status": "cancelled",
                    "value": {"amount": 450_000, "currency": "INR"},
                    "suppliers": [{"id": "S1", "name": "Old Co"}]
                }
            ]
        }));
        let rec_all_canc = flatten_ocds_release(&rel_all_canc, &Map::new(), 2);
        assert_eq!(rec_all_canc.get("has_award"), Some(&json!(false)));
        assert_eq!(rec_all_canc.get("award_count"), Some(&json!(0)));
        assert_eq!(
            rec_all_canc.get("total_award_value_inr"),
            Some(&Value::Null)
        );
        assert_eq!(rec_all_canc.get("award_value_inr"), Some(&Value::Null));
        assert_eq!(
            rec_all_canc.get("amount_type"),
            Some(&json!("tender_estimate"))
        );
        assert_eq!(rec_all_canc.get("winner_name"), Some(&json!("")));

        // 3. Flat OCDS row with awards/0 cancelled and awards/1 active
        let flat_in = as_map(json!({
            "ocid": "ocds-d16-flat",
            "tender/id": "TF-C1",
            "awards/0/id": "A0",
            "awards/0/status": "cancelled",
            "awards/0/value/amount": "900000",
            "awards/0/suppliers/0/name": "Cancelled Flat Co",
            "awards/1/id": "A1",
            "awards/1/status": "active",
            "awards/1/date": "2024-07-15",
            "awards/1/value/amount": "550000",
            "awards/1/suppliers/0/name": "Active Flat Co"
        }));
        let flat = normalize_ocds_flat_row(&flat_in, "https://assam.tenders.gov.in/f.csv", 3);
        assert_eq!(flat.get("award_count"), Some(&json!(1)));
        assert_eq!(flat.get("total_award_value_inr"), Some(&json!(550_000.0)));
        assert_eq!(flat.get("award_value_inr"), Some(&json!(550_000.0)));
        assert_eq!(flat.get("award_id"), Some(&json!("A1")));
        assert_eq!(flat.get("vendor_name"), Some(&json!("Active Flat Co")));
        assert_eq!(flat.get("all_suppliers"), Some(&json!(["Active Flat Co"])));
    }

    #[test]
    fn ist_fy_boundary_and_mixed_timezone_duration_d51_and_bbug16() {
        // Early-April IST (+05:30) between 00:00 and 05:29:59 MUST stay in new Indian FY!
        assert_eq!(
            infer_fy_from_date("2024-04-01T00:00:00+05:30", "Unspecified"),
            "FY 2024-25"
        );
        assert_eq!(
            infer_fy_from_date("2024-04-01T02:15:00+05:30", "Unspecified"),
            "FY 2024-25"
        );
        assert_eq!(
            infer_fy_from_date("2024-04-01T05:29:59+05:30", "Unspecified"),
            "FY 2024-25"
        );
        // Late-March IST stays in previous FY
        assert_eq!(
            infer_fy_from_date("2024-03-31T23:59:59+05:30", "Unspecified"),
            "FY 2023-24"
        );
        // UTC timestamp that crosses midnight IST (18:30Z on 31 Mar = 00:00 IST on 1 Apr) -> new FY!
        assert_eq!(
            infer_fy_from_date("2024-03-31T18:30:00Z", "Unspecified"),
            "FY 2024-25"
        );
        assert_eq!(
            infer_fy_from_date("2024-03-31T18:29:59Z", "Unspecified"),
            "FY 2023-24"
        );

        // Flattened OCDS release with early-April IST award date gets FY 2024-25 (not FY 2023-24)
        let rel = as_map(json!({
            "ocid": "ocds-ist-fy-1",
            "tender": {"id": "T-IST-1"},
            "awards": [{
                "id": "AW-1",
                "status": "active",
                "date": "2024-04-01T01:30:00+05:30",
                "value": {"amount": 100_000, "currency": "INR"}
            }]
        }));
        let rec = flatten_ocds_release(&rel, &Map::new(), 1);
        assert_eq!(rec.get("fiscal_year"), Some(&json!("FY 2024-25")));

        // Mixing naive Indian portal IST datetime with RFC 3339 +05:30 in parse_iso_days has ZERO 5.5h drift
        assert_eq!(
            parse_iso_days("01-Apr-2024 02:00 AM", "2024-04-11T02:00:00+05:30"),
            Some(10)
        );
    }

    #[test]
    fn empty_currency_requires_indian_provenance_or_opt_in_f034() {
        // 1. Unknown/non-Indian provenance with empty currency -> NOT assumed INR
        let foreign_rel = as_map(json!({
            "ocid": "ocds-foreign-1",
            "tender": {"id": "TF1", "value": {"amount": 50000}},
            "awards": [{"id": "AF1", "value": {"amount": 45000}, "suppliers": [{"name": "Foreign Co"}]}]
        }));
        let foreign_meta = as_map(json!({"source_url": "https://data.example.org/tenders.json"}));
        let rec_foreign = flatten_ocds_release(&foreign_rel, &foreign_meta, 1);
        assert_eq!(rec_foreign.get("currency"), Some(&json!("")));
        assert_eq!(rec_foreign.get("estimate_currency"), Some(&json!("")));
        assert_eq!(rec_foreign.get("award_currency"), Some(&json!("")));
        assert_eq!(rec_foreign.get("tender_estimate_inr"), Some(&Value::Null));
        assert_eq!(rec_foreign.get("award_value_inr"), Some(&Value::Null));
        assert_eq!(rec_foreign.get("total_award_value_inr"), Some(&Value::Null));
        assert_eq!(
            rec_foreign.get("tender_estimate_original"),
            Some(&json!(50000.0))
        );
        assert_eq!(
            rec_foreign.get("award_value_original"),
            Some(&json!(45000.0))
        );
        assert_eq!(rec_foreign.get("currency_assumed_inr"), Some(&json!(false)));

        // 2. Indian portal provenance (.gov.in) -> assumed INR + currency_assumed_inr: true
        let indian_meta = as_map(json!({"source_url": "https://eprocure.gov.in/tenders.json"}));
        let rec_indian = flatten_ocds_release(&foreign_rel, &indian_meta, 1);
        assert_eq!(rec_indian.get("currency"), Some(&json!("INR")));
        assert_eq!(rec_indian.get("award_value_inr"), Some(&json!(45000.0)));
        assert_eq!(rec_indian.get("tender_estimate_inr"), Some(&json!(50000.0)));
        assert_eq!(rec_indian.get("currency_assumed_inr"), Some(&json!(true)));

        // 3. Explicit assume_currency_inr: true override -> assumed INR + currency_assumed_inr: true
        let opt_in_meta = as_map(json!({"assume_currency_inr": true}));
        let rec_opt = flatten_ocds_release(&foreign_rel, &opt_in_meta, 1);
        assert_eq!(rec_opt.get("currency"), Some(&json!("INR")));
        assert_eq!(rec_opt.get("award_value_inr"), Some(&json!(45000.0)));
        assert_eq!(rec_opt.get("currency_assumed_inr"), Some(&json!(true)));

        // 4. Flat row on non-Indian domain vs Indian domain
        let flat_row = as_map(json!({
            "ocid": "ocds-flat-cur",
            "tender/id": "T-1",
            "tender/value/amount": "100000",
            "awards/0/value/amount": "90000"
        }));
        let flat_foreign = normalize_ocds_flat_row(&flat_row, "https://example.org/flat.csv", 1);
        assert_eq!(flat_foreign.get("award_value_inr"), Some(&Value::Null));
        assert_eq!(
            flat_foreign.get("currency_assumed_inr"),
            Some(&json!(false))
        );
        let flat_indian = normalize_ocds_flat_row(&flat_row, "https://gem.gov.in/flat.csv", 1);
        assert_eq!(flat_indian.get("award_value_inr"), Some(&json!(90000.0)));
        assert_eq!(flat_indian.get("currency_assumed_inr"), Some(&json!(true)));
    }

    #[test]
    fn procurement_method_preserved_has_award_complete_and_no_fabricated_url_f105_f106_f107() {
        // F105 + F106 + F107 on nested release
        let rel_missing = as_map(json!({
            "ocid": "ocds-f105-1",
            "tender": {"id": "T1"},
            "awards": [{
                "id": "AW-NOPRICE",
                "status": "active",
                "suppliers": [{"id": "S1", "name": "Named Supplier Ltd"}]
            }]
        }));
        let rec = flatten_ocds_release(&rel_missing, &Map::new(), 1);
        assert_eq!(rec.get("procurement_method"), Some(&json!("")));
        assert_eq!(rec.get("has_award"), Some(&json!(true)));
        assert_eq!(rec.get("source_url"), None);

        // LIB -> limited, DC -> direct, unknown -> verbatim
        for (input, expected) in [
            ("LIB", "limited"),
            ("limited", "limited"),
            ("DC", "direct"),
            ("DIR", "direct"),
            ("CDS", "direct"),
            ("SSS", "direct"),
            ("UN_CUSTOM", "UN_CUSTOM"),
        ] {
            let rel = as_map(json!({
                "ocid": "ocds-f105-map",
                "tender": {"id": "T2", "procurementMethod": input}
            }));
            let out = flatten_ocds_release(&rel, &Map::new(), 1);
            assert_eq!(out.get("procurement_method"), Some(&json!(expected)));
        }

        // Flat row: missing method stays "", active supplier with no price -> has_award=true, local path -> no fabricated URL
        let flat_in = as_map(json!({
            "ocid": "ocds-flat-106",
            "tender/id": "TF-106",
            "awards/0/status": "active",
            "awards/0/suppliers/0/name": "Price Withheld Co"
        }));
        let flat = normalize_ocds_flat_row(&flat_in, "/tmp/local_tenders.csv", 1);
        assert_eq!(flat.get("procurement_method"), Some(&json!("")));
        assert_eq!(flat.get("has_award"), Some(&json!(true)));
        assert_eq!(flat.get("source_url"), None);
    }

    #[test]
    fn foreign_etenders_not_inr_row_jurisdiction_negative_bids_and_int_bounds_cp21() {
        // Foreign portals containing `etenders`/`eprocure` must NOT be assumed INR
        for foreign in [
            "https://www.etenders.gov.ie/tenders.json",
            "https://etenders.gov.za/data/ocds.csv",
            "https://eprocure.gov.bd/releases.json",
        ] {
            assert!(
                !is_indian_currency_provenance(foreign, None, None, false),
                "Foreign portal must not trigger Indian INR provenance: {foreign}"
            );
        }
        assert!(is_indian_currency_provenance(
            "https://etenders.gov.in/tenders.json",
            None,
            None,
            false
        ));

        // Flat row uses row-level source_url for jurisdiction, rejects negative bids,
        // and uses tender/items/0/classification/description instead of tender/items/id
        let flat_in = as_map(json!({
            "ocid": "ocds-cp21-1",
            "source_url": "https://karnataka.gov.in/tenders/row1",
            "tender/numberOfTenderers": -5,
            "tender/items/id": "99999",
            "tender/items/0/classification/description": "Medical Equipment"
        }));
        let flat = normalize_ocds_flat_row(&flat_in, "/tmp/aggregator.csv", 1);
        assert_eq!(flat.get("jurisdiction"), Some(&json!("State:Karnataka")));
        assert_eq!(flat.get("bid_count"), Some(&Value::Null));
        assert_eq!(flat.get("item_category"), Some(&json!("Medical Equipment")));

        // Nested release rejects negative numberOfTenderers
        let rel = as_map(json!({
            "ocid": "ocds-cp21-rel",
            "tender": {"id": "T1", "numberOfTenderers": -3}
        }));
        let out = flatten_ocds_release(&rel, &Map::new(), 1);
        assert_eq!(out.get("bid_count"), Some(&Value::Null));

        // Numeric helpers: case-insensitive currency prefix & 2^63 float boundary
        assert_eq!(
            to_float_opt_strict(Some(&json!("Inr 1,250.50"))),
            Some(1250.5)
        );
        assert_eq!(to_float_opt_strict(Some(&json!("Rs. 500"))), Some(500.0));
        assert_eq!(to_int_opt(Some(&json!(9223372036854775808.0_f64))), None);
        assert_eq!(
            infer_ocds_jurisdiction("https://delhi.gov.in/budget.csv", None),
            "UT:Delhi"
        );
    }

    #[test]
    fn empty_cells_currency_qualification_fallbacks_and_negative_sentinel_audit_f3() {
        // 1. Empty CSV/XLSX currency cells must fall through to fallback currency columns,
        //    never misclassifying USD/EUR as INR on Indian-provenance rows!
        let flat_row = as_map(json!({
            "ocid": "ocds-empty-cur-1",
            "tender/id": "T-USD-1",
            "tender/value/amount": "100000",
            "tender/value/currency": "",
            "estimate_currency": "EUR",
            "awards/0/id": "AW-1",
            "awards/0/status": "active",
            "awards/0/value/amount": "50000",
            "awards/0/value/currency": "   ",
            "award_currency": "",
            "currency": "USD",
            "bid_count": "",
            "tender/numberOfTenderers": "4",
            "qualified_bid_count": "",
            "tender/numberOfQualifiedTenderers": "2",
            "bid_window_days": "",
            "tender/tenderPeriod/durationInDays": "15"
        }));
        let out = normalize_ocds_flat_row(&flat_row, "https://eprocure.gov.in/tenders.csv", 1);
        assert_eq!(out.get("estimate_currency"), Some(&json!("EUR")));
        assert_eq!(out.get("award_currency"), Some(&json!("USD")));
        assert_eq!(out.get("tender_estimate_inr"), Some(&Value::Null));
        assert_eq!(out.get("award_value_inr"), Some(&Value::Null));
        assert_eq!(out.get("total_award_value_inr"), Some(&Value::Null));
        assert_eq!(out.get("currency_assumed_inr"), Some(&json!(false)));
        assert_eq!(out.get("bid_count"), Some(&json!(4)));
        assert_eq!(out.get("qualified_bid_count"), Some(&json!(2)));
        assert_eq!(out.get("bid_window_days"), Some(&json!(15)));

        // 2. Negative qualified_bid_count sentinels are rejected as null
        let neg_row = as_map(json!({
            "ocid": "ocds-neg-q-1",
            "tender/id": "T-NEG-1",
            "qualified_bid_count": "",
            "tender/numberOfQualifiedTenderers": "-1"
        }));
        let neg_out = normalize_ocds_flat_row(&neg_row, "https://eprocure.gov.in/tenders.csv", 2);
        assert_eq!(neg_out.get("qualified_bid_count"), Some(&Value::Null));

        let neg_direct = as_map(json!({
            "ocid": "ocds-neg-q-2",
            "tender/id": "T-NEG-2",
            "qualified_bid_count": "-3"
        }));
        let neg_direct_out =
            normalize_ocds_flat_row(&neg_direct, "https://eprocure.gov.in/tenders.csv", 3);
        assert_eq!(
            neg_direct_out.get("qualified_bid_count"),
            Some(&Value::Null)
        );

        // 3. Nested OCDS release empty string on numberOfQualifiedTenderers falls back to qualifiedTenderers
        let nested_rel = as_map(json!({
            "ocid": "ocds-nested-q-1",
            "tender": {
                "id": "TN-1",
                "numberOfQualifiedTenderers": "",
                "qualifiedTenderers": 3
            }
        }));
        let nested_out = flatten_ocds_release(&nested_rel, &Map::new(), 1);
        assert_eq!(nested_out.get("qualified_bid_count"), Some(&json!(3)));
    }

    #[test]
    fn jurisdiction_publication_id_trailing_boundary_audit_f11() {
        assert_eq!(
            infer_ocds_jurisdiction("https://example.org/publication/131", None),
            "State:Assam"
        );
        assert_eq!(
            infer_ocds_jurisdiction("https://example.org/publication/131/data.csv", None),
            "State:Assam"
        );
        assert_eq!(
            infer_ocds_jurisdiction("https://example.org/publication/131?format=csv", None),
            "State:Assam"
        );
        assert_eq!(
            infer_ocds_jurisdiction("https://example.org/publication/77", None),
            "State:Himachal Pradesh"
        );
        assert_eq!(
            infer_ocds_jurisdiction("https://example.org/publication/77/releases.json", None),
            "State:Himachal Pradesh"
        );

        // Longer numeric IDs must NOT match /publication/131 or /publication/77
        for url in [
            "https://example.org/publication/1312",
            "https://example.org/publication/1310/data.csv",
            "https://example.org/publication/770",
            "https://example.org/publication/779/releases.json",
        ] {
            assert_eq!(
                infer_ocds_jurisdiction(url, None),
                "Union of India",
                "longer publication ID must not misclassify jurisdiction: {url}"
            );
            assert!(
                !is_indian_currency_provenance(url, None, None, false),
                "longer publication ID must not falsely assume INR: {url}"
            );
        }
    }
}
