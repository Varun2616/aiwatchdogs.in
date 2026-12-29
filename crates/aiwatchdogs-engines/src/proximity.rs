//! Deterministic Corporate-Electoral-Procurement Proximity Disclosure Engine (M8).
//!
//! Strictly neutral public-disclosure engine covering:
//! 1. SC-ordered SBI/ECI Electoral Bonds x MCA Top-100 CSR normalized-name / exact-CIN cross-check
//!    with explicit `join_basis`, ambiguity preservation, no row-0 metadata bias, and `disclosed_bond_value` framing.
//! 2. Corporate-procurement proximity disclosure signals:
//!    - Newly incorporated major winners (`0 <= company_age_days < 180`), with negative ages (`incorporation_date > award_date`)
//!      marked `unevaluable` + `date_chronology_incompatible = true` (never clamped to 0), `"NA"` age -> `None` (never 0).
//!    - Competing-bidder shared DIN / shared registered-address overlaps with case-insensitive vendor identity
//!      (no self-overlap on `"ABC Ltd"` vs `"abc ltd"`) and deterministic order-independent tender deduplication.
//!    - Electoral disclosure proximity strictly requiring a valid measured `days_gap <= 180` (never emitting `within_N/Ad_of_award`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use aiwatchdogs_connectors::{
    loader::{
        build_csr_lookup, registry_field, source_company_ids, usable_registry_text, CsrLookup,
    },
    normalize_company_name,
};
use aiwatchdogs_core::models::{clamp_nonneg_finite, AuditLead, Citation, Severity};
use aiwatchdogs_core::numbers::{to_float_opt_strict as to_float_opt, to_int_opt};
use aiwatchdogs_core::safety::sanitize_external_neutrality_text;
use chrono::{Datelike, NaiveDate};
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_engine_output, first_non_blank_value, parse_portal_date as parse_date,
    validate_safe_citation_url,
};
use crate::{Context, EngineError, EngineOutput, Record};

const INR_CRORE: f64 = 10_000_000.0;
const MAX_PLAUSIBLE_DAYS: i64 = 365_000;

fn safe_citation_url_opt(val: Option<&Value>) -> Option<String> {
    let raw = val_to_clean_str(val);
    if raw.is_empty() {
        None
    } else {
        validate_safe_citation_url(&raw)
    }
}

fn resolve_max_leads(ctx: &Context, default_cap: usize) -> usize {
    let default_clamped = default_cap.clamp(1, 50);
    ctx.get("max_leads")
        .and_then(|v| match v {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        })
        .filter(|&v| v > 0)
        .map(|v| v.clamp(1, 50) as usize)
        .unwrap_or(default_clamped)
}

fn is_inactive_award_status(status: &str) -> bool {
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

fn is_explicit_inr_currency(val: Option<&Value>) -> bool {
    let s = val_to_clean_str(val).to_ascii_uppercase();
    matches!(
        s.as_str(),
        "INR" | "RS" | "RS." | "RUPEES" | "INDIAN RUPEES" | "₹"
    )
}

fn is_inr_or_empty_currency(val: Option<&Value>) -> bool {
    let s = val_to_clean_str(val);
    s.is_empty() || is_explicit_inr_currency(val)
}

fn record_is_cancelled_award(rec: &Record) -> bool {
    if matches!(rec.get("has_award"), Some(Value::Bool(false))) {
        return true;
    }
    // Check tender-level status independently first so `award_status: "active"` cannot shadow a cancelled tender (ENG-09).
    let tender_status = val_to_clean_str(first_non_blank_value(
        rec,
        &["tender_status", "tender/status"],
    ));
    if is_inactive_award_status(&tender_status) {
        return true;
    }
    // Prefer structured `awards[]` over raw flat `awards/0/status` columns preserved by OCDS flat normalization (ENG-09).
    if let Some(Value::Array(raw_awards)) = rec.get("awards") {
        let mut saw_obj = false;
        let mut any_active = false;
        for awd_val in raw_awards {
            let Some(awd) = awd_val.as_object() else {
                continue;
            };
            saw_obj = true;
            let status = val_to_clean_str(first_non_blank_value(awd, &["status", "award_status"]));
            if !is_inactive_award_status(&status) {
                any_active = true;
                break;
            }
        }
        if saw_obj {
            return !any_active;
        }
    }
    let row_status = val_to_clean_str(first_non_blank_value(
        rec,
        &[
            "award_status",
            "awards/0/status",
            "award/status",
            "Award Status",
            "status",
        ],
    ));
    is_inactive_award_status(&row_status)
}

fn record_is_non_inr(rec: &Record) -> bool {
    let currency_assumed_false =
        matches!(rec.get("currency_assumed_inr"), Some(Value::Bool(false)));
    // Prefer structured `awards[]` over raw flat `awards/0/value/currency` columns preserved by OCDS flat normalization (ENG-09).
    if let Some(Value::Array(raw_awards)) = rec.get("awards") {
        let mut saw_active_obj = false;
        let mut any_active_inr = false;
        for awd_val in raw_awards {
            let Some(awd) = awd_val.as_object() else {
                continue;
            };
            let status = val_to_clean_str(first_non_blank_value(awd, &["status", "award_status"]));
            if is_inactive_award_status(&status) {
                continue;
            }
            saw_active_obj = true;
            let awd_curr = match awd.get("value") {
                Some(Value::Object(vobj)) => first_non_blank_value(vobj, &["currency"])
                    .or_else(|| first_non_blank_value(awd, &["currency"])),
                _ => first_non_blank_value(awd, &["currency"]),
            };
            let has_raw_amount = match awd.get("value") {
                Some(Value::Object(vobj)) => first_non_blank_value(vobj, &["amount"]).is_some(),
                _ => first_non_blank_value(awd, &["value", "amount"]).is_some(),
            };
            let explicitly_unconverted = awd.contains_key("value_inr")
                && matches!(awd.get("value_inr"), Some(Value::Null))
                && has_raw_amount
                && !is_explicit_inr_currency(awd_curr);
            let curr_ok = if currency_assumed_false && has_raw_amount {
                is_explicit_inr_currency(awd_curr)
            } else {
                is_inr_or_empty_currency(awd_curr)
            };
            if !explicitly_unconverted && curr_ok {
                any_active_inr = true;
                break;
            }
        }
        if saw_active_obj {
            return !any_active_inr;
        }
    }
    let currency_val = first_non_blank_value(
        rec,
        &[
            "awards/0/value/currency",
            "award_value_currency",
            "award_currency",
            "currency",
        ],
    );
    if !is_inr_or_empty_currency(currency_val) {
        return true;
    }
    if currency_assumed_false
        && !is_explicit_inr_currency(currency_val)
        && first_non_blank_value(
            rec,
            &["award_value_original", "value_inr", "awards/0/value/amount"],
        )
        .is_some()
    {
        return true;
    }
    false
}

fn neutralize_text(text: &str) -> String {
    sanitize_external_neutrality_text(text)
}

fn round_dp(val: f64, dp: i32) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    let factor = 10_f64.powi(dp);
    let scaled = val * factor;
    if !scaled.is_finite() {
        return val;
    }
    let r = scaled.round() / factor;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

fn format_commas_0(val: f64) -> String {
    let v = if val.is_finite() { val.round() } else { 0.0 };
    let neg = v < 0.0;
    let abs_v = v.abs();
    let s = if abs_v >= 1e38 {
        format!("{abs_v:.0}")
    } else {
        (abs_v as u128).to_string()
    };
    let grouped = insert_thousands_commas(&s);
    if neg && abs_v > 0.0 {
        format!("-{grouped}")
    } else {
        grouped
    }
}

fn format_commas_2(val: f64) -> String {
    let v = if val.is_finite() { val } else { 0.0 };
    let neg = v < 0.0;
    let formatted = format!("{:.2}", v.abs());
    let (int_part, frac_part) = formatted.split_once('.').unwrap_or((&formatted, "00"));
    let grouped = insert_thousands_commas(int_part);
    if neg && v.abs() >= 0.005 {
        format!("-{grouped}.{frac_part}")
    } else {
        format!("{grouped}.{frac_part}")
    }
}

fn insert_thousands_commas(digits: &str) -> String {
    let len = digits.len();
    if len <= 3 {
        return digits.to_string();
    }
    let mut out = String::with_capacity(len + len / 3);
    let rem = len % 3;
    if rem > 0 {
        out.push_str(&digits[..rem]);
    }
    let mut i = rem;
    while i < len {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(&digits[i..i + 3]);
        i += 3;
    }
    out
}

// An explicit zero is a reported value. Missing markers may use an alias,
// while malformed or contradictory figures cannot support a monetary signal.
fn reported_amount(rec: &Record, keys: &[&str]) -> Result<Option<f64>, ()> {
    let mut amount = None;
    for key in keys {
        let Some(value) = first_non_blank_value(rec, &[*key]) else {
            continue;
        };
        if value.as_str().is_some_and(|s| {
            s.trim().eq_ignore_ascii_case("NA") || s.trim().eq_ignore_ascii_case("N/A")
        }) {
            continue;
        }
        let parsed = to_float_opt(Some(value))
            .filter(|&v| v.is_finite() && v >= 0.0)
            .ok_or(())?;
        if amount.is_some_and(|prev| round_dp(prev, 2) != round_dp(parsed, 2)) {
            return Err(());
        }
        amount.get_or_insert(parsed);
    }
    Ok(amount)
}

fn award_amount(rec: &Record) -> Result<Option<f64>, ()> {
    reported_amount(rec, &["award_value_inr", "value_inr"])
}

fn safe_int(val: Option<&Value>, default: i64) -> i64 {
    to_int_opt(val).unwrap_or(default)
}

fn val_to_clean_str(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Bool(b)) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => other.to_string().trim().to_string(),
    }
}

fn norm_str(val: Option<&Value>, fallback: &str) -> String {
    let s = val_to_clean_str(val);
    if s.is_empty() {
        fallback.to_string()
    } else {
        s
    }
}

fn first_nonempty_str(rec: &Record, keys: &[&str], fallback: &str) -> String {
    for key in keys {
        let s = val_to_clean_str(rec.get(*key));
        if !s.is_empty() {
            return s;
        }
    }
    fallback.to_string()
}

fn norm_ws_lower(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn indian_fy_label(dt: NaiveDate) -> String {
    let start_year = if dt.month() >= 4 {
        dt.year()
    } else {
        dt.year() - 1
    };
    format!("FY {start_year}-{:02}", (start_year + 1).rem_euclid(100))
}

fn as_str_list(val: Option<&Value>) -> Vec<String> {
    match val {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|v| val_to_clean_str(Some(v)))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(other) => val_to_clean_str(Some(other))
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect(),
    }
}

fn director_ids(rec: &Record) -> Vec<String> {
    for key in ["director_dins", "dins"] {
        let Some(value) = rec.get(key) else {
            continue;
        };
        let entries = value
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_else(|| std::slice::from_ref(value));
        let mut ids = Vec::new();
        for value in entries.iter().filter(|v| v.is_string() || v.is_number()) {
            ids.extend(
                val_to_clean_str(Some(value))
                    .split(',')
                    .map(|id| id.trim().to_uppercase())
                    .filter(|id| usable_registry_text(id)),
            );
        }
        if !ids.is_empty() {
            return ids;
        }
    }
    Vec::new()
}

struct BidderRef {
    name: Option<String>,
    cin: Option<String>,
    dins: Vec<String>,
    address: Option<String>,
}

impl BidderRef {
    fn parse(rec: &Record, name_keys: &[&str]) -> Option<Self> {
        let name = registry_field(rec, name_keys)
            .map(|name| {
                if name
                    .chars()
                    .all(|c| !c.is_alphanumeric() || c.is_ascii_alphanumeric())
                {
                    normalize_company_name(&name).0
                } else {
                    norm_ws_lower(&name)
                }
            })
            .filter(|s| !s.is_empty());
        let cin_ids = source_company_ids(rec, &["cin", "CIN"]);
        if cin_ids.len() > 1 {
            return None;
        }
        let cin = cin_ids.into_iter().next();
        if name.is_none() && cin.is_none() {
            return None;
        }
        let dins = director_ids(rec);
        let address = registry_field(rec, &["registered_address"]).map(|addr| norm_ws_lower(&addr));
        if dins.is_empty() && address.is_none() {
            return None;
        }
        Some(Self {
            name,
            cin,
            dins,
            address,
        })
    }
}

#[derive(Default)]
struct BidderEvidence {
    ambiguous_names: BTreeSet<String>,
    comparable_dins: bool,
    comparable_addrs: bool,
    shared_dins: BTreeSet<String>,
    shared_addrs: BTreeSet<String>,
}

fn find_bidder_overlaps(competing_bidders: &[BidderRef]) -> BidderEvidence {
    let mut cins_by_name: HashMap<&str, Option<&str>> = HashMap::new();
    for bidder in competing_bidders {
        if let (Some(name), Some(cin)) = (&bidder.name, &bidder.cin) {
            cins_by_name
                .entry(name)
                .and_modify(|known| {
                    if *known != Some(cin.as_str()) {
                        *known = None;
                    }
                })
                .or_insert(Some(cin));
        }
    }

    let mut din_to_vendors: BTreeMap<&str, HashSet<String>> = BTreeMap::new();
    let mut addr_to_vendors: BTreeMap<&str, HashSet<String>> = BTreeMap::new();
    let mut with_directors = HashSet::new();
    let mut with_addresses = HashSet::new();
    for bidder in competing_bidders {
        // CIN is the primary identity. Do not count a name-only alias as a
        // second bidder when it belongs to an already identified company.
        let vendor = if let Some(cin) = &bidder.cin {
            format!("cin:{cin}")
        } else if let Some(name) = &bidder.name {
            match cins_by_name.get(name.as_str()) {
                None => format!("name:{name}"),
                Some(Some(cin)) => format!("cin:{cin}"),
                Some(None) => continue,
            }
        } else {
            continue;
        };
        if !bidder.dins.is_empty() {
            with_directors.insert(vendor.clone());
            for din in &bidder.dins {
                din_to_vendors
                    .entry(din)
                    .or_default()
                    .insert(vendor.clone());
            }
        }
        if let Some(addr) = &bidder.address {
            with_addresses.insert(vendor.clone());
            addr_to_vendors.entry(addr).or_default().insert(vendor);
        }
    }

    BidderEvidence {
        ambiguous_names: cins_by_name
            .into_iter()
            .filter(|(_, cin)| cin.is_none())
            .map(|(name, _)| name.to_string())
            .collect(),
        comparable_dins: with_directors.len() >= 2,
        comparable_addrs: with_addresses.len() >= 2,
        shared_dins: din_to_vendors
            .into_iter()
            .filter(|(_, vs)| vs.len() >= 2)
            .map(|(d, _)| d.to_owned())
            .collect(),
        shared_addrs: addr_to_vendors
            .into_iter()
            .filter(|(_, vs)| vs.len() >= 2)
            .map(|(a, _)| a.to_owned())
            .collect(),
    }
}

impl BidderEvidence {
    fn comparable(&self) -> bool {
        self.comparable_dins || self.comparable_addrs
    }

    fn overlap(&self) -> bool {
        !self.shared_dins.is_empty() || !self.shared_addrs.is_empty()
    }

    fn includes(&self, bidder: &BidderRef) -> bool {
        bidder.dins.iter().any(|din| self.shared_dins.contains(din))
            || bidder
                .address
                .as_ref()
                .is_some_and(|addr| self.shared_addrs.contains(addr))
    }
}

fn tender_groups(records: &[Record], eligible: impl Iterator<Item = usize>) -> Vec<Vec<usize>> {
    let mut isolated = Vec::new();
    let mut by_id: HashMap<String, Vec<usize>> = HashMap::new();
    for idx in eligible {
        if let Some(id) = registry_field(&records[idx], &["tender_id"]) {
            by_id.entry(norm_ws_lower(&id)).or_default().push(idx);
        } else {
            // Display fallbacks such as PROX-1 must never participate in joins.
            isolated.push(vec![idx]);
        }
    }
    let mut groups: Vec<_> = by_id.into_values().collect();
    // A flat export may print metadata only on the first bidder. Keep these
    // rows together unless the group contains conflicting source values.
    for keys in [
        &["buyer_name", "entity_name", "department"][..],
        &["jurisdiction"],
        &["fiscal_year"],
    ] {
        let mut next = Vec::new();
        for indices in groups {
            let mut values: HashMap<String, Vec<usize>> = HashMap::new();
            let mut missing = Vec::new();
            for &idx in &indices {
                if let Some(value) = registry_field(&records[idx], keys) {
                    values.entry(norm_ws_lower(&value)).or_default().push(idx);
                } else {
                    missing.push(idx);
                }
            }
            if values.len() < 2 {
                next.push(indices);
            } else {
                next.extend(values.into_values());
                isolated.extend(missing.into_iter().map(|idx| vec![idx]));
            }
        }
        groups = next;
    }
    groups.extend(isolated);
    groups
}

#[derive(Default)]
enum BidderCheck {
    #[default]
    Unavailable,
    Clear,
    Deduplicated,
    Report(BidderEvidence),
}

fn compare_overlap_rows(a: &Record, b: &Record) -> std::cmp::Ordering {
    let amount = |rec: &Record| award_amount(rec).ok().flatten().unwrap_or(-1.0);
    let vendor = |rec: &Record| {
        first_nonempty_str(rec, &["vendor_name", "supplier_name"], "").to_lowercase()
    };
    let cin = |rec: &Record| first_nonempty_str(rec, &["cin", "CIN"], "").to_uppercase();
    amount(b)
        .total_cmp(&amount(a))
        .then_with(|| vendor(a).cmp(&vendor(b)))
        .then_with(|| cin(a).cmp(&cin(b)))
        .then_with(|| {
            safe_int(a.get("source_row_index"), i64::MAX)
                .cmp(&safe_int(b.get("source_row_index"), i64::MAX))
        })
        .then_with(|| {
            serde_json::to_string(a)
                .ok()
                .cmp(&serde_json::to_string(b).ok())
        })
}

fn bidder_checks(records: &[Record], eligible: impl Iterator<Item = usize>) -> Vec<BidderCheck> {
    let mut checks: Vec<_> = std::iter::repeat_with(BidderCheck::default)
        .take(records.len())
        .collect();
    for indices in tender_groups(records, eligible) {
        let mut flat = Vec::new();
        let mut flat_indices = Vec::new();
        for &idx in &indices {
            let rec = &records[idx];
            if let Some(Value::Array(entries)) = rec
                .get("competing_bidders")
                .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()))
            {
                let bidders: Vec<_> = entries
                    .iter()
                    .filter_map(Value::as_object)
                    .filter_map(|obj| {
                        BidderRef::parse(obj, &["vendor_name", "supplier_name", "name"])
                    })
                    .collect();
                let evidence = find_bidder_overlaps(&bidders);
                if evidence.overlap() {
                    checks[idx] = BidderCheck::Report(evidence);
                } else if evidence.comparable() {
                    checks[idx] = BidderCheck::Clear;
                }
            } else if let Some(bidder) = BidderRef::parse(rec, &["vendor_name", "supplier_name"]) {
                flat.push(bidder);
                flat_indices.push(idx);
            }
        }

        // One comparison for all flat rows in a tender. Only participants in
        // a match can supply its amount and citation.
        if flat.len() >= 2 {
            let evidence = find_bidder_overlaps(&flat);
            let mut winner: Option<usize> = None;
            for (bidder, idx) in flat.iter().zip(flat_indices) {
                if bidder.cin.is_none()
                    && bidder
                        .name
                        .as_ref()
                        .is_some_and(|n| evidence.ambiguous_names.contains(n))
                {
                    continue;
                }
                if evidence.includes(bidder) {
                    checks[idx] = BidderCheck::Deduplicated;
                    if winner.is_none_or(|prev| {
                        compare_overlap_rows(&records[idx], &records[prev]).is_lt()
                    }) {
                        winner = Some(idx);
                    }
                } else if (evidence.comparable_dins && !bidder.dins.is_empty())
                    || (evidence.comparable_addrs && bidder.address.is_some())
                {
                    checks[idx] = BidderCheck::Clear;
                }
            }
            if let Some(idx) = winner {
                checks[idx] = BidderCheck::Report(evidence);
            }
        }
        // A tender can also appear in multiple self-contained bid lists.
        let winner = indices
            .iter()
            .copied()
            .filter(|&idx| matches!(checks[idx], BidderCheck::Report(_)))
            .min_by(|&a, &b| compare_overlap_rows(&records[a], &records[b]));
        for idx in indices {
            if Some(idx) != winner && matches!(checks[idx], BidderCheck::Report(_)) {
                checks[idx] = BidderCheck::Deduplicated;
            }
        }
    }
    checks
}

type SampleBondTuple = (
    i64,
    String,
    f64,
    String,
    Option<NaiveDate>,
    String,
    Option<String>,
);

const EB_KEYS: &[&str] = &[
    "purchaser_name",
    "Name of the Purchaser",
    "political_party_name",
    "Name of the Political Party",
    "bond_number",
    "Bond Number",
    "date_of_purchase",
    "Date of Purchase",
    "date_of_encashment",
    "Date of Encashment",
];

fn is_electoral_bond_record(rec: &Record) -> bool {
    first_non_blank_value(rec, EB_KEYS).is_some()
}

fn is_electoral_bond_ledger(records: &[Record]) -> bool {
    records.iter().any(is_electoral_bond_record)
}

#[derive(Default, PartialEq)]
struct BondJoin {
    matched_csr_cin: Option<String>,
    csr_name: Option<String>,
    csr_total_inr: f64,
    csr_rank: Option<i64>,
    join_basis: Option<String>,
    join_match_tier: Option<String>,
    exact_verified: bool,
    join_ambiguous: bool,
    candidate_cins: Vec<String>,
    candidate_names: Vec<String>,
    candidate_count: usize,
}

// Validate both freshly enriched rows and previously joined files. A label or
// a boolean alone is not evidence of an identifier match.
fn bond_join(rec: &Record, purchaser: &str, source_cin: Option<&str>) -> Result<BondJoin, ()> {
    let basis = norm_str(rec.get("join_basis"), "");
    let has_join_evidence = !source_company_ids(rec, &["matched_csr_cin"]).is_empty()
        || registry_field(rec, &["csr_company_name"]).is_some()
        || rec
            .get("exact_identifier_verified")
            .and_then(Value::as_bool)
            == Some(true)
        || rec.get("join_ambiguous").and_then(Value::as_bool) == Some(true)
        || as_str_list(rec.get("join_candidate_cins"))
            .iter()
            .any(|s| usable_registry_text(s))
        || as_str_list(rec.get("join_candidate_names"))
            .iter()
            .any(|s| usable_registry_text(s))
        || to_int_opt(rec.get("join_candidate_count")).is_some_and(|n| n > 0);
    match basis.as_str() {
        "" | "unmatched" => {
            if has_join_evidence {
                return Err(());
            }
            return Ok(BondJoin::default());
        }
        "exact_cin" | "normalized_name" => {}
        _ => return Err(()),
    }
    let matched = source_company_ids(rec, &["matched_csr_cin"])
        .into_iter()
        .next();
    let name = registry_field(rec, &["csr_company_name"]);
    let mut cins: BTreeSet<_> = as_str_list(rec.get("join_candidate_cins"))
        .into_iter()
        .filter(|s| usable_registry_text(s))
        .map(|s| s.to_uppercase())
        .collect();
    let mut names: BTreeSet<_> = as_str_list(rec.get("join_candidate_names"))
        .into_iter()
        .filter(|s| usable_registry_text(s))
        .collect();
    if let Some(id) = &matched {
        cins.insert(id.clone());
    }
    if let Some(company) = &name {
        names.insert(company.clone());
    }
    if source_cin.is_some_and(|id| cins.iter().any(|c| c != id)) {
        return Err(());
    }
    let count = to_int_opt(rec.get("join_candidate_count"))
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or_default()
        .max(cins.len())
        .max(names.len());
    let ambiguous = count > 1 || rec.get("join_ambiguous").and_then(Value::as_bool) == Some(true);
    if count > cins.len() + names.len()
        || (ambiguous && (matched.is_some() || name.is_some() || count < 2))
    {
        return Err(());
    }
    let exact = !ambiguous
        && basis == "exact_cin"
        && source_cin
            .zip(matched.as_deref())
            .is_some_and(|(a, b)| a == b);
    let tier = if exact {
        "exact_cin"
    } else {
        // An uncorroborated exact label may still have a real name match.
        let (strict, core) = normalize_company_name(purchaser);
        if names.is_empty() || strict.is_empty() {
            return Err(());
        }
        if names.iter().all(|n| normalize_company_name(n).0 == strict) {
            "strict_normalized_name"
        } else if core.len() >= 6 && names.iter().all(|n| normalize_company_name(n).1 == core) {
            "core_normalized_name"
        } else {
            return Err(());
        }
    };
    Ok(BondJoin {
        matched_csr_cin: matched,
        csr_name: name,
        csr_total_inr: if ambiguous {
            0.0
        } else {
            to_float_opt(rec.get("csr_total_inr"))
                .filter(|&v| v >= 0.0)
                .unwrap_or(0.0)
        },
        csr_rank: to_int_opt(rec.get("csr_rank")).filter(|&r| !ambiguous && r > 0),
        join_basis: Some(
            if exact {
                "exact_cin"
            } else {
                "normalized_name"
            }
            .to_owned(),
        ),
        join_match_tier: Some(tier.into()),
        exact_verified: exact,
        join_ambiguous: ambiguous,
        candidate_cins: cins.into_iter().collect(),
        candidate_names: names.into_iter().collect(),
        candidate_count: count,
    })
}

#[derive(PartialEq)]
struct Purchase {
    purchaser: String,
    party: Option<String>,
    amt: f64,
    dt: Option<NaiveDate>,
    encashment: Option<NaiveDate>,
    bond_source_cin: Option<String>,
    link: BondJoin,
}

impl Purchase {
    fn parse(original: &Record, lookup: &CsrLookup) -> Option<Self> {
        if !is_inr_or_empty_currency(original.get("currency")) {
            return None;
        }
        let amt = reported_amount(original, &["amount", "Denominations"]).ok()??;
        // A redeeming party cannot stand in for the purchaser.
        let purchaser = registry_field(original, &["purchaser_name", "Name of the Purchaser"])?;
        if normalize_company_name(&purchaser).0.is_empty() {
            return None;
        }
        let ids = source_company_ids(original, &["bond_source_cin", "cin", "CIN"]);
        if ids.len() > 1 {
            return None;
        }
        let bond_source_cin = ids.into_iter().next();
        let party = registry_field(
            original,
            &["political_party_name", "Name of the Political Party"],
        )
        .filter(|label| {
            !matches!(
                norm_ws_lower(label).as_str(),
                "undisclosed / unmatched party" | "undisclosed" | "unmatched"
            )
        })
        .map(|label| label.split_whitespace().collect::<Vec<_>>().join(" "));
        let parse_optional_date = |keys: &[&str]| -> Option<Option<NaiveDate>> {
            match first_non_blank_value(original, keys).filter(|v| {
                !v.as_str().is_some_and(|s| {
                    let t = s.trim();
                    t.eq_ignore_ascii_case("NA")
                        || t.eq_ignore_ascii_case("N/A")
                        || matches!(t, "-" | "--")
                })
            }) {
                Some(v) => parse_date(Some(v)).map(Some),
                None => Some(None),
            }
        };
        let dt = parse_optional_date(&["date_of_purchase", "Date of Purchase"])?;
        let encashment = parse_optional_date(&["date_of_encashment", "Date of Encashment"])?;
        if dt.zip(encashment).is_some_and(|(start, end)| end < start) {
            return None;
        }
        let mut enriched;
        let row = if lookup.is_empty() {
            original
        } else {
            enriched = original.clone();
            lookup.enrich(&mut enriched);
            &enriched
        };
        let link = bond_join(row, &purchaser, bond_source_cin.as_deref()).ok()?;
        Some(Self {
            purchaser,
            party,
            amt,
            dt,
            encashment,
            bond_source_cin,
            link,
        })
    }
}

fn bond_source_row(idx: usize, rec: &Record) -> i64 {
    to_int_opt(rec.get("source_row_index"))
        .filter(|&v| v > 0)
        .unwrap_or((idx + 1) as i64)
}

// Compare numbered purchases before aggregation. A conflict invalidates the
// entire number, even if an earlier copy looked usable in isolation.
fn distinct_purchases(
    rows: &[(usize, &Record)],
    lookup: &CsrLookup,
) -> (Vec<Option<Purchase>>, usize) {
    let mut purchases = Vec::with_capacity(rows.len());
    let mut numbers: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (position, &(_, row)) in rows.iter().enumerate() {
        purchases.push(Purchase::parse(row, lookup));
        // Encashment-only rows have no purchase to compare.
        if registry_field(row, &["purchaser_name", "Name of the Purchaser"]).is_none() {
            continue;
        }
        if let Some(number) = registry_field(row, &["bond_number", "Bond Number"]) {
            let prefix = registry_field(row, &["prefix", "Prefix"]).unwrap_or_default();
            numbers
                .entry((prefix.to_uppercase(), number.to_uppercase()))
                .or_default()
                .push(position);
        }
    }
    let mut duplicates = 0;
    for positions in numbers.into_values().filter(|group| group.len() > 1) {
        let first = positions[0];
        if purchases[first].is_none() || positions.iter().any(|&i| purchases[i] != purchases[first])
        {
            for pos in positions {
                purchases[pos] = None;
            }
        } else {
            let keep = positions
                .iter()
                .copied()
                .min_by_key(|&i| bond_source_row(rows[i].0, rows[i].1));
            for pos in positions {
                if Some(pos) != keep {
                    purchases[pos] = None;
                    duplicates += 1;
                }
            }
        }
    }
    (purchases, duplicates)
}

fn run_electoral_bond_csr_disclosure(
    records: &[Record],
    ctx: &Context,
) -> Result<EngineOutput, EngineError> {
    let mut eb_rows: Vec<(usize, &Record)> = Vec::new();
    let mut inline_csr_rows: Vec<Record> = Vec::new();
    let mut already_joined = false;
    let mut unmatched_records: usize = 0;

    for (idx, rec) in records.iter().enumerate() {
        if is_electoral_bond_record(rec) {
            eb_rows.push((idx, rec));
            if !val_to_clean_str(rec.get("join_basis")).is_empty()
                || !val_to_clean_str(rec.get("matched_csr_cin")).is_empty()
                || !val_to_clean_str(rec.get("csr_company_name")).is_empty()
            {
                already_joined = true;
            }
        } else if first_non_blank_value(rec, &["cin", "CIN", "csr_total", "company_name"]).is_some()
        {
            inline_csr_rows.push(rec.clone());
        } else {
            unmatched_records += 1;
        }
    }

    let lookup = if !inline_csr_rows.is_empty() {
        build_csr_lookup(&inline_csr_rows)
    } else if let Some(Value::Array(arr)) = ctx.get("secondary_records") {
        let sec_recs: Vec<Record> = arr.iter().filter_map(|v| v.as_object().cloned()).collect();
        build_csr_lookup(&sec_recs)
    } else {
        CsrLookup::default()
    };

    let has_csr_mode = already_joined || !lookup.is_empty();
    let min_standalone_inr = to_float_opt(ctx.get("min_disclosure_inr"))
        .filter(|&v| v.is_finite() && v > 0.0)
        .unwrap_or(50.0 * INR_CRORE);

    fn join_basis_rank(basis: &str) -> u8 {
        match basis {
            "exact_cin" => 3,
            "normalized_name" => 2,
            "" | "unmatched" => 0,
            _ => 1,
        }
    }

    fn join_match_tier_rank(tier: &str) -> u8 {
        match tier {
            "exact_cin" => 4,
            "strict_normalized_name" => 3,
            "core_normalized_name" => 2,
            "" | "none" => 0,
            _ => 1,
        }
    }

    struct EbEntity {
        display_name: String,
        bond_source_purchaser_names: BTreeSet<String>,
        bond_source_cin: Option<String>,
        matched_csr_cin: Option<String>,
        matched_csr_company_name: Option<String>,
        csr_total_inr: f64,
        csr_rank: Option<i64>,
        join_basis: String,
        join_match_tier: String,
        exact_identifier_verified: bool,
        join_ambiguous: bool,
        join_candidate_cins: BTreeSet<String>,
        join_candidate_names: BTreeSet<String>,
        candidate_count: usize,
        exact_bonds: usize,
        is_csr_linked: bool,
        eb_total_inr: f64,
        overflowed: bool,
        bond_count: usize,
        row_indices: Vec<i64>,
        party_totals: BTreeMap<String, (String, f64)>,
        unmatched_recipient_inr: f64,
        dates: Vec<NaiveDate>,
        sample_bonds: Vec<SampleBondTuple>,
        source_url: String,
        has_explicit_source_url: bool,
        secondary_source_url: String,
        has_explicit_secondary_url: bool,
    }

    let mut entities: BTreeMap<String, EbEntity> = BTreeMap::new();
    let mut total_audited = 0.0_f64;
    let mut unevaluable_records: usize = unmatched_records;
    if eb_rows.is_empty() && !records.is_empty() && unevaluable_records == 0 {
        unevaluable_records += records.len();
    }

    let (purchases, deduplicated_count) = distinct_purchases(&eb_rows, &lookup);
    unevaluable_records += purchases.iter().filter(|p| p.is_none()).count() - deduplicated_count;
    for (&(idx, rec), purchase) in eb_rows.iter().zip(purchases) {
        let Some(Purchase {
            purchaser,
            party,
            amt,
            dt,
            bond_source_cin,
            link,
            ..
        }) = purchase
        else {
            continue;
        };
        let strict_k = normalize_company_name(&purchaser).0;
        let BondJoin {
            matched_csr_cin,
            csr_name,
            csr_total_inr,
            csr_rank,
            join_basis,
            join_match_tier,
            exact_verified,
            join_ambiguous,
            candidate_cins,
            candidate_names,
            candidate_count,
        } = link;
        let is_csr_linked = join_basis.is_some();

        let group_key = if let Some(cin) = matched_csr_cin.as_deref().filter(|s| !s.is_empty()) {
            format!("csr:{cin}")
        } else if let Some(id) = &bond_source_cin {
            format!("source:{id}")
        } else if !candidate_cins.is_empty() {
            let mut sorted_c = candidate_cins.clone();
            sorted_c.sort();
            format!("ambig:{}:{strict_k}", sorted_c.join(","))
        } else if join_ambiguous && !candidate_names.is_empty() {
            let mut sorted_n = candidate_names.clone();
            sorted_n.sort();
            format!("ambig_name:{}:{strict_k}", sorted_n.join(","))
        } else {
            format!("name:{strict_k}")
        };

        let row_source_url = safe_citation_url_opt(rec.get("source_url"));
        let row_secondary_url = safe_citation_url_opt(rec.get("secondary_source_url"));

        let row_join_basis = join_basis
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("unmatched");
        let row_join_tier = join_match_tier
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("none");

        let entry = entities.entry(group_key).or_insert_with(|| EbEntity {
            display_name: csr_name.clone().unwrap_or_else(|| purchaser.clone()),
            bond_source_purchaser_names: BTreeSet::new(),
            bond_source_cin: bond_source_cin.clone(),
            matched_csr_cin: matched_csr_cin.clone(),
            matched_csr_company_name: csr_name.clone(),
            csr_total_inr,
            csr_rank,
            join_basis: row_join_basis.to_string(),
            join_match_tier: row_join_tier.to_string(),
            exact_identifier_verified: exact_verified,
            join_ambiguous,
            join_candidate_cins: BTreeSet::new(),
            join_candidate_names: BTreeSet::new(),
            candidate_count,
            exact_bonds: 0,
            is_csr_linked,
            eb_total_inr: 0.0,
            overflowed: false,
            bond_count: 0,
            row_indices: Vec::new(),
            party_totals: BTreeMap::new(),
            unmatched_recipient_inr: 0.0,
            dates: Vec::new(),
            sample_bonds: Vec::new(),
            source_url: row_source_url
                .clone()
                .unwrap_or_else(|| "https://www.eci.gov.in".to_string()),
            has_explicit_source_url: row_source_url.is_some(),
            secondary_source_url: row_secondary_url
                .clone()
                .unwrap_or_else(|| "https://www.csr.gov.in".to_string()),
            has_explicit_secondary_url: row_secondary_url.is_some(),
        });

        // Merge metadata canonically and deterministically independent of input row order
        if let Some(ref bcin) = bond_source_cin {
            if entry
                .bond_source_cin
                .as_ref()
                .is_none_or(|prev| bcin < prev)
            {
                entry.bond_source_cin = Some(bcin.clone());
            }
        }
        if let Some(ref cn) = csr_name {
            if entry
                .matched_csr_company_name
                .as_ref()
                .is_none_or(|prev| cn < prev)
            {
                entry.matched_csr_company_name = Some(cn.clone());
                entry.display_name = cn.clone();
            }
        }
        if csr_total_inr.is_finite() && csr_total_inr > entry.csr_total_inr {
            entry.csr_total_inr = csr_total_inr;
        }
        if let Some(rk) = csr_rank.filter(|&r| r > 0) {
            entry.csr_rank = Some(entry.csr_rank.map_or(rk, |prev| prev.min(rk)));
        }
        if exact_verified {
            entry.exact_identifier_verified = true;
            entry.join_basis = "exact_cin".to_string();
            entry.join_match_tier = "exact_cin".to_string();
            entry.join_ambiguous = false;
        } else {
            if join_ambiguous && !entry.exact_identifier_verified {
                entry.join_ambiguous = true;
            }
            if !entry.exact_identifier_verified {
                // Deterministic monotonic precedence (ENG-35):
                // join_basis: exact_cin > normalized_name > unmatched
                // join_match_tier: exact_cin > strict_normalized_name > core_normalized_name > none
                let cur_br = join_basis_rank(&entry.join_basis);
                let new_br = join_basis_rank(row_join_basis);
                if new_br > cur_br
                    || (new_br == cur_br && row_join_basis < entry.join_basis.as_str())
                {
                    entry.join_basis = row_join_basis.to_string();
                }
                let cur_tr = join_match_tier_rank(&entry.join_match_tier);
                let new_tr = join_match_tier_rank(row_join_tier);
                if new_tr > cur_tr
                    || (new_tr == cur_tr && row_join_tier < entry.join_match_tier.as_str())
                {
                    entry.join_match_tier = row_join_tier.to_string();
                }
            }
        }
        if is_csr_linked {
            entry.is_csr_linked = true;
        }
        if let Some(ref rurl) = row_source_url {
            if !entry.has_explicit_source_url || rurl < &entry.source_url {
                entry.source_url = rurl.clone();
                entry.has_explicit_source_url = true;
            }
        }
        if let Some(ref rsurl) = row_secondary_url {
            if !entry.has_explicit_secondary_url || rsurl < &entry.secondary_source_url {
                entry.secondary_source_url = rsurl.clone();
                entry.has_explicit_secondary_url = true;
            }
        }

        let row_idx = bond_source_row(idx, rec);
        entry.bond_source_purchaser_names.insert(purchaser.clone());
        entry.join_candidate_cins.extend(candidate_cins);
        entry.join_candidate_names.extend(candidate_names);
        let add_amt = amt.max(0.0);
        if (entry.eb_total_inr + add_amt).is_finite() {
            entry.eb_total_inr += add_amt;
        } else {
            entry.overflowed = true;
        }
        entry.bond_count += 1;
        entry.exact_bonds += usize::from(exact_verified);
        entry.candidate_count = entry.candidate_count.max(candidate_count);
        entry.row_indices.push(row_idx);
        if amt > 0.0 {
            if let Some(label) = &party {
                let (name, total) = entry
                    .party_totals
                    .entry(norm_ws_lower(label))
                    .or_insert_with(|| (label.clone(), 0.0));
                if label < name {
                    name.clone_from(label);
                }
                if (*total + amt).is_finite() {
                    *total += amt;
                } else {
                    entry.overflowed = true;
                }
            } else if (entry.unmatched_recipient_inr + amt).is_finite() {
                entry.unmatched_recipient_inr += amt;
            } else {
                entry.overflowed = true;
            }
        }

        if let Some(d) = dt {
            entry.dates.push(d);
        }
        let default_bno = format!("row-{row_idx}");
        let bond_no = first_nonempty_str(rec, &["bond_number", "Bond Number"], &default_bno);
        let prefix = first_nonempty_str(rec, &["prefix", "Prefix"], "");
        entry.sample_bonds.push((
            row_idx,
            format!("{prefix}{bond_no}"),
            amt.max(0.0),
            party.unwrap_or_else(|| "recipient unavailable".to_string()),
            dt,
            purchaser,
            row_source_url,
        ));
    }

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared_records: usize = 0;
    let mut cleared_entities: usize = 0;

    for entry in entities.into_values() {
        if entry.overflowed {
            unevaluable_records += entry.bond_count;
            continue;
        }
        let eb_inr = entry.eb_total_inr;
        if (total_audited + eb_inr).is_finite() {
            total_audited += eb_inr;
        }
        if has_csr_mode {
            if !entry.is_csr_linked || eb_inr <= 0.0 {
                cleared_entities += 1;
                cleared_records += entry.bond_count;
                continue;
            }
        } else if eb_inr <= 0.0 || eb_inr < min_standalone_inr {
            cleared_entities += 1;
            cleared_records += entry.bond_count;
            continue;
        }

        let cand_cins: Vec<String> = entry.join_candidate_cins.into_iter().collect();
        let cand_names: Vec<String> = entry.join_candidate_names.into_iter().collect();
        let raw_purchasers: Vec<String> = entry.bond_source_purchaser_names.into_iter().collect();

        let top_inr = entry
            .party_totals
            .values()
            .map(|(_, amount)| *amount)
            .max_by(f64::total_cmp);
        let leaders: Vec<_> = entry
            .party_totals
            .values()
            .filter(|(_, amount)| Some(*amount) == top_inr)
            .map(|(name, _)| neutralize_text(name))
            .collect();
        let top_share = top_inr.map(|v| (v / eb_inr) * 100.0);
        let mut recipients = match (leaders.as_slice(),top_inr,top_share) {
            ([party],Some(amount),Some(share)) => format!("The largest named recipient was {party} with INR {:.2} Cr ({share:.1}% of all disclosed value).",amount/INR_CRORE),
            (_,Some(amount),Some(share)) => format!("{} named recipients tied for the largest total at INR {:.2} Cr each ({share:.1}% each).",leaders.len(),amount/INR_CRORE),
            _ => "No political recipient was identified.".to_string(),
        };
        if entry.unmatched_recipient_inr > 0.0 {
            recipients.push_str(&format!(
                " INR {:.2} Cr has no named recipient.",
                entry.unmatched_recipient_inr / INR_CRORE
            ));
        }

        let undated = entry.bond_count - entry.dates.len();
        let (date_span, fy_start, fy_end) =
            match (entry.dates.iter().min(), entry.dates.iter().max()) {
                (Some(mn), Some(mx)) if undated == 0 => (
                    format!("purchase dates {mn} to {mx}"),
                    Some(indian_fy_label(*mn)),
                    Some(indian_fy_label(*mx)),
                ),
                (Some(mn), Some(mx)) => (
                    format!(
                        "purchase dates known for {} of {} bonds, {mn} to {mx}",
                        entry.dates.len(),
                        entry.bond_count
                    ),
                    None,
                    None,
                ),
                _ => ("purchase dates unavailable".to_string(), None, None),
            };
        let fy_span = match (&fy_start, &fy_end) {
            (Some(start), Some(end)) if start != end => format!("{start} to {end}"),
            (Some(start), _) => start.clone(),
            _ => "Unspecified".to_string(),
        };

        let display_name = entry
            .matched_csr_company_name
            .clone()
            .or_else(|| raw_purchasers.first().cloned())
            .unwrap_or_else(|| entry.display_name.clone());
        let safe_company = neutralize_text(&display_name);
        let safe_matched_csr_cin = entry.matched_csr_cin.as_deref().map(neutralize_text);
        let safe_bond_source_cin = entry.bond_source_cin.as_deref().map(neutralize_text);
        let safe_cand_cins: Vec<String> = cand_cins.iter().map(|c| neutralize_text(c)).collect();
        let safe_cand_names: Vec<String> = cand_names.iter().map(|n| neutralize_text(n)).collect();
        let safe_join_basis = neutralize_text(&entry.join_basis);
        let safe_join_match_tier = neutralize_text(&entry.join_match_tier);
        let eb_to_csr_ratio = if entry.csr_total_inr > 0.0 && !entry.join_ambiguous {
            Some(eb_inr / entry.csr_total_inr)
        } else {
            None
        };

        let (title, csr_clause, rule_triggered) = if has_csr_mode {
            let match_label = if entry.exact_identifier_verified {
                format!(
                    "Exact Corroborated CIN Match (CIN={})",
                    safe_matched_csr_cin.as_deref().unwrap_or("None")
                )
            } else if entry.join_ambiguous {
                if safe_cand_cins.len() >= 2 && safe_cand_cins.len() >= entry.candidate_count {
                    format!(
                        "Ambiguous Normalized-Name Match ({} candidate CSR CINs: {}; no CIN in electoral bond source)",
                        safe_cand_cins.len(),
                        safe_cand_cins.join(", ")
                    )
                } else {
                    let mut cand_items = if safe_cand_names.len() >= entry.candidate_count
                        && !safe_cand_names.is_empty()
                    {
                        safe_cand_names.clone()
                    } else {
                        let mut combined = safe_cand_cins.clone();
                        for n in &safe_cand_names {
                            if !combined.contains(n) {
                                combined.push(n.clone());
                            }
                        }
                        combined
                    };
                    let cand_cnt = entry.candidate_count.max(cand_items.len());
                    if cand_items.is_empty() {
                        cand_items.push("candidates unrecorded".to_string());
                    }
                    let cin_note = if safe_cand_cins.is_empty() {
                        "no CIN recorded"
                    } else {
                        "no CIN in electoral bond source"
                    };
                    format!(
                        "Ambiguous Normalized-Name Match ({cand_cnt} candidate CSR records: {}; {cin_note})",
                        cand_items.join(", ")
                    )
                }
            } else {
                format!(
                    "Normalized-Name Linkage to MCA CSR CIN {} (bond file contains purchaser names only, no CIN; corroborating identifier required for exact match)",
                    safe_matched_csr_cin.as_deref().unwrap_or("None")
                )
            };
            let title = if !entry.exact_identifier_verified {
                format!("Disclosure / Proximity Lead: Electoral Bond & MCA CSR Normalized-Name Overlap — {safe_company}")
            } else {
                format!("Disclosure / Proximity Lead: SC Electoral Bond & MCA CSR Registry Overlap — {safe_company}")
            };
            let csr_clause = if entry.join_ambiguous {
                let (cand_cnt, cand_disp) =
                    if safe_cand_cins.len() >= 2 && safe_cand_cins.len() >= entry.candidate_count {
                        (safe_cand_cins.len(), safe_cand_cins.join(", "))
                    } else if safe_cand_names.len() >= entry.candidate_count
                        && !safe_cand_names.is_empty()
                    {
                        (safe_cand_names.len(), safe_cand_names.join(", "))
                    } else {
                        let mut combined = safe_cand_cins.clone();
                        for n in &safe_cand_names {
                            if !combined.contains(n) {
                                combined.push(n.clone());
                            }
                        }
                        (
                            entry.candidate_count.max(combined.len()),
                            combined.join(", "),
                        )
                    };
                format!(
                    "Normalized purchaser name matches {cand_cnt} distinct MCA CSR records ({cand_disp}); entity identity is ambiguous without a corroborating identifier. "
                )
            } else {
                let rank_str = entry
                    .csr_rank
                    .map(|r| format!(" (Top-100 Rank #{r})"))
                    .unwrap_or_default();
                let ratio_str = eb_to_csr_ratio
                    .map(|r| format!(", with disclosed bond value at {r:.2}x annual CSR outlay. "))
                    .unwrap_or_else(|| ". ".to_string());
                let safe_csr_company = entry
                    .matched_csr_company_name
                    .as_deref()
                    .map(neutralize_text);
                format!(
                    "Separate MCA National CSR Registry record ({}, CSR CIN {}) lists published CSR outlay of INR {:.2} Cr{rank_str}{ratio_str}",
                    safe_csr_company.as_deref().unwrap_or("None"),
                    safe_matched_csr_cin.as_deref().unwrap_or("None"),
                    entry.csr_total_inr / INR_CRORE
                )
            };
            let rt = format!(
                "SC SBI/ECI Electoral Bond Disclosure x MCA CSR Registry Cross-Match (join_basis={safe_join_basis}; {match_label}; disclosed_bond_value=INR {:.2} Cr)",
                eb_inr / INR_CRORE
            );
            (title, csr_clause, rt)
        } else {
            (
                format!("Disclosure / Proximity Lead: High-Value Statutory Electoral Bond Disclosure — {safe_company}"),
                String::new(),
                format!(
                    "Supreme Court SBI/ECI Public Electoral Bond Disclosure Summary (disclosed_bond_value=INR {:.2} Cr across {} bonds)",
                    eb_inr / INR_CRORE,
                    entry.bond_count
                ),
            )
        };

        let safe_purchasers: Vec<String> = raw_purchasers
            .iter()
            .take(3)
            .map(|p| neutralize_text(p))
            .collect();
        let exact_py = if entry.exact_identifier_verified {
            "True"
        } else {
            "False"
        };
        let ambig_py = if entry.join_ambiguous {
            "True"
        } else {
            "False"
        };
        let join_counts = if entry.exact_bonds > 0 && entry.exact_bonds < entry.bond_count {
            format!(
                "{} bond(s) have matching identifiers and {} link by name only. ",
                entry.exact_bonds,
                entry.bond_count - entry.exact_bonds
            )
        } else {
            String::new()
        };
        let summary = format!(
            "Corporate-Electoral Public Disclosure summary for {safe_company}: SBI/ECI statutory disclosures ({date_span}; bond purchaser name(s): {}; bond source CIN: {}) record {} electoral bond(s) with disclosed bond value INR {:.2} Cr. {recipients} Join basis: {safe_join_basis} (exact_identifier_verified={exact_py}; ambiguous={ambig_py}). {join_counts}{csr_clause}These inputs describe statutory disclosures only — no tender award establishes a procurement relationship, and this summary makes no allegation of improper conduct, regulatory breach, or quid pro quo.",
            safe_purchasers.join(", "),
            safe_bond_source_cin.as_deref().unwrap_or("absent in bond file"),
            entry.bond_count,
            eb_inr / INR_CRORE,
        );

        let severity = if eb_inr >= 100.0 * INR_CRORE {
            Severity::High
        } else {
            Severity::Medium
        };

        let canonical_entry_url = validate_safe_citation_url(&entry.source_url)
            .unwrap_or_else(|| "https://www.eci.gov.in".to_string());
        let mut sample_bonds = entry.sample_bonds;
        sample_bonds.sort_by(|a, b| {
            b.2.total_cmp(&a.2)
                .then_with(|| a.4.cmp(&b.4))
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        let citations: Vec<Citation> = sample_bonds
            .into_iter()
            .take(5)
            .map(|(r_idx, bno, b_amt, b_party, b_dt, b_purchaser, b_url)| {
                let safe_bno = neutralize_text(&bno);
                let mut extra = Map::new();
                extra.insert(
                    "record_id".into(),
                    json!(format!(
                        "{}:{safe_bno}",
                        safe_matched_csr_cin.as_deref().unwrap_or(&safe_company)
                    )),
                );
                extra.insert("row_id".into(), json!(r_idx));
                Citation {
                    source_url: Some(b_url.unwrap_or_else(|| canonical_entry_url.clone())),
                    excerpt: Some(format!(
                        "Bond {safe_bno} ({}): disclosed_bond_value=INR {} -> {} ({})",
                        neutralize_text(&b_purchaser),
                        format_commas_0(b_amt),
                        neutralize_text(&b_party),
                        b_dt.map(|d| d.format("%Y-%m-%d").to_string())
                            .unwrap_or_else(|| "date N/A".to_string())
                    )),
                    extra,
                    ..Default::default()
                }
            })
            .collect();

        let mut sorted_rows = entry.row_indices;
        sorted_rows.sort_unstable();
        sorted_rows.dedup();
        let locator = format!(
            "rows={}",
            sorted_rows
                .iter()
                .take(10)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );

        let mut metrics = Map::new();
        metrics.insert(
            "cin".into(),
            if entry.exact_identifier_verified {
                json!(safe_matched_csr_cin)
            } else {
                Value::Null
            },
        );
        metrics.insert("bond_source_cin".into(), json!(safe_bond_source_cin));
        metrics.insert("matched_csr_cin".into(), json!(safe_matched_csr_cin));
        let safe_all_purchasers: Vec<String> =
            raw_purchasers.iter().map(|p| neutralize_text(p)).collect();
        metrics.insert(
            "matched_csr_company_name".into(),
            json!(entry
                .matched_csr_company_name
                .as_deref()
                .map(neutralize_text)),
        );
        metrics.insert(
            "bond_source_purchaser_names".into(),
            json!(safe_all_purchasers),
        );
        metrics.insert("join_basis".into(), json!(safe_join_basis));
        metrics.insert("join_match_tier".into(), json!(safe_join_match_tier));
        metrics.insert(
            "exact_identifier_verified".into(),
            json!(entry.exact_identifier_verified),
        );
        metrics.insert("join_ambiguous".into(), json!(entry.join_ambiguous));
        metrics.insert("exact_cin_bond_count".into(), json!(entry.exact_bonds));
        metrics.insert(
            "join_candidate_count".into(),
            json!(entry
                .candidate_count
                .max(safe_cand_cins.len())
                .max(safe_cand_names.len())),
        );
        metrics.insert("join_candidate_cins".into(), json!(safe_cand_cins));
        metrics.insert("join_candidate_names".into(), json!(safe_cand_names));
        metrics.insert("company_name".into(), json!(safe_company));
        metrics.insert(
            "disclosed_bond_value_inr".into(),
            json!(round_dp(eb_inr, 2)),
        );
        metrics.insert(
            "disclosed_bond_value_crore".into(),
            json!(round_dp(eb_inr / INR_CRORE, 2)),
        );
        metrics.insert(
            "electoral_disclosure_inr".into(),
            json!(round_dp(eb_inr, 2)),
        );
        metrics.insert(
            "electoral_disclosure_crore".into(),
            json!(round_dp(eb_inr / INR_CRORE, 2)),
        );
        metrics.insert(
            "csr_total_inr".into(),
            if !entry.join_ambiguous {
                json!(round_dp(entry.csr_total_inr, 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "csr_total_crore".into(),
            if !entry.join_ambiguous {
                json!(round_dp(entry.csr_total_inr / INR_CRORE, 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "eb_to_csr_ratio".into(),
            eb_to_csr_ratio
                .map(|r| json!(round_dp(r, 2)))
                .unwrap_or(Value::Null),
        );
        metrics.insert("bond_count".into(), json!(entry.bond_count));
        metrics.insert("distinct_parties".into(), json!(entry.party_totals.len()));
        metrics.insert(
            "top_party_name".into(),
            json!(leaders.first().filter(|_| leaders.len() == 1)),
        );
        metrics.insert("top_party_names".into(), json!(leaders));
        metrics.insert(
            "top_party_share_pct".into(),
            json!(top_share.map(|v| round_dp(v, 2))),
        );
        metrics.insert(
            "unmatched_recipient_inr".into(),
            json!(round_dp(entry.unmatched_recipient_inr, 2)),
        );
        metrics.insert("undated_bond_count".into(), json!(undated));
        metrics.insert("amount_type".into(), json!("disclosed_bond_value"));
        metrics.insert("procurement_relationship_established".into(), json!(false));
        metrics.insert("disclosure_only".into(), json!(true));

        leads.push(AuditLead {
            title,
            summary,
            methodology_code: "M8".to_string(),
            entity_name: safe_company,
            jurisdiction: "Union of India".to_string(),
            fiscal_year: fy_span,
            fiscal_year_start: fy_start,
            fiscal_year_end: fy_end,
            source_locator: Some(locator),
            amount_type: Some("disclosed_bond_value".to_string()),
            monetary_exposure_inr: clamp_nonneg_finite(round_dp(eb_inr, 2)),
            severity,
            anomaly_metrics: metrics,
            rule_triggered,
            citations,
            benign_explanations: vec![
                "Electoral bond purchases disclosed under Supreme Court orders were lawful corporate political contributions made under the then-prevailing Electoral Bond Scheme notified by the Government of India.".to_string(),
                "Linking bond purchaser names to MCA CSR records relies on normalized company names because the bond file lacks CINs; a corroborating corporate identifier is required to confirm legal entity identity.".to_string(),
                "These public disclosures contain no tender awards and establish no procurement relationship, favor, or quid pro quo.".to_string(),
            ],
            suggested_authority: "Election Commission of India / Ministry of Corporate Affairs".to_string(),
            ..Default::default()
        });
    }

    leads.sort_by(|a, b| {
        b.monetary_exposure_inr
            .total_cmp(&a.monetary_exposure_inr)
            .then_with(|| a.entity_name.cmp(&b.entity_name))
            .then_with(|| a.title.cmp(&b.title))
    });
    let total_detected = leads.len();
    let max_leads = resolve_max_leads(ctx, 5);
    if total_detected > max_leads {
        leads.truncate(max_leads);
    }
    let omitted_leads = total_detected.saturating_sub(leads.len());

    let lead_note = if total_detected > leads.len() {
        format!(
            "top {} of {} neutral disclosure lead(s)",
            leads.len(),
            total_detected
        )
    } else {
        format!("{} neutral disclosure lead(s)", leads.len())
    };
    let total_entities = total_detected + cleared_entities;
    let summary_text = format!(
        "M8 scanned {} electoral bond records across {total_entities} entities (INR {} Cr in disclosed_bond_value): {lead_note}, {deduplicated_count} duplicate purchase row(s), {cleared_records} cleared record(s), {unevaluable_records} unevaluable record(s).",
        eb_rows.len(),
        format_commas_2(total_audited / INR_CRORE)
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_records));
    engine_meta.insert("deduplicated_count".into(), json!(deduplicated_count));
    engine_meta.insert("cleared_entities".into(), json!(cleared_entities));
    engine_meta.insert("distinct_entities".into(), json!(total_entities));
    engine_meta.insert("omitted_leads".into(), json!(omitted_leads));
    engine_meta.insert("amount_type".into(), json!("disclosed_bond_value"));

    Ok(EngineOutput {
        leads,
        cleared_count: cleared_records,
        unevaluable_count: unevaluable_records,
        monetary_audited_inr: clamp_nonneg_finite(round_dp(total_audited, 2)),
        omitted_leads,
        amount_type: "disclosed_bond_value".to_string(),
        engine_meta,
    })
}

#[derive(Clone, Copy)]
enum AwardInterval {
    CompanyAge,
    DisclosureGap,
}

impl AwardInterval {
    fn days(self, rec: &Record) -> Result<Option<i64>, ()> {
        let (interval_key, date_keys): (&str, &[&str]) = match self {
            Self::CompanyAge => ("company_age_days", &["incorporation_date"]),
            Self::DisclosureGap => (
                "days_between_disclosure_and_award",
                &["disclosure_date", "bond_purchase_date"],
            ),
        };
        let field = |keys: &[&str]| {
            keys.iter().find_map(|key| {
                first_non_blank_value(rec, &[*key]).filter(|v| {
                    !v.as_str().is_some_and(|s| {
                        s.trim().eq_ignore_ascii_case("NA") || s.trim().eq_ignore_ascii_case("N/A")
                    })
                })
            })
        };
        let normalize = |days: i64| {
            if !(-MAX_PLAUSIBLE_DAYS..=MAX_PLAUSIBLE_DAYS).contains(&days) {
                return Err(());
            }
            match self {
                Self::CompanyAge if days < 0 => Err(()),
                Self::CompanyAge => Ok(days),
                // A disclosure can fall on either side of the award.
                Self::DisclosureGap => Ok(days.abs()),
            }
        };
        let reported = field(&[interval_key])
            .map(|v| to_int_opt(Some(v)).ok_or(()).and_then(normalize))
            .transpose()?;
        let event_date = field(date_keys)
            .map(|v| parse_date(Some(v)).ok_or(()))
            .transpose()?;
        if reported.is_none() && event_date.is_none() {
            return Ok(None);
        }
        let award_date = field(&["award_date"])
            .map(|v| parse_date(Some(v)).ok_or(()))
            .transpose()?;
        let Some((event_date, award_date)) = event_date.zip(award_date) else {
            return Ok(reported);
        };
        let measured = normalize((award_date - event_date).num_days())?;
        if reported.is_some_and(|value| value != measured) {
            return Err(());
        }
        Ok(Some(measured))
    }
}

/// M8: Corporate-Electoral-Procurement Proximity Disclosure Lead (strictly neutral framing).
pub fn run_m8(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    let is_eb = is_electoral_bond_ledger(records);
    if let Some(fail) = digest_gate_failure_engine_output(
        "M8",
        records,
        ctx,
        if is_eb {
            "disclosed_bond_value"
        } else {
            "procurement_contract_value"
        },
    ) {
        return Ok(fail);
    }

    if is_eb {
        return run_electoral_bond_csr_disclosure(records, ctx);
    }

    let new_entity_days_cutoff = safe_int(ctx.get("new_entity_days"), 180).max(1);
    let major_contract_inr = to_float_opt(ctx.get("major_contract_inr"))
        .filter(|&v| v.is_finite() && v > 0.0)
        .unwrap_or(5_000_000.0);
    let electoral_award_cutoff = to_float_opt(ctx.get("electoral_award_cutoff_inr"))
        .filter(|&v| v.is_finite() && v > 0.0)
        .unwrap_or(50_000_000.0);

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared_count: usize = 0;
    let mut unevaluable_count: usize = 0;
    let mut deduplicated_count = 0_usize;
    let mut incompatible_date_count: usize = 0;
    let mut total_audited = 0.0_f64;

    let row_cancelled: Vec<_> = records.iter().map(record_is_cancelled_award).collect();
    let row_non_inr: Vec<_> = records.iter().map(record_is_non_inr).collect();
    let bidder_checks = bidder_checks(
        records,
        (0..records.len()).filter(|&idx| !row_cancelled[idx] && !row_non_inr[idx]),
    );
    let empty_evidence = BidderEvidence::default();

    for (idx, rec) in records.iter().enumerate() {
        if row_cancelled[idx] {
            cleared_count += 1;
            continue;
        }
        if row_non_inr[idx] {
            unevaluable_count += 1;
            continue;
        }
        let award_input = award_amount(rec);
        let award_val_valid = award_input.unwrap_or_default();
        let award_val = award_val_valid.unwrap_or(0.0);

        let fallback_tid = format!("PROX-{}", idx + 1);
        let tender_id = norm_str(rec.get("tender_id"), &fallback_tid);
        let safe_tender_id = neutralize_text(&tender_id);
        let buyer = neutralize_text(&first_nonempty_str(
            rec,
            &["buyer_name", "entity_name", "department"],
            "Public Procuring Authority",
        ));
        let vendor = neutralize_text(&first_nonempty_str(
            rec,
            &["vendor_name", "supplier_name"],
            "Awarded Corporate Entity",
        ));
        let cin = neutralize_text(&first_nonempty_str(rec, &["cin", "CIN"], "CIN-UNSPECIFIED"));
        let jurisdiction = norm_str(rec.get("jurisdiction"), "Union of India");
        let safe_jurisdiction = neutralize_text(&jurisdiction);
        let fiscal_year = norm_str(rec.get("fiscal_year"), "Unspecified");
        let safe_fiscal_year = neutralize_text(&fiscal_year);

        let age = AwardInterval::CompanyAge.days(rec);
        let date_chronology_incompatible = age.is_err();
        let company_age_days = age.unwrap_or_default();

        if date_chronology_incompatible {
            incompatible_date_count += 1;
        }

        let new_entity_flag = company_age_days
            .is_some_and(|age| age >= 0 && age < new_entity_days_cutoff)
            && award_val_valid.is_some_and(|v| v >= major_contract_inr);

        let evidence = match &bidder_checks[idx] {
            BidderCheck::Report(evidence) => evidence,
            _ => &empty_evidence,
        };
        let shared_dins = &evidence.shared_dins;
        let shared_addrs = &evidence.shared_addrs;
        let overlap_flag = evidence.overlap();

        let electoral_input =
            reported_amount(rec, &["electoral_bond_inr", "political_disclosure_inr"]);
        let electoral_amount = electoral_input.unwrap_or_default();
        let electoral_inr = electoral_amount.unwrap_or(0.0);
        let gap = AwardInterval::DisclosureGap.days(rec);
        let gap_invalid = gap.is_err();
        let days_gap = gap.unwrap_or_default();

        let disclosure_proximity_flag = electoral_inr > 0.0
            && award_val_valid.is_some_and(|v| v >= electoral_award_cutoff)
            && days_gap.is_some_and(|d| d <= 180);
        let disclosure_unmeasured = electoral_inr > 0.0
            && award_val_valid.is_some_and(|v| v >= electoral_award_cutoff)
            && days_gap.is_none();
        let award_missing_for_risk = award_val_valid.is_none()
            && (company_age_days.is_some_and(|age| age >= 0 && age < new_entity_days_cutoff)
                || (electoral_inr > 0.0 && days_gap.is_none_or(|d| d <= 180)));
        let has_any_evaluable_signal = (company_age_days.is_some()
            && !date_chronology_incompatible
            && award_val_valid.is_some())
            || matches!(bidder_checks[idx], BidderCheck::Clear)
            || (electoral_inr > 0.0 && days_gap.is_some() && award_val_valid.is_some());

        let has_lead = new_entity_flag || overlap_flag || disclosure_proximity_flag;
        if !has_lead {
            if matches!(bidder_checks[idx], BidderCheck::Deduplicated) {
                deduplicated_count += 1;
                continue;
            }
            if date_chronology_incompatible
                || gap_invalid
                || disclosure_unmeasured
                || award_input.is_err()
                || electoral_input.is_err()
                || award_missing_for_risk
                || !has_any_evaluable_signal
            {
                unevaluable_count += 1;
                continue;
            }
        }

        // Only rows that reached an actual decision contribute coverage.
        if (total_audited + award_val).is_finite() {
            total_audited += award_val;
        }
        if !has_lead {
            cleared_count += 1;
            continue;
        }
        let award_label = award_val_valid
            .map(|v| format!("INR {}", format_commas_0(v)))
            .unwrap_or_else(|| "unavailable".to_string());

        let safe_shared_dins: Vec<String> =
            shared_dins.iter().map(|d| neutralize_text(d)).collect();

        let mut signals: Vec<String> = Vec::new();
        if new_entity_flag {
            if let Some(age) = company_age_days {
                signals.push(format!(
                    "vendor_incorporated_{age}d_before_award (<{new_entity_days_cutoff}d) for INR {}",
                    format_commas_0(award_val)
                ));
            }
        }
        if overlap_flag {
            let mut overlap_parts: Vec<String> = Vec::new();
            if !safe_shared_dins.is_empty() {
                overlap_parts.push(format!("shared_DINs={}", safe_shared_dins.join(",")));
            }
            if !shared_addrs.is_empty() {
                overlap_parts.push(format!(
                    "shared_registered_address_count={}",
                    shared_addrs.len()
                ));
            }
            signals.push(format!(
                "competing_bidder_overlap({})",
                overlap_parts.join("; ")
            ));
        }
        if disclosure_proximity_flag {
            if let Some(dg) = days_gap {
                signals.push(format!(
                    "disclosed_bond_value=INR {}_within_{dg}d_of_award",
                    format_commas_0(electoral_inr)
                ));
            }
        }

        let severity = if signals.len() >= 2 || overlap_flag || award_val >= 100_000_000.0 {
            Severity::High
        } else {
            Severity::Medium
        };
        let summary = format!(
            "Corporate-Procurement Disclosure / Proximity Lead on tender {safe_tender_id} ({buyer}, {safe_jurisdiction}, {safe_fiscal_year}) involving {vendor} ({cin}, award {award_label}). Public registry cross-check notes structural disclosure signal(s): {}. This entry records factual public registry overlap for transparent eligibility verification and makes no allegation of improper conduct or quid pro quo.",
            signals.join("; ")
        );
        let r_i = safe_int(rec.get("source_row_index"), (idx + 1) as i64);
        let row_num = if r_i > 0 { r_i } else { (idx + 1) as i64 };
        let fy_opt = if fiscal_year != "Unspecified" {
            Some(safe_fiscal_year.clone())
        } else {
            None
        };

        let mut metrics = Map::new();
        metrics.insert("tender_id".into(), json!(safe_tender_id));
        metrics.insert("vendor_name".into(), json!(vendor));
        metrics.insert("cin".into(), json!(cin));
        metrics.insert(
            "award_value_inr".into(),
            json!(award_val_valid.map(|v| round_dp(v, 2))),
        );
        metrics.insert("company_age_days".into(), json!(company_age_days));
        metrics.insert(
            "date_chronology_incompatible".into(),
            json!(date_chronology_incompatible),
        );
        metrics.insert(
            "shared_dins".into(),
            json!(if overlap_flag {
                safe_shared_dins
            } else {
                Vec::new()
            }),
        );
        metrics.insert(
            "shared_address_count".into(),
            json!(if overlap_flag { shared_addrs.len() } else { 0 }),
        );
        metrics.insert(
            "disclosed_bond_value_inr".into(),
            json!(electoral_amount.map(|v| round_dp(v, 2))),
        );
        metrics.insert(
            "electoral_disclosure_inr".into(),
            json!(electoral_amount.map(|v| round_dp(v, 2))),
        );
        metrics.insert("days_between_disclosure_and_award".into(), json!(days_gap));
        metrics.insert("disclosure_only".into(), json!(true));

        let mut cit_extra = Map::new();
        cit_extra.insert("record_id".into(), json!(safe_tender_id));
        cit_extra.insert("tender_id".into(), json!(safe_tender_id));
        cit_extra.insert("row_id".into(), json!(row_num));

        leads.push(AuditLead {
            title: format!(
                "Disclosure / Proximity Lead: Corporate Registry Signal on {safe_tender_id} — {buyer}"
            ),
            summary,
            methodology_code: "M8".to_string(),
            entity_name: buyer.clone(),
            jurisdiction: safe_jurisdiction,
            fiscal_year: safe_fiscal_year,
            fiscal_year_start: fy_opt.clone(),
            fiscal_year_end: fy_opt,
            source_locator: Some(format!("row={row_num}")),
            amount_type: Some("award_value".to_string()),
            monetary_exposure_inr: clamp_nonneg_finite(round_dp(award_val, 2)),
            severity,
            anomaly_metrics: metrics,
            rule_triggered: format!(
                "MCA21 / ECI / Procurement Governance Disclosure Check ({})",
                signals.join("; ")
            ),
            citations: vec![Citation {
                source_url: safe_citation_url_opt(rec.get("source_url"))
                    .or_else(|| Some("https://mca.gov.in".to_string())),
                excerpt: Some(format!(
                    "Tender {safe_tender_id} ({vendor}, {cin}): award={award_label}; signals={}",
                    signals.join("; ")
                )),
                extra: cit_extra,
                ..Default::default()
            }],
            benign_explanations: vec![
                "A newly incorporated company may be a lawful Special Purpose Vehicle (SPV) or joint-venture subsidiary formed by established infrastructure parents meeting bid eligibility norms.".to_string(),
                "Corporate political donations disclosed through statutory electoral mechanisms are independent public acts and do not by themselves imply any link to procurement evaluation.".to_string(),
                "Shared directors across group entities or co-located corporate service offices may reflect routine corporate structures previously disclosed in conflict-of-interest filings.".to_string(),
            ],
            suggested_authority: buyer,
            ..Default::default()
        });
    }

    if records.is_empty() {
        unevaluable_count = 1;
    }

    leads.sort_by(|a, b| {
        b.monetary_exposure_inr
            .total_cmp(&a.monetary_exposure_inr)
            .then_with(|| a.entity_name.cmp(&b.entity_name))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.jurisdiction.cmp(&b.jurisdiction))
            .then_with(|| a.fiscal_year.cmp(&b.fiscal_year))
            .then_with(|| a.source_locator.cmp(&b.source_locator))
    });
    let total_detected = leads.len();
    let max_leads = resolve_max_leads(ctx, 5);
    if total_detected > max_leads {
        leads.truncate(max_leads);
    }
    let omitted_leads = total_detected.saturating_sub(leads.len());

    let lead_note = if total_detected > leads.len() {
        format!(
            "top {} of {} neutral disclosure/proximity lead(s)",
            leads.len(),
            total_detected
        )
    } else {
        format!("{} neutral disclosure/proximity lead(s)", leads.len())
    };
    let summary_text = format!(
        "M8 scanned {} corporate-procurement records (INR {} audited): {lead_note}, {deduplicated_count} duplicate overlap record(s), {cleared_count} cleared record(s), {unevaluable_count} unevaluable record(s).",
        records.len(),
        format_commas_0(total_audited)
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_count));
    engine_meta.insert("omitted_leads".into(), json!(omitted_leads));
    engine_meta.insert("deduplicated_count".into(), json!(deduplicated_count));
    engine_meta.insert(
        "incompatible_date_count".into(),
        json!(incompatible_date_count),
    );
    engine_meta.insert("amount_type".into(), json!("award_value"));

    Ok(EngineOutput {
        leads,
        cleared_count,
        unevaluable_count,
        monetary_audited_inr: clamp_nonneg_finite(round_dp(total_audited, 2)),
        omitted_leads,
        amount_type: "award_value".to_string(),
        engine_meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(val: Value) -> Record {
        val.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn numbered_bonds_count_once_and_hold_conflicting_purchases() {
        let first = rec(
            json!({"purchaser_name":"Alpha Ltd","political_party_name":"Party X","amount":300_000_000,
            "prefix":"AC","bond_number":"12345","source_row_index":7,"date_of_purchase":"2024-03-31"}),
        );
        let mut repeat = first.clone();
        repeat.insert("source_row_index".into(), json!(8));
        let mut other = repeat.clone();
        other.insert("prefix".into(), json!("BC"));
        other.insert("source_row_index".into(), json!(9));
        let mut rows = vec![first.clone(), repeat.clone(), other];
        for _ in 0..2 {
            let out = run_m8(&rows, &Context::new()).unwrap();
            assert_eq!(out.leads.len(), 1);
            assert_eq!(out.monetary_audited_inr, 600_000_000.0);
            assert_eq!(out.leads[0].source_locator.as_deref(), Some("rows=7,9"));
            assert_eq!(out.leads[0].anomaly_metrics["bond_count"], 2);
            assert_eq!(out.engine_meta["deduplicated_count"], 1);
            rows.reverse();
        }
        for change in [
            json!({"amount":200_000_000}),
            json!({"political_party_name":"Party Y"}),
            json!({"purchaser_name":"Other"}),
            json!({"date_of_purchase":"2024-04-01"}),
        ] {
            let mut conflicting = repeat.clone();
            conflicting.extend(rec(change.clone()));
            let out = run_m8(&[first.clone(), conflicting], &Context::new()).unwrap();
            assert_eq!((out.leads.len(), out.unevaluable_count), (0, 2), "{change}");
            assert_eq!(out.monetary_audited_inr, 0.0);
        }
        let out = run_m8(&[first, repeat], &Context::new()).unwrap();
        assert_eq!((out.leads.len(), out.cleared_count), (0, 1));
    }

    #[test]
    fn numbered_bonds_check_amounts_chronology_and_retain_unnumbered_purchases() {
        let row = rec(
            json!({"purchaser_name":"Alpha Ltd","amount":300_000_000,"date_of_purchase":"2023-04-12"}),
        );
        let out = run_m8(&[row.clone(), row.clone()], &Context::new()).unwrap();
        assert_eq!(out.leads[0].anomaly_metrics["bond_count"], 2);
        for change in [
            json!({"currency":"USD"}),
            json!({"Denominations":99}),
            json!({"amount":"broken","Denominations":300_000_000}),
            json!({"date_of_encashment":"2023-04-11"}),
        ] {
            let mut bad = row.clone();
            bad.extend(rec(change.clone()));
            let out = run_m8(&[bad], &Context::new()).unwrap();
            assert_eq!((out.leads.len(), out.unevaluable_count), (0, 1), "{change}");
            assert_eq!(out.monetary_audited_inr, 0.0);
        }
    }

    #[test]
    fn bond_disclosure_reports_tied_parties_and_complete_purchase_period() {
        let rows = vec![
            rec(
                json!({"purchaser_name":"Alpha Ltd","amount":300_000_000,"date_of_purchase":"2024-03-31","political_party_name":"X"}),
            ),
            rec(
                json!({"purchaser_name":"Alpha Ltd","amount":300_000_000,"date_of_purchase":"2024-04-01","political_party_name":"Y"}),
            ),
        ];
        let out = run_m8(&rows, &Context::new()).unwrap();
        let lead = &out.leads[0];
        let m = &lead.anomaly_metrics;
        assert!(m["top_party_name"].is_null());
        assert_eq!(m["top_party_names"], json!(["X", "Y"]));
        assert_eq!(m["top_party_share_pct"], json!(50.0));
        assert_eq!(lead.fiscal_year_start.as_deref(), Some("FY 2023-24"));
        assert_eq!(lead.fiscal_year_end.as_deref(), Some("FY 2024-25"));
        assert!(lead.summary.contains("tied"));
    }

    #[test]
    fn bond_disclosure_never_invents_recipients_dates_or_source_rows() {
        let rows = vec![
            rec(json!({"company_name":"Alpha Limited","csr_total":50})),
            rec(
                json!({"purchaser_name":"Alpha Ltd","amount":600_000_000,"political_party_name":"NA"}),
            ),
        ];
        let out = crate::run_engine("M8", &rows, &Context::new()).unwrap();
        let lead = &out.leads[0];
        let m = &lead.anomaly_metrics;
        assert_eq!(m["distinct_parties"], 0);
        assert!(m["top_party_name"].is_null());
        assert!(m["top_party_share_pct"].is_null());
        assert_eq!(m["unmatched_recipient_inr"], json!(600_000_000.0));
        assert_eq!(lead.fiscal_year_start, None);
        assert_eq!(lead.fiscal_year_end, None);
        assert_eq!(lead.source_locator.as_deref(), Some("rows=2"));
        assert_eq!(lead.citations[0].extra["row_id"], 2);
        assert!(!lead.summary.contains("2019-2024"));
        assert!(!lead.summary.contains("largest recipient"));
    }

    #[test]
    fn bond_disclosure_distinguishes_named_and_unmatched_money_and_dates() {
        let mut rows = vec![
            rec(
                json!({"purchaser_name":"Alpha Ltd","amount":600_000_000,"date_of_encashment":"2024-04-20"}),
            ),
            rec(
                json!({"purchaser_name":"Alpha Ltd","amount":150_000_000,"date_of_purchase":"2023-12-03","political_party_name":"Party X"}),
            ),
            rec(
                json!({"purchaser_name":"Alpha Ltd","amount":100_000_000,"date_of_purchase":"2024-02-20","political_party_name":"party   x"}),
            ),
            rec(
                json!({"purchaser_name":"Alpha Ltd","amount":150_000_000,"date_of_purchase":"2024-03-01","political_party_name":"Party Y"}),
            ),
        ];
        for _ in 0..2 {
            let out = run_m8(&rows, &Context::new()).unwrap();
            let lead = &out.leads[0];
            let m = &lead.anomaly_metrics;
            assert_eq!(m["distinct_parties"], 2);
            assert_eq!(m["top_party_name"], "Party X");
            assert_eq!(m["top_party_share_pct"], json!(25.0));
            assert_eq!(m["unmatched_recipient_inr"], json!(600_000_000.0));
            assert_eq!(m["undated_bond_count"], 1);
            assert!(lead.summary.contains("largest named recipient"));
            assert!(lead.summary.contains("60.00 Cr"));
            assert!(lead.summary.contains("3 of 4"));
            assert_eq!(lead.fiscal_year_start, None);
            assert_eq!(lead.fiscal_year_end, None);
            rows.reverse();
        }
    }

    #[test]
    fn bond_joins_validate_primary_and_candidate_identifiers() {
        let mut base = rec(
            json!({"purchaser_name":"Alpha Ltd","csr_company_name":"Alpha Limited",
            "matched_csr_cin":"L12345MH2000PLC000001","amount":500_000_000,
            "join_basis":"exact_cin","join_match_tier":"exact_cin","exact_identifier_verified":true}),
        );
        let out = run_m8(&[base.clone()], &Context::new()).unwrap();
        let m = &out.leads[0].anomaly_metrics;
        assert_eq!(m["join_basis"], "normalized_name");
        assert_eq!(m["exact_identifier_verified"], false);
        assert!(m["cin"].is_null());
        base.insert("bond_source_cin".into(), json!("l12345mh2000plc000001"));
        let out = run_m8(&[base.clone()], &Context::new()).unwrap();
        assert_eq!(
            out.leads[0].anomaly_metrics["exact_identifier_verified"],
            true
        );
        for changes in [
            json!({"bond_source_cin":"OTHER"}),
            json!({"cin":"OTHER"}),
            json!({"join_ambiguous":true,"join_candidate_cins":["L12345MH2000PLC000001","OTHER"]}),
            json!({"join_candidate_cins":["OTHER"]}),
            json!({"bond_source_cin":null,"csr_company_name":"Unrelated Company"}),
            json!({"bond_source_cin":"N/A","matched_csr_cin":"N/A","csr_company_name":"Unrelated Company"}),
        ] {
            let mut row = base.clone();
            row.extend(rec(changes.clone()));
            let out = run_m8(&[row], &Context::new()).unwrap();
            assert_eq!(
                (out.leads.len(), out.unevaluable_count, out.cleared_count),
                (0, 1, 0),
                "{changes}"
            );
            assert_eq!(out.monetary_audited_inr, 0.0);
        }
    }

    #[test]
    fn bond_joins_do_not_merge_distinct_source_ids_or_conflict_with_inline_records() {
        let first =
            rec(json!({"purchaser_name":"Alpha Ltd","amount":300_000_000,"bond_source_cin":"ID1"}));
        let mut other = first.clone();
        other.insert("bond_source_cin".into(), json!("ID2"));
        let out = run_m8(&[first.clone(), other], &Context::new()).unwrap();
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 2);
        let csr = rec(json!({"cin":"ID2","company_name":"Alpha Limited","csr_total":5}));
        let out = run_m8(&[first, csr], &Context::new()).unwrap();
        assert_eq!((out.leads.len(), out.unevaluable_count), (0, 1));
    }

    #[test]
    fn procurement_coverage_requires_an_evaluated_row_and_supported_amounts() {
        let rows = vec![
            rec(json!({"award_value_inr":80_000_000})),
            rec(json!({"award_value_inr":70_000_000,"company_age_days":-2})),
            rec(json!({"award_value_inr":60_000_000,"electoral_bond_inr":2000})),
            rec(
                json!({"award_value_inr":50_000_000,"company_age_days":500,"electoral_bond_inr":-2000}),
            ),
            rec(json!({"award_value_inr":"bad","value_inr":40_000_000,"company_age_days":10})),
            rec(json!({"award_value_inr":30_000_000,"value_inr":300_000,"company_age_days":10})),
            rec(json!({"award_value_inr":20_000_000,"company_age_days":10})),
            rec(json!({"award_value_inr":"N/A","value_inr":10_000_000,"company_age_days":500})),
        ];
        let out = run_m8(&rows, &Context::new()).unwrap();
        assert_eq!(out.monetary_audited_inr, 30_000_000.0);
        assert_eq!(
            (out.leads.len(), out.cleared_count, out.unevaluable_count),
            (1, 1, 6)
        );
    }

    #[test]
    fn procurement_coverage_distinguishes_duplicates_and_missing_amounts() {
        let a = rec(
            json!({"tender_id":"T1","vendor_name":"A","dins":"10101010","award_value_inr":1000}),
        );
        let mut b = rec(
            json!({"tender_id":"T1","vendor_name":"B","dins":"10101010","award_value_inr":1500}),
        );
        let out = run_m8(&[a, b.clone()], &Context::new()).unwrap();
        assert_eq!(out.monetary_audited_inr, 1500.0);
        assert_eq!(out.engine_meta["deduplicated_count"], 1);
        b.remove("award_value_inr");
        b.insert(
            "competing_bidders".into(),
            json!([{"name":"A","dins":"10101010"},{"name":"B","dins":"10101010"}]),
        );
        let out = run_m8(&[b.clone()], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert!(out.leads[0].anomaly_metrics["award_value_inr"].is_null());
        assert!(out.leads[0].anomaly_metrics["disclosed_bond_value_inr"].is_null());
        assert!(!out.leads[0].summary.contains("award INR 0"));
        assert!(!out.leads[0].citations[0]
            .excerpt
            .as_ref()
            .unwrap()
            .contains("award=INR 0"));
        b.insert("award_value_inr".into(), json!(0));
        let out = run_m8(&[b], &Context::new()).unwrap();
        assert_eq!(out.leads[0].anomaly_metrics["award_value_inr"], json!(0.0));
    }

    #[test]
    fn tender_scope_separates_repeat_ids_by_buyer_year_and_jurisdiction() {
        for key in ["buyer_name", "jurisdiction", "fiscal_year"] {
            let mut a = rec(
                json!({"tender_id":"R1","vendor_name":"Vendor A","director_dins":"10101010","award_value_inr":500}),
            );
            let mut b = rec(
                json!({"tender_id":"R1","vendor_name":"Vendor B","director_dins":"10101010","award_value_inr":600}),
            );
            a.insert(key.into(), json!("First"));
            b.insert(key.into(), json!("Second"));
            let out = run_m8(&[a.clone(), b.clone()], &Context::new()).unwrap();
            assert_eq!((out.leads.len(), out.unevaluable_count), (0, 2), "{key}");
            let mut c = a.clone();
            c.insert("vendor_name".into(), json!("Other A"));
            let mut d = b.clone();
            d.insert("vendor_name".into(), json!("Other B"));
            let missing = rec(
                json!({"tender_id":"R1","vendor_name":"Unassigned","director_dins":"10101010","award_value_inr":1000}),
            );
            let out = run_m8(&[a, b, c, d, missing], &Context::new()).unwrap();
            assert_eq!(out.leads.len(), 2, "{key}");
            assert_eq!(out.unevaluable_count, 1);
            assert!(out.leads.iter().all(|l| l.monetary_exposure_inr < 1000.0));
        }
    }

    #[test]
    fn tender_scope_keeps_shared_directors_on_the_participating_bids() {
        let mut rows = vec![
            rec(
                json!({"tender_id":"PROX-1","vendor_name":"Alpha","director_dins":"10101010","award_value_inr":500}),
            ),
            rec(
                json!({"tender_id":"PROX-1","vendor_name":"Beta","director_dins":"10101010","award_value_inr":600}),
            ),
            rec(
                json!({"tender_id":"PROX-1","vendor_name":"Other","director_dins":"20202020","award_value_inr":900}),
            ),
            rec(json!({"tender_id":"PROX-1","vendor_name":"No data","award_value_inr":800})),
            rec(
                json!({"tender_id":"PROX-1","vendor_name":"Only address","registered_address":"Delhi","award_value_inr":700}),
            ),
        ];
        rows.insert(
            0,
            rec(json!({"vendor_name":"Missing ID","award_value_inr":1000})),
        );
        for _ in 0..2 {
            let out = run_m8(&rows, &Context::new()).unwrap();
            assert_eq!(out.leads.len(), 1);
            assert_eq!(out.leads[0].anomaly_metrics["vendor_name"], "Beta");
            assert_eq!(out.leads[0].monetary_exposure_inr, 600.0);
            assert_eq!((out.cleared_count, out.unevaluable_count), (1, 3));
            rows.reverse();
        }
    }

    #[test]
    fn bidder_comparisons_require_two_identities_and_a_comparable_field() {
        for (left, right) in [
            (
                json!({"vendor_name":"A","dins":"N/A"}),
                json!({"vendor_name":"B","dins":"n/a"}),
            ),
            (
                json!({"vendor_name":"A","dins":"00000000"}),
                json!({"vendor_name":"B","dins":"00000000"}),
            ),
            (
                json!({"vendor_name":"A","registered_address":"-"}),
                json!({"vendor_name":"B","registered_address":"-"}),
            ),
            (
                json!({"vendor_name":"A","dins":[false,{}]}),
                json!({"vendor_name":"B","dins":[false,{}]}),
            ),
            (
                json!({"vendor_name":"A","dins":"11111111"}),
                json!({"dins":"11111111"}),
            ),
            (
                json!({"vendor_name":"A","dins":"11111111"}),
                json!({"vendor_name":"B","registered_address":"Delhi"}),
            ),
            (json!({"vendor_name":"A"}), json!({"vendor_name":"B"})),
            (
                json!({"vendor_name":"Alpha Ltd","cin":"U45200MH2018PTC111111","dins":"11111111"}),
                json!({"vendor_name":"Prior Name","cin":"u45200mh2018ptc111111","dins":"11111111"}),
            ),
            (
                json!({"vendor_name":"Alpha Ltd","cin":"U45200MH2018PTC111111","dins":"11111111"}),
                json!({"vendor_name":"Alpha Limited","dins":"11111111"}),
            ),
        ] {
            let mut flat = vec![rec(left.clone()), rec(right.clone())];
            let nested = vec![rec(json!({"competing_bidders":[left,right]}))];
            for row in &mut flat {
                row.insert("tender_id".into(), json!("T"));
            }
            for rows in [flat, nested] {
                let out = run_m8(&rows, &Context::new()).unwrap();
                assert_eq!(
                    (out.leads.len(), out.cleared_count, out.unevaluable_count),
                    (0, 0, rows.len()),
                    "{rows:?}"
                );
            }
        }
    }

    #[test]
    fn bidder_comparisons_use_valid_aliases_and_distinct_primary_ids() {
        let mut row = rec(json!({"competing_bidders":[
            {"name":"Works Limited","cin":"U45200MH2018PTC111111","dins":["NA","01111111"]},
            {"name":"Works Limited","cin":"U45200MH2019PTC222222","dins":"NA","director_dins":"01111111"}
        ]}));
        let out = run_m8(&[row.clone()], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].anomaly_metrics["shared_dins"],
            json!(["01111111"])
        );
        row.get_mut("competing_bidders").unwrap()[1]["director_dins"] = json!("02222222");
        let out = run_m8(&[row], &Context::new()).unwrap();
        assert_eq!(
            (out.leads.len(), out.cleared_count, out.unevaluable_count),
            (0, 1, 0)
        );
    }

    #[test]
    fn company_age_and_disclosure_require_consistent_whole_days() {
        for fields in [
            json!({"company_age_days":-0.2}),
            json!({"company_age_days":179.9}),
            json!({"company_age_days":10,"award_date":"invalid"}),
            json!({"company_age_days":1,"incorporation_date":"2024-03-01","award_date":"2024-01-01"}),
            json!({"company_age_days":1,"incorporation_date":"2024-02-30","award_date":"2024-03-01"}),
            json!({"company_age_days":600,"incorporation_date":"2024-02-29","award_date":"2024-03-01"}),
            json!({"company_age_days":5,"incorporation_date":"2023-01-01","award_date":"2024-01-01"}),
            json!({"electoral_bond_inr":100,"days_between_disclosure_and_award":180.2}),
            json!({"electoral_bond_inr":100,"days_between_disclosure_and_award":-1,
                "disclosure_date":"2023-01-01","award_date":"2024-01-01"}),
            json!({"electoral_bond_inr":100,"days_between_disclosure_and_award":300,
                "bond_purchase_date":"2024-01-01","award_date":"2024-01-02"}),
            json!({"electoral_bond_inr":100,"days_between_disclosure_and_award":"bad",
                "disclosure_date":"2024-01-02","award_date":"2024-01-02"}),
        ] {
            let mut row = rec(fields.clone());
            row.insert("award_value_inr".into(), json!(80_000_000));
            let out = run_m8(&[row], &Context::new()).unwrap();
            assert_eq!(
                (out.leads.len(), out.cleared_count, out.unevaluable_count),
                (0, 0, 1),
                "{fields}"
            );
        }
    }

    #[test]
    fn company_age_and_disclosure_keep_independent_signals() {
        let mut row = rec(
            json!({"company_age_days":179,"incorporation_date":"2024-01-02",
            "award_date":"2024-06-28T19:00:00Z","electoral_bond_inr":100,"award_value_inr":80_000_000,
            "days_between_disclosure_and_award":-180,"disclosure_date":"2024-12-26"}),
        );
        let check = |row: &Record, age: Value, gap: Value| {
            let out = run_m8(std::slice::from_ref(row), &Context::new()).unwrap();
            assert_eq!(out.leads.len(), 1);
            let metrics = &out.leads[0].anomaly_metrics;
            assert_eq!(metrics["company_age_days"], age);
            assert_eq!(metrics["days_between_disclosure_and_award"], gap);
            assert_eq!(
                out.leads[0].summary.contains("vendor_incorporated_"),
                age.is_number()
            );
            assert_eq!(out.leads[0].summary.contains("_within_"), gap.is_number());
        };
        check(&row, json!(179), json!(180));
        row.insert("company_age_days".into(), json!(180));
        check(&row, Value::Null, json!(180));
        row.insert("company_age_days".into(), json!("NA"));
        row.insert("days_between_disclosure_and_award".into(), json!(30));
        check(&row, json!(179), Value::Null);
    }

    #[test]
    fn negative_company_age_and_na_age_and_unmeasured_electoral_gap_are_handled_safely() {
        let records = vec![
            // Negative company age (incorporated after award) -> unevaluable, NEVER clamped to 0!
            rec(json!({
                "tender_id": "T-NEG",
                "buyer_name": "NHAI",
                "vendor_name": "Future Corp",
                "incorporation_date": "2024-06-01",
                "award_date": "2024-01-01",
                "award_value_inr": 20_000_000.0
            })),
            // "NA" company_age_days with no other evaluable signals -> unevaluable (neither age=0 nor false cleared!)
            rec(json!({
                "tender_id": "T-NA",
                "buyer_name": "NHAI",
                "vendor_name": "Unknown Age Corp",
                "company_age_days": "NA",
                "award_value_inr": 20_000_000.0
            })),
            // Electoral disclosure with missing date interval -> unevaluable, NEVER emit within_N/Ad_of_award!
            rec(json!({
                "tender_id": "T-EB-NODATE",
                "buyer_name": "NHAI",
                "vendor_name": "Donor Corp",
                "award_value_inr": 80_000_000.0,
                "electoral_bond_inr": 10_000_000.0
            })),
            // Mature company (>180d) with valid evaluable age -> genuinely cleared
            rec(json!({
                "tender_id": "T-OK",
                "buyer_name": "NHAI",
                "vendor_name": "Established Corp",
                "company_age_days": 500,
                "award_value_inr": 20_000_000.0
            })),
        ];
        let out = run_m8(&records, &Context::new()).expect("m8");
        assert!(
            out.leads.is_empty(),
            "none of these 4 rows should emit a lead"
        );
        assert_eq!(
            out.unevaluable_count, 3,
            "negative age + NA-only age + unmeasured electoral gap"
        );
        assert_eq!(
            out.cleared_count, 1,
            "established company with evaluable age cleared"
        );
        assert_eq!(
            out.engine_meta.get("incompatible_date_count"),
            Some(&json!(1))
        );
    }

    #[test]
    fn case_insensitive_vendor_no_self_overlap_and_order_independent_dedup() {
        // Same vendor with different casing must NOT self-overlap
        let self_recs = vec![
            rec(
                json!({"tender_id": "T-SELF", "vendor_name": "ABC Ltd", "director_dins": "00112233", "award_value_inr": 10_000_000.0}),
            ),
            rec(
                json!({"tender_id": "T-SELF", "vendor_name": "abc  ltd", "director_dins": "00112233", "award_value_inr": 10_000_000.0}),
            ),
        ];
        let self_out = run_m8(&self_recs, &Context::new()).expect("m8 self");
        assert!(
            self_out.leads.is_empty(),
            "same vendor in different casing must not self-overlap"
        );

        // Distinct vendors sharing DIN -> single canonical lead independent of row order
        let row_small = rec(
            json!({"tender_id": "T-OVL", "buyer_name": "PWD", "vendor_name": "Bidder Small", "director_dins": "00998877", "award_value_inr": 5_000_000.0}),
        );
        let row_big = rec(
            json!({"tender_id": "T-OVL", "buyer_name": "PWD", "vendor_name": "Bidder Big", "director_dins": "00998877", "award_value_inr": 25_000_000.0}),
        );

        let out_ab = run_m8(&[row_small.clone(), row_big.clone()], &Context::new()).expect("ab");
        let out_ba = run_m8(&[row_big, row_small], &Context::new()).expect("ba");
        assert_eq!(out_ab.leads.len(), 1);
        assert_eq!(out_ba.leads.len(), 1);
        assert_eq!(
            out_ab.leads[0].anomaly_metrics.get("vendor_name"),
            Some(&json!("Bidder Big"))
        );
        assert_eq!(
            out_ba.leads[0].anomaly_metrics.get("vendor_name"),
            Some(&json!("Bidder Big"))
        );
    }

    #[test]
    fn electoral_bond_csr_merges_metadata_without_row0_bias_and_emits_omitted_leads() {
        let records = vec![
            // Row 0 lacks bond_source_cin / explicit source_url, row 1 has them
            rec(json!({
                "purchaser_name": "ACME INFRASTRUCTURE LIMITED",
                "political_party_name": "Party X",
                "amount": 60_000_000.0,
                "date_of_purchase": "2023-04-10"
            })),
            rec(json!({
                "purchaser_name": "ACME INFRASTRUCTURE LTD",
                "political_party_name": "Party X",
                "amount": 50_000_000.0,
                "date_of_purchase": "2023-05-10",
                "bond_source_cin": "L12345MH2000PLC000001",
                "source_url": "https://eci.gov.in/eb-real"
            })),
            // Inline CSR record
            rec(json!({
                "cin": "L12345MH2000PLC000001",
                "company_name": "ACME INFRASTRUCTURE LIMITED",
                "csr_total": 10.0,
                "csr_total_rank": 42
            })),
        ];
        let out = run_m8(&records, &Context::new()).expect("m8 eb csr");
        assert_eq!(out.leads.len(), 1);
        let m = &out.leads[0].anomaly_metrics;
        assert_eq!(m.get("exact_identifier_verified"), Some(&json!(true)));
        assert_eq!(m["exact_cin_bond_count"], 1);
        assert!(out.leads[0].summary.contains("1 link by name only"));
        assert_eq!(m.get("join_basis"), Some(&json!("exact_cin")));
        assert_eq!(m.get("cin"), Some(&json!("L12345MH2000PLC000001")));
    }

    #[test]
    fn blank_purchaser_never_copies_redeeming_political_party_as_purchaser() {
        // D-12: Encashment-only rows with blank purchaser_name must never emit a lead
        // attributing the redeeming political party as the bond purchaser.
        let records = vec![
            rec(json!({
                "Name of the Political Party": "Example Political Party",
                "Date of Encashment": "2023-04-12",
                "Bond Number": "EB-1001",
                "Denominations": 600_000_000.0
            })),
            rec(json!({
                "purchaser_name": "   ",
                "political_party_name": "Example Political Party",
                "bond_number": "EB-1002",
                "amount": 500_000_000.0
            })),
        ];
        let out = run_m8(&records, &Context::new()).expect("m8 blank purchaser");
        assert!(
            out.leads.is_empty(),
            "redeeming political party must never be promoted into purchaser_name: {:?}",
            out.leads
        );
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 2);
        assert_eq!(out.engine_meta.get("unevaluable_count"), Some(&json!(2)));
        assert_eq!(out.monetary_audited_inr, 0.0);

        // Even if a CSR record happens to share a party's name, blank purchaser rows stay unevaluable.
        let mut with_csr = records;
        with_csr.push(rec(json!({
            "cin": "U99999DL2000NPL000001",
            "company_name": "Example Political Party",
            "csr_total": 10.0
        })));
        let out_csr = run_m8(&with_csr, &Context::new()).expect("m8 blank purchaser csr");
        assert!(out_csr.leads.is_empty());
        assert_eq!(out_csr.unevaluable_count, 2);
    }

    #[test]
    fn f065_counts_distinct_entities_separately_from_cleared_bond_records() {
        // One entity cleared with 3 small bonds (< 1 Cr standalone threshold), and one entity flagged with 2 bonds
        let records = vec![
            rec(
                json!({"purchaser_name": "Small Alpha Ltd", "political_party_name": "Party X", "amount": 1_000_000.0, "bond_number": "S1"}),
            ),
            rec(
                json!({"purchaser_name": "Small Alpha Ltd", "political_party_name": "Party X", "amount": 1_000_000.0, "bond_number": "S2"}),
            ),
            rec(
                json!({"purchaser_name": "Small Alpha Ltd", "political_party_name": "Party X", "amount": 1_000_000.0, "bond_number": "S3"}),
            ),
            rec(
                json!({"purchaser_name": "Large Beta Ltd", "political_party_name": "Party Y", "amount": 300_000_000.0, "bond_number": "L1"}),
            ),
            rec(
                json!({"purchaser_name": "Large Beta Ltd", "political_party_name": "Party Y", "amount": 300_000_000.0, "bond_number": "L2"}),
            ),
        ];
        let out = run_m8(&records, &Context::new()).expect("m8 f065");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.cleared_count, 3);
        let summary = out
            .engine_meta
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            summary.contains("across 2 entities"),
            "must format distinct entities (2), not leads + cleared_records (4): {summary}"
        );
        assert_eq!(out.engine_meta.get("cleared_entities"), Some(&json!(1)));
        assert_eq!(out.engine_meta.get("distinct_entities"), Some(&json!(2)));
    }

    #[test]
    fn ec11_ec12_ec18_proximity_overflow_wrong_schema_eb_date_only_and_neutrality() {
        // EC-12: extreme negative days_between_disclosure_and_award must not panic or wrap to trigger lead
        let overflow_rec = vec![rec(json!({
            "tender_id": "T-OVF",
            "buyer_name": "NHAI",
            "vendor_name": "Overflow Corp",
            "award_value_inr": 80_000_000.0,
            "electoral_bond_inr": 10_000_000.0,
            "days_between_disclosure_and_award": -1e20
        }))];
        let out_ovf = run_m8(&overflow_rec, &Context::new()).expect("m8 ec12");
        assert!(out_ovf.leads.is_empty());
        assert_eq!(out_ovf.cleared_count, 0);
        assert_eq!(out_ovf.unevaluable_count, 1);

        // EC-11: wrong-schema row -> unevaluable, NOT cleared
        let wrong_schema = vec![rec(json!({"unrelated_col": "abc"}))];
        let out_ws = run_m8(&wrong_schema, &Context::new()).expect("m8 wrong schema");
        assert!(out_ws.leads.is_empty());
        assert_eq!(out_ws.cleared_count, 0);
        assert_eq!(out_ws.unevaluable_count, 1);

        // EC-11: shared-DIN tender losing co-colliding bidder must NOT be marked cleared
        let ovl_rows = vec![
            rec(
                json!({"tender_id": "T-COLL", "buyer_name": "PWD", "vendor_name": "Bidder A", "director_dins": "11223344", "award_value_inr": 5_000_000.0}),
            ),
            rec(
                json!({"tender_id": "T-COLL", "buyer_name": "PWD", "vendor_name": "Bidder B", "director_dins": "11223344", "award_value_inr": 25_000_000.0}),
            ),
        ];
        let out_ovl = run_m8(&ovl_rows, &Context::new()).expect("m8 ovl");
        assert_eq!(out_ovl.leads.len(), 1);
        assert_eq!(out_ovl.cleared_count, 0);

        // EC-11: Electoral bond ledger with Date of Purchase only -> unevaluable, NOT cleared
        let eb_date_only = vec![rec(json!({"Date of Purchase": "2023-04-10"}))];
        let out_eb = run_m8(&eb_date_only, &Context::new()).expect("m8 eb date only");
        assert!(out_eb.leads.is_empty());
        assert_eq!(out_eb.cleared_count, 0);
        assert_eq!(out_eb.unevaluable_count, 1);

        // EC-18: CSR matched company name neutralized in summary & anomaly_metrics
        let eb_neut = vec![
            rec(json!({
                "purchaser_name": "ALPHA VENTURES LTD",
                "political_party_name": "Party X",
                "amount": 600_000_000.0,
                "bond_source_cin": "L12345MH2000PLC000099"
            })),
            rec(json!({
                "cin": "L12345MH2000PLC000099",
                "company_name": "Siphoning Ventures Ltd",
                "csr_total": 10.0
            })),
        ];
        let out_n = run_m8(&eb_neut, &Context::new()).expect("m8 ec18");
        assert_eq!(out_n.leads.len(), 1);
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(&out_n.leads[0].summary).is_empty());
        let csr_name = out_n.leads[0]
            .anomaly_metrics
            .get("matched_csr_company_name")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(csr_name).is_empty());
    }

    #[test]
    fn audit_17_cinless_csr_rows_do_not_collide_and_ambiguous_cinless_kept() {
        // #17: Two distinct companies matching CIN-less CSR rows must NOT collapse into "csr:",
        // and ambiguous CIN-less CSR matches must remain CSR-linked with join_ambiguous = true.
        let records = vec![
            rec(json!({
                "purchaser_name": "ALPHA INFRASTRUCTURE LIMITED",
                "political_party_name": "Party A",
                "amount": 600_000_000.0
            })),
            rec(json!({
                "purchaser_name": "BETA LOGISTICS LIMITED",
                "political_party_name": "Party B",
                "amount": 400_000_000.0
            })),
            rec(json!({
                "purchaser_name": "GAMMA HOLDINGS PVT LTD",
                "political_party_name": "Party C",
                "amount": 200_000_000.0
            })),
            // CIN-less CSR rows for Alpha & Beta
            rec(json!({
                "company_name": "ALPHA INFRASTRUCTURE LIMITED",
                "csr_total": 12.0
            })),
            rec(json!({
                "company_name": "BETA LOGISTICS LIMITED",
                "csr_total": 8.0
            })),
            // Two distinct CIN-less CSR rows colliding on Gamma core name
            rec(json!({
                "company_name": "GAMMA HOLDINGS INDIA LIMITED",
                "csr_total": 5.0
            })),
            rec(json!({
                "company_name": "GAMMA HOLDINGS SERVICES LIMITED",
                "csr_total": 7.0
            })),
        ];
        // Note: Gamma Holdings Pvt Ltd core_k = "gammaholdings", let's use exact strict match
        // with two slightly different punctuation variants that share strict_k so cands.len() == 2
        let mut recs = records;
        recs.truncate(5);
        recs.push(rec(json!({
            "company_name": "GAMMA HOLDINGS (PRIVATE) LIMITED",
            "csr_total": 5.0
        })));
        recs.push(rec(json!({
            "company_name": "GAMMA HOLDINGS PRIVATE LTD.",
            "csr_total": 7.0
        })));
        let out = crate::run_engine("M8", &recs, &Context::new()).expect("run_engine M8 #17");
        assert_eq!(
            out.leads.len(),
            3,
            "Alpha, Beta, and ambiguous Gamma must each produce a distinct lead (not collide into 'csr:')"
        );
        let alpha = out
            .leads
            .iter()
            .find(|l| l.entity_name.contains("ALPHA"))
            .expect("Alpha lead");
        assert!((alpha.monetary_exposure_inr - 600_000_000.0).abs() < 1.0);
        assert_eq!(
            alpha.anomaly_metrics.get("matched_csr_cin"),
            Some(&Value::Null)
        );
        let beta = out
            .leads
            .iter()
            .find(|l| l.entity_name.contains("BETA"))
            .expect("Beta lead");
        assert!((beta.monetary_exposure_inr - 400_000_000.0).abs() < 1.0);
        assert_eq!(
            beta.anomaly_metrics.get("matched_csr_cin"),
            Some(&Value::Null)
        );
        let gamma = out
            .leads
            .iter()
            .find(|l| l.entity_name.contains("GAMMA"))
            .expect("Gamma lead");
        assert_eq!(
            gamma.anomaly_metrics.get("join_ambiguous"),
            Some(&json!(true))
        );
        assert_eq!(
            gamma.anomaly_metrics.get("join_candidate_count"),
            Some(&json!(2))
        );
    }

    #[test]
    fn audit_18_supplier_name_detected_in_bidder_overlaps() {
        // #18: Rows using supplier_name (without vendor_name/cin) must not collapse to "Bidder"
        let records = vec![
            rec(json!({
                "tender_id": "T-SUP-1",
                "buyer_name": "State PWD",
                "supplier_name": "Alpha Infra Ltd",
                "director_dins": "00112233",
                "award_value_inr": 15_000_000.0
            })),
            rec(json!({
                "tender_id": "T-SUP-1",
                "buyer_name": "State PWD",
                "supplier_name": "Beta Infra Ltd",
                "director_dins": "00112233",
                "award_value_inr": 10_000_000.0
            })),
        ];
        let out = crate::run_engine("M8", &records, &Context::new()).expect("run_engine M8 #18");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.cleared_count, 0);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("shared_dins"),
            Some(&json!(["00112233"]))
        );

        // Also test competing_bidders array using supplier_name
        let nested = vec![rec(json!({
            "tender_id": "T-SUP-2",
            "buyer_name": "State PWD",
            "supplier_name": "Alpha Infra Ltd",
            "award_value_inr": 12_000_000.0,
            "competing_bidders": [
                {"supplier_name": "Alpha Infra Ltd", "registered_address": "10 MG Road, Delhi"},
                {"supplier_name": "Beta Infra Ltd", "registered_address": "10 MG Road, Delhi"}
            ]
        }))];
        let out2 =
            crate::run_engine("M8", &nested, &Context::new()).expect("run_engine M8 #18 nested");
        assert_eq!(out2.leads.len(), 1);
        assert_eq!(
            out2.leads[0].anomaly_metrics.get("shared_address_count"),
            Some(&json!(1))
        );
    }

    #[test]
    fn audit_28_and_12_missing_amounts_unevaluable_and_neutrality_lint_passes() {
        // #28: Missing/"NA" award_value_inr with young company or electoral bond must be unevaluable, not cleared
        let proc_missing = vec![
            rec(json!({
                "tender_id": "T-NA-AGE",
                "buyer_name": "NHAI",
                "vendor_name": "Young Corp",
                "company_age_days": 30,
                "award_value_inr": "NA"
            })),
            rec(json!({
                "tender_id": "T-NA-EB",
                "buyer_name": "NHAI",
                "vendor_name": "Donor Corp",
                "electoral_bond_inr": 10_000_000.0,
                "days_between_disclosure_and_award": 15
            })),
        ];
        let out_p = run_m8(&proc_missing, &Context::new()).expect("m8 #28 proc");
        assert!(out_p.leads.is_empty());
        assert_eq!(out_p.cleared_count, 0);
        assert_eq!(out_p.unevaluable_count, 2);

        // #28: Electoral bond rows with missing/"NA" amount must be unevaluable, not cleared
        let eb_missing = vec![
            rec(json!({
                "purchaser_name": "ALPHA CORP LTD",
                "political_party_name": "Party X",
                "amount": "NA"
            })),
            rec(json!({
                "purchaser_name": "BETA CORP LTD",
                "political_party_name": "Party Y"
            })),
        ];
        let out_eb = run_m8(&eb_missing, &Context::new()).expect("m8 #28 eb");
        assert!(out_eb.leads.is_empty());
        assert_eq!(out_eb.cleared_count, 0);
        assert_eq!(out_eb.unevaluable_count, 2);

        // #12: External forbidden terms in tender_id, cin, shared_dins, jurisdiction, fiscal_year
        // must pass full registry::run_engine("M8", ...) neutrality lint without crashing
        let toxic_proc = vec![
            rec(json!({
                "tender_id": "T-FRAUD-CORRUPTION-01",
                "buyer_name": "Directorate of Anti-Corruption",
                "vendor_name": "Fraud Detection Systems Pvt Ltd",
                "cin": "CIN-THEFT-001",
                "director_dins": "DIN-COLLUSION-99",
                "award_value_inr": 20_000_000.0,
                "jurisdiction": "Anti-Corruption Cell",
                "fiscal_year": "FY-BRIBE-2024"
            })),
            rec(json!({
                "tender_id": "T-FRAUD-CORRUPTION-01",
                "buyer_name": "Directorate of Anti-Corruption",
                "vendor_name": "Apex Anti-Theft Systems Pvt Ltd",
                "cin": "CIN-SCAM-002",
                "director_dins": "DIN-COLLUSION-99",
                "award_value_inr": 10_000_000.0
            })),
        ];
        let out_toxic = crate::run_engine("M8", &toxic_proc, &Context::new())
            .expect("run_engine M8 must pass neutrality lint on external tender_id/cin/dins");
        assert_eq!(out_toxic.leads.len(), 1);
        assert!(
            aiwatchdogs_core::safety::scan_forbidden_terms(&out_toxic.leads[0].jurisdiction)
                .is_empty()
        );
        assert!(
            aiwatchdogs_core::safety::scan_forbidden_terms(&out_toxic.leads[0].fiscal_year)
                .is_empty()
        );
    }

    #[test]
    fn vb_hardening_m8_routing_csr_units_determinism_urls_ist_and_corporate_filters() {
        // VB-L74: empty input -> unevaluable_count = 1
        let empty = run_m8(&[], &Context::new()).expect("m8 empty");
        assert_eq!(empty.unevaluable_count, 1);

        // VB-M112: midnight IST timestamp in UTC shifts to 2024-04-01 IST
        assert_eq!(
            parse_date(Some(&json!("2024-03-31T18:30:00.000Z"))),
            NaiveDate::from_ymd_opt(2024, 4, 1)
        );

        // VB-M115 + VB-H62 + VB-H58: Corporate record with null date_of_purchase must NOT misroute
        // to EB ledger; null director_dins must fall back to dins; USD and cancelled awards filtered;
        // hostile source_url falls back to https://mca.gov.in.
        let corp_recs = vec![
            rec(json!({
                "tender_id": "T-NULL-EB-KEY",
                "buyer_name": "State PWD",
                "vendor_name": "Alpha Builders",
                "date_of_purchase": null,
                "director_dins": null,
                "dins": "00112233",
                "award_value_inr": 15_000_000.0,
                "source_url": "javascript:alert(1)"
            })),
            rec(json!({
                "tender_id": "T-NULL-EB-KEY",
                "buyer_name": "State PWD",
                "vendor_name": "Beta Builders",
                "director_dins": "00112233",
                "award_value_inr": 10_000_000.0
            })),
            // Foreign currency USD award -> excluded as unevaluable
            rec(json!({
                "tender_id": "T-USD",
                "buyer_name": "State PWD",
                "vendor_name": "Foreign Co",
                "currency": "USD",
                "company_age_days": 10,
                "award_value_inr": 50_000_000.0
            })),
            // Cancelled award -> excluded as cleared
            rec(json!({
                "tender_id": "T-CANCELLED",
                "buyer_name": "State PWD",
                "vendor_name": "Cancelled Co",
                "award_status": "cancelled",
                "company_age_days": 10,
                "award_value_inr": 50_000_000.0
            })),
        ];
        assert!(!is_electoral_bond_ledger(&corp_recs));
        let out_corp = crate::run_engine("M8", &corp_recs, &Context::new()).expect("m8 corp");
        assert_eq!(out_corp.leads.len(), 1);
        assert_eq!(out_corp.unevaluable_count, 1, "USD row must be unevaluable");
        assert_eq!(out_corp.cleared_count, 1, "cancelled row must be cleared");
        assert_eq!(
            out_corp.leads[0].citations[0].source_url.as_deref(),
            Some("https://mca.gov.in/")
        );

        // VB-M115: CSR lookup separates Crore csr_total from Rupee line-item spent/outlay and
        // falls back when csr_total is "NA"
        let csr_recs = vec![
            rec(json!({"cin": "L1", "company_name": "Mixed Co", "csr_total": 10.0})),
            rec(json!({"cin": "L1", "company_name": "Mixed Co", "spent": 5_000_000.0})),
            rec(
                json!({"cin": "L2", "company_name": "NA Fallback Co", "csr_total": "NA", "spent": 20_000_000.0}),
            ),
        ];
        let cin_map = build_csr_lookup(&csr_recs).cin_map;
        assert!(
            (cin_map["L1"].csr_total_inr - 10.0 * INR_CRORE).abs() < 1.0,
            "must NOT add Rupee line-item spent on top of Crore csr_total"
        );
        assert!(
            (cin_map["L2"].csr_total_inr - 20_000_000.0).abs() < 1.0,
            "csr_total='NA' must fall back to spent"
        );

        // VB-M115: Order-independent EB aggregation (sorted row_indices + canonical metadata)
        // + eb_inr == 0 never emits lead even with min_disclosure_inr <= 0
        let eb_a = rec(json!({
            "source_row_index": 9,
            "purchaser_name": "ORDER TEST LTD",
            "political_party_name": "Party X",
            "amount": 300_000_000.0,
            "date_of_purchase": null,
            "Date of Purchase": "2023-04-01",
            "source_url": "https://www.eci.gov.in/b.pdf"
        }));
        let eb_b = rec(json!({
            "source_row_index": 2,
            "purchaser_name": "ORDER TEST LTD",
            "political_party_name": "Party X",
            "amount": 300_000_000.0,
            "date_of_purchase": "2023-05-01",
            "source_url": "https://www.eci.gov.in/a.pdf"
        }));
        let eb_zero = rec(json!({
            "source_row_index": 3,
            "purchaser_name": "ZERO BOND LTD",
            "political_party_name": "Party Y",
            "amount": 0.0,
            "date_of_purchase": "2023-05-01"
        }));
        let mut ctx_eb = Context::new();
        ctx_eb.insert("min_disclosure_inr".into(), json!(0.0));
        ctx_eb.insert("max_leads".into(), json!(0));
        let out_1 = run_m8(&[eb_a.clone(), eb_b.clone(), eb_zero.clone()], &ctx_eb).expect("eb1");
        let out_2 = run_m8(&[eb_b, eb_zero, eb_a], &ctx_eb).expect("eb2");
        assert_eq!(out_1.leads.len(), 1);
        assert_eq!(out_2.leads.len(), 1);
        assert_eq!(out_1.leads[0].source_locator.as_deref(), Some("rows=2,9"));
        assert_eq!(out_2.leads[0].source_locator.as_deref(), Some("rows=2,9"));
        assert_eq!(
            out_1.leads[0].citations[0].source_url,
            out_2.leads[0].citations[0].source_url
        );
    }

    #[test]
    fn vb2_l15_l17_l10_m8_has_award_false_negative_csr_and_digest_gate() {
        // VB2-AWD-L15: has_award: false must be skipped as cancelled/unawarded
        let unawarded = rec(json!({
            "vendor_name": "Fresh Shell Pvt Ltd",
            "buyer_name": "Dept of Works",
            "award_value_inr": 20_000_000.0,
            "incorporation_date": "2024-01-01",
            "award_date": "2024-01-31",
            "has_award": false
        }));
        let out_unawarded = run_m8(&[unawarded], &Context::new()).unwrap();
        assert!(
            out_unawarded.leads.is_empty(),
            "has_award: false must not emit vendor_incorporated_30d_before_award lead"
        );

        // VB2-AWD-L15: negative csr_total_inr in EB mode must clamp to 0.0
        let eb_neg_csr = rec(json!({
            "purchaser_name": "NEG CSR LTD",
            "political_party_name": "Party Z",
            "amount": 500_000_000.0,
            "date_of_purchase": "2023-05-01",
            "matched_csr_cin": "L12345MH2000PLC000001",
            "csr_company_name": "NEG CSR LTD",
            "csr_total_inr": -50_000_000.0,
            "join_basis": "exact_cin"
        }));
        let out_eb = run_m8(std::slice::from_ref(&eb_neg_csr), &Context::new()).unwrap();
        assert_eq!(out_eb.leads.len(), 1);
        assert_eq!(out_eb.leads[0].anomaly_metrics["csr_total_inr"], json!(0.0));
        assert!(!out_eb.leads[0].summary.contains("-5.00"));

        // VB2-AWD-L17: round_dp and format_commas_0 extreme floats
        assert_eq!(round_dp(1e307, 2), 1e307);
        assert!(!format_commas_0(1e40).starts_with("340,282,366"));

        // VB2-AWD-L10: direct run_m8 enforces digest gate
        let mut bad_ctx = Context::new();
        bad_ctx.insert("digest_verified".into(), json!(false));
        let bad_out = run_m8(&[eb_neg_csr], &bad_ctx).unwrap();
        assert!(bad_out.leads.is_empty());
        assert_eq!(bad_out.unevaluable_count, 1);
    }

    #[test]
    fn bond_join_rejects_partial_metadata_and_bidder_purchase_invariants_hold() {
        // 1. Standalone EB row with stray matched_csr_cin / csr_company_name without join_basis must fail closed, not clear.
        let stray_join = rec(json!({
            "purchaser_name": "ALPHA INFRA LIMITED",
            "amount": 600_000_000.0,
            "matched_csr_cin": "L12345MH2000PLC000001"
        }));
        let out_stray = run_m8(&[stray_join], &Context::new()).unwrap();
        assert_eq!(out_stray.unevaluable_count, 1);
        assert_eq!(out_stray.cleared_count, 0);

        let unmatched_conflict = rec(json!({
            "purchaser_name": "ALPHA INFRA LIMITED",
            "amount": 600_000_000.0,
            "join_basis": "unmatched",
            "exact_identifier_verified": true
        }));
        let out_conflict = run_m8(&[unmatched_conflict], &Context::new()).unwrap();
        assert_eq!(out_conflict.unevaluable_count, 1);
        assert_eq!(out_conflict.cleared_count, 0);

        // 2. Curly apostrophe / NBSP must not cause a single bidder to self-overlap; uppercase CIN must distinguish entities.
        let b1 = rec(json!({
            "tender_id": "T-ASCII-1",
            "vendor_name": "Alpha\u{2019}s Ltd",
            "director_dins": ["00012345"]
        }));
        let b2 = rec(json!({
            "tender_id": "T-ASCII-1",
            "vendor_name": "Alpha's Ltd",
            "director_dins": ["00012345"]
        }));
        let out_same = run_m8(&[b1, b2], &Context::new()).unwrap();
        assert!(out_same.leads.is_empty());

        let c1 = rec(json!({
            "tender_id": "T-CIN-CASE-1",
            "vendor_name": "Beta Works Ltd",
            "cin": "U11111MH2020PTC000001",
            "director_dins": ["00099999"],
            "award_value_inr": 20_000_000.0
        }));
        let c2 = rec(json!({
            "tender_id": "T-CIN-CASE-1",
            "vendor_name": "Beta Works Ltd",
            "CIN": "U22222MH2020PTC000002",
            "director_dins": ["00099999"],
            "award_value_inr": 20_000_000.0
        }));
        let out_cins = run_m8(&[c1, c2], &Context::new()).unwrap();
        assert_eq!(out_cins.leads.len(), 1);

        // 3. Malformed purchase date must be unevaluable; zero-rupee bond must not become largest named recipient.
        let bad_date = rec(json!({
            "purchaser_name": "BAD DATE BONDS LTD",
            "amount": 600_000_000.0,
            "date_of_purchase": "2024-03-31Tbad"
        }));
        let out_bad_date = run_m8(&[bad_date], &Context::new()).unwrap();
        assert_eq!(out_bad_date.unevaluable_count, 1);

        let real_unnamed = rec(json!({
            "purchaser_name": "ZERO PARTY TEST LTD",
            "amount": 600_000_000.0,
            "date_of_purchase": "2023-05-01"
        }));
        let zero_named = rec(json!({
            "purchaser_name": "ZERO PARTY TEST LTD",
            "political_party_name": "Phantom Party",
            "amount": 0.0,
            "date_of_purchase": "2023-05-02"
        }));
        let out_zero_party = run_m8(&[real_unnamed, zero_named], &Context::new()).unwrap();
        assert_eq!(out_zero_party.leads.len(), 1);
        assert!(!out_zero_party.leads[0].summary.contains("Phantom Party"));
        assert!(out_zero_party.leads[0]
            .summary
            .contains("No political recipient was identified."));

        // 4. Mixed CIN / CIN-less ambiguous CSR match reports actual candidate count (>=2), not "1 distinct".
        let mixed_ambig = rec(json!({
            "purchaser_name": "MIXED AMBIG LTD",
            "amount": 600_000_000.0,
            "join_basis": "normalized_name",
            "join_ambiguous": true,
            "join_candidate_count": 2,
            "join_candidate_cins": ["L11111MH2000PLC000001"],
            "join_candidate_names": ["Mixed Ambig Ltd", "Mixed Ambig Private Limited"]
        }));
        let out_ambig = run_m8(&[mixed_ambig], &Context::new()).unwrap();
        assert_eq!(out_ambig.leads.len(), 1);
        assert!(out_ambig.leads[0]
            .summary
            .contains("matches 2 distinct MCA CSR records"));
        assert!(!out_ambig.leads[0]
            .summary
            .contains("matches 1 distinct MCA CSR records"));
    }

    #[test]
    fn eng09_active_inr_award_in_awards_array_not_dropped_by_flat_awards0_and_cancelled_tender_wins(
    ) {
        // 1. Flat OCDS row with awards/0 cancelled + USD, but awards[] carries active INR award A1 -> MUST NOT be dropped!
        let flat_multi = rec(json!({
            "tender_id": "T-OCDS-MULTI",
            "buyer_name": "Assam PWD",
            "vendor_name": "Shell Infra Pvt Ltd",
            "awards/0/status": "cancelled",
            "awards/0/value/currency": "USD",
            "awards": [{
                "id": "A1",
                "status": "active",
                "value": 55_000_000.0,
                "currency": "INR",
                "value_inr": 55_000_000.0
            }],
            "award_value_inr": 55_000_000.0,
            "incorporation_date": "2024-06-01",
            "award_date": "2024-07-15"
        }));
        let out_multi = run_m8(&[flat_multi], &Context::new()).unwrap();
        assert_eq!(out_multi.leads.len(), 1);
        assert_eq!(out_multi.cleared_count, 0);
        assert_eq!(out_multi.unevaluable_count, 0);

        // 2. award_status: "active" MUST NOT shadow tender_status: "cancelled"
        let cancelled_tender = rec(json!({
            "tender_id": "T-TENDER-CANCEL",
            "buyer_name": "Assam PWD",
            "vendor_name": "Shell Infra Pvt Ltd",
            "award_status": "active",
            "tender_status": "cancelled",
            "award_value_inr": 55_000_000.0,
            "incorporation_date": "2024-06-01",
            "award_date": "2024-07-15"
        }));
        let out_cancel = run_m8(&[cancelled_tender], &Context::new()).unwrap();
        assert!(out_cancel.leads.is_empty());
        assert_eq!(out_cancel.cleared_count, 1);
    }

    #[test]
    fn eng34_uppercase_cin_preserved_in_overlap_selection_and_lead_metrics() {
        // Single MCA21 CSV row using uppercase "CIN"
        let mca_row = rec(json!({
            "tender_id": "T-MCA-UPPER",
            "buyer_name": "NHAI",
            "vendor_name": "Rapid Infra Ltd",
            "CIN": "U22222MH2020PTC000002",
            "award_value_inr": 60_000_000.0,
            "incorporation_date": "2024-05-01",
            "award_date": "2024-06-15"
        }));
        let out_single = run_m8(&[mca_row], &Context::new()).unwrap();
        assert_eq!(out_single.leads.len(), 1);
        assert_eq!(
            out_single.leads[0].anomaly_metrics["cin"],
            json!("U22222MH2020PTC000002")
        );

        // Overlap with lowercase cin U11111... vs uppercase CIN U22222... selects U11111... canonically
        let c1 = rec(json!({
            "tender_id": "T-CIN-TIE",
            "vendor_name": "Beta Works Ltd",
            "cin": "U11111MH2020PTC000001",
            "director_dins": ["00099999"],
            "award_value_inr": 20_000_000.0
        }));
        let c2 = rec(json!({
            "tender_id": "T-CIN-TIE",
            "vendor_name": "Beta Works Ltd",
            "CIN": "U22222MH2020PTC000002",
            "director_dins": ["00099999"],
            "award_value_inr": 20_000_000.0
        }));
        let out_ab = run_m8(&[c1.clone(), c2.clone()], &Context::new()).unwrap();
        let out_ba = run_m8(&[c2, c1], &Context::new()).unwrap();
        assert_eq!(out_ab.leads.len(), 1);
        assert_eq!(out_ba.leads.len(), 1);
        assert_eq!(
            out_ab.leads[0].anomaly_metrics["cin"],
            json!("U11111MH2020PTC000001")
        );
        assert_eq!(
            out_ba.leads[0].anomaly_metrics["cin"],
            json!("U11111MH2020PTC000001")
        );
    }

    #[test]
    fn eng35_eb_entity_merge_order_independent_join_basis_and_tier() {
        // 1. Strict vs core normalized name tier must always pick strict_normalized_name regardless of row order
        let csr_row = rec(json!({
            "cin": "L99999MH2005PLC000001",
            "company_name": "ACME INFRASTRUCTURE INDIA LIMITED",
            "csr_total_inr": 100_000_000.0
        }));
        let bond_strict = rec(json!({
            "purchaser_name": "ACME INFRASTRUCTURE INDIA LIMITED",
            "political_party_name": "Party A",
            "amount": 300_000_000.0,
            "date_of_purchase": "2023-05-01",
            "bond_number": "EB-S1"
        }));
        let bond_core = rec(json!({
            "purchaser_name": "ACME INFRASTRUCTURE LIMITED",
            "political_party_name": "Party A",
            "amount": 300_000_000.0,
            "date_of_purchase": "2023-05-02",
            "bond_number": "EB-C1"
        }));
        let out_sc = run_m8(
            &[csr_row.clone(), bond_strict.clone(), bond_core.clone()],
            &Context::new(),
        )
        .unwrap();
        let out_cs = run_m8(&[csr_row, bond_core, bond_strict], &Context::new()).unwrap();
        assert_eq!(out_sc.leads.len(), 1);
        assert_eq!(out_cs.leads.len(), 1);
        assert_eq!(
            out_sc.leads[0].anomaly_metrics["join_match_tier"],
            json!("strict_normalized_name")
        );
        assert_eq!(
            out_cs.leads[0].anomaly_metrics["join_match_tier"],
            json!("strict_normalized_name")
        );

        // 2. Unmatched row before CIN-less normalized_name row must promote join_basis to normalized_name
        let row_unmatched = rec(json!({
            "purchaser_name": "DELTA HOLDINGS LIMITED",
            "political_party_name": "Party B",
            "amount": 300_000_000.0,
            "date_of_purchase": "2023-05-01",
            "bond_number": "EB-U1",
            "join_basis": "unmatched",
            "join_match_tier": "none"
        }));
        let row_norm = rec(json!({
            "purchaser_name": "DELTA HOLDINGS LIMITED",
            "political_party_name": "Party B",
            "amount": 300_000_000.0,
            "date_of_purchase": "2023-05-02",
            "bond_number": "EB-N1",
            "join_basis": "normalized_name",
            "join_match_tier": "strict_normalized_name",
            "csr_company_name": "DELTA HOLDINGS LIMITED",
            "csr_total_inr": 50_000_000.0
        }));
        let out_un = run_m8(&[row_unmatched.clone(), row_norm.clone()], &Context::new()).unwrap();
        let out_nu = run_m8(&[row_norm, row_unmatched], &Context::new()).unwrap();
        assert_eq!(out_un.leads.len(), 1);
        assert_eq!(out_nu.leads.len(), 1);
        assert_eq!(
            out_un.leads[0].anomaly_metrics["join_basis"],
            json!("normalized_name")
        );
        assert_eq!(
            out_nu.leads[0].anomaly_metrics["join_basis"],
            json!("normalized_name")
        );
        assert_eq!(
            out_un.leads[0].anomaly_metrics["join_match_tier"],
            json!("strict_normalized_name")
        );
    }

    #[test]
    fn eng36_case_and_whitespace_insensitive_tender_id_groups_competing_bidders() {
        let r1 = rec(json!({
            "tender_id": "NHAI/2024/T-101",
            "vendor_name": "Bidder One Pvt Ltd",
            "director_dins": ["00112233"],
            "award_value_inr": 30_000_000.0
        }));
        let r2 = rec(json!({
            "tender_id": "  nhai/2024/t-101  ",
            "vendor_name": "Bidder Two Pvt Ltd",
            "director_dins": ["00112233"],
            "award_value_inr": 30_000_000.0
        }));
        let out = run_m8(&[r1, r2], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(
            out.leads[0].anomaly_metrics["shared_dins"],
            json!(["00112233"])
        );
    }

    #[test]
    fn eng53_eb_overflow_quarantined_and_corporate_sort_tie_breaks_deterministically() {
        // 1. Overflowing EB entity totals must be quarantined as unevaluable, never emitting >100% shares
        let b1 = rec(json!({
            "purchaser_name": "OVERFLOW CORP LTD",
            "political_party_name": "Party Alpha",
            "amount": 1.0e308,
            "date_of_purchase": "2023-05-01",
            "bond_number": "OVF-1"
        }));
        let b2 = rec(json!({
            "purchaser_name": "OVERFLOW CORP LTD",
            "political_party_name": "Party Beta",
            "amount": 1.0e308,
            "date_of_purchase": "2023-05-02",
            "bond_number": "OVF-2"
        }));
        let out_ovf = run_m8(&[b1, b2], &Context::new()).unwrap();
        assert!(out_ovf.leads.is_empty());
        assert_eq!(out_ovf.unevaluable_count, 2);
        assert_eq!(out_ovf.monetary_audited_inr, 0.0);

        // 2. Corporate M8 same-exposure/same-entity/same-title leads sort deterministically by jurisdiction/FY/locator
        let lead_b = rec(json!({
            "tender_id": "T-SAME",
            "buyer_name": "PWD",
            "vendor_name": "Shell Co",
            "jurisdiction": "Maharashtra",
            "fiscal_year": "FY 2024-25",
            "award_value_inr": 60_000_000.0,
            "incorporation_date": "2024-06-01",
            "award_date": "2024-07-01",
            "source_row_index": 20
        }));
        let lead_a = rec(json!({
            "tender_id": "T-SAME",
            "buyer_name": "PWD",
            "vendor_name": "Shell Co",
            "jurisdiction": "Assam",
            "fiscal_year": "FY 2024-25",
            "award_value_inr": 60_000_000.0,
            "incorporation_date": "2024-06-01",
            "award_date": "2024-07-01",
            "source_row_index": 10
        }));
        let mut ctx = Context::new();
        ctx.insert("max_leads".into(), json!(1));
        let out_ba = run_m8(&[lead_b.clone(), lead_a.clone()], &ctx).unwrap();
        let out_ab = run_m8(&[lead_a, lead_b], &ctx).unwrap();
        assert_eq!(out_ba.leads.len(), 1);
        assert_eq!(out_ab.leads.len(), 1);
        assert_eq!(out_ba.leads[0].jurisdiction, "Assam");
        assert_eq!(out_ab.leads[0].jurisdiction, "Assam");
    }

    #[test]
    fn ocds_zero_inr_award_and_flat_award_value_inr_not_misclassified_as_non_inr() {
        // 1. Flattened OCDS zero-value active INR award (`value: 0.0, currency: "INR", value_inr: null`)
        //    must NOT be misclassified as non-INR, so bidder-overlap checks remain active.
        let b1 = rec(json!({
            "tender_id": "T-ZERO-INR",
            "buyer_name": "Assam PWD",
            "vendor_name": "Bidder Alpha Pvt Ltd",
            "director_dins": ["00778899"],
            "awards": [{
                "id": "A1",
                "status": "active",
                "value": 0.0,
                "currency": "INR",
                "value_inr": null
            }]
        }));
        let b2 = rec(json!({
            "tender_id": "T-ZERO-INR",
            "buyer_name": "Assam PWD",
            "vendor_name": "Bidder Beta Pvt Ltd",
            "director_dins": ["00778899"],
            "award_value_inr": 20_000_000.0
        }));
        assert!(!record_is_non_inr(&b1));
        let out_overlap = run_m8(&[b1, b2], &Context::new()).unwrap();
        assert_eq!(out_overlap.leads.len(), 1);
        assert_eq!(out_overlap.unevaluable_count, 0);

        // Unconverted blank-currency OCDS award with value_inr: null remains quarantined as non-INR.
        let foreign_unconverted = rec(json!({
            "awards": [{
                "id": "AF",
                "status": "active",
                "value": 500_000.0,
                "currency": "",
                "value_inr": null
            }]
        }));
        assert!(record_is_non_inr(&foreign_unconverted));

        // 2. Flat record with currency_assumed_inr: false, empty currency, and explicit award_value_inr
        //    must NOT be treated as an unconverted non-INR raw column.
        let flat_inr = rec(json!({
            "tender_id": "T-FLAT-INR",
            "buyer_name": "NHAI",
            "vendor_name": "New Shell Infra Pvt Ltd",
            "currency_assumed_inr": false,
            "currency": "",
            "award_value_inr": 60_000_000.0,
            "incorporation_date": "2024-06-01",
            "award_date": "2024-07-15"
        }));
        assert!(!record_is_non_inr(&flat_inr));
        let out_flat = run_m8(&[flat_inr], &Context::new()).unwrap();
        assert_eq!(out_flat.leads.len(), 1);
        assert_eq!(out_flat.unevaluable_count, 0);
    }
}
