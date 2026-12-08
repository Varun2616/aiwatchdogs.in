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

use aiwatchdogs_connectors::normalize_company_name;
use aiwatchdogs_core::models::{clamp_nonneg_finite, AuditLead, Citation, Severity};
use aiwatchdogs_core::safety::sanitize_external_neutrality_text;
use chrono::{Datelike, NaiveDate};
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_engine_output, first_non_blank_value, parse_rfc3339_date_ist,
    validate_safe_citation_url,
};
use crate::{Context, EngineError, EngineOutput, Record};

const INR_CRORE: f64 = 10_000_000.0;
const MAX_PLAUSIBLE_DAYS: f64 = 365_000.0;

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

fn is_inr_or_empty_currency(val: Option<&Value>) -> bool {
    let s = val_to_clean_str(val).to_ascii_uppercase();
    s.is_empty()
        || matches!(
            s.as_str(),
            "INR" | "RS" | "RS." | "RUPEES" | "INDIAN RUPEES" | "₹"
        )
}

fn record_is_cancelled_award(rec: &Record) -> bool {
    if matches!(rec.get("has_award"), Some(Value::Bool(false))) {
        return true;
    }
    let row_status = val_to_clean_str(first_non_blank_value(
        rec,
        &[
            "award_status",
            "awards/0/status",
            "award/status",
            "Award Status",
            "tender_status",
            "status",
        ],
    ));
    if is_inactive_award_status(&row_status) {
        return true;
    }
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
        if saw_obj && !any_active {
            return true;
        }
    }
    false
}

fn record_is_non_inr(rec: &Record) -> bool {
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
            if is_inr_or_empty_currency(awd_curr) {
                any_active_inr = true;
                break;
            }
        }
        if saw_active_obj && !any_active_inr {
            return true;
        }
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

fn to_float_opt(val: Option<&Value>) -> Option<f64> {
    let v = val?;
    match v {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(s) => {
            let cleaned = s.trim().replace([',', '₹'], "").replace("INR", "");
            let cleaned = cleaned.trim();
            let low = cleaned.to_lowercase();
            if cleaned.is_empty()
                || matches!(low.as_str(), "--" | "-" | "na" | "n/a" | "null" | "none")
            {
                return None;
            }
            cleaned.parse::<f64>().ok().filter(|x| x.is_finite())
        }
    }
}

fn to_float(val: Option<&Value>, default: f64) -> f64 {
    to_float_opt(val).unwrap_or(default)
}

fn first_num_opt(rec: &Record, keys: &[&str]) -> Option<f64> {
    for key in keys {
        if let Some(v) = to_float_opt(rec.get(*key)) {
            return Some(v);
        }
    }
    None
}

fn first_num(rec: &Record, keys: &[&str], default: f64) -> f64 {
    first_num_opt(rec, keys).unwrap_or(default)
}

fn safe_int(val: Option<&Value>, default: i64) -> i64 {
    let f = to_float(val, default as f64);
    if !f.is_finite() || f < (i64::MIN as f64) || f > (i64::MAX as f64) {
        return default;
    }
    f.round() as i64
}

fn to_int_opt(val: Option<&Value>) -> Option<i64> {
    to_float_opt(val).and_then(|f| {
        if f.is_finite() && f >= (i64::MIN as f64) && f <= (i64::MAX as f64) {
            Some(f.round() as i64)
        } else {
            None
        }
    })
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

fn parse_date(val: Option<&Value>) -> Option<NaiveDate> {
    let raw = val_to_clean_str(val);
    if raw.is_empty() {
        return None;
    }
    if let Some(ist_date) = parse_rfc3339_date_ist(&raw) {
        return Some(ist_date);
    }
    let head = raw.split('T').next().unwrap_or(&raw).trim();
    for fmt in ["%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%d/%b/%Y", "%d-%b-%Y"] {
        if let Ok(dt) = NaiveDate::parse_from_str(head, fmt) {
            return Some(dt);
        }
    }
    None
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

struct BidderRef {
    vendor_name: String,
    dins: Vec<String>,
    registered_address: String,
}

fn find_bidder_overlaps(competing_bidders: &[BidderRef]) -> (Vec<String>, Vec<String>) {
    let mut din_to_vendors: HashMap<String, HashSet<String>> = HashMap::new();
    let mut addr_to_vendors: HashMap<String, HashSet<String>> = HashMap::new();

    for bidder in competing_bidders {
        let raw_vname = if bidder.vendor_name.trim().is_empty() {
            "Bidder"
        } else {
            bidder.vendor_name.trim()
        };
        let vkey = norm_ws_lower(raw_vname);
        for din in &bidder.dins {
            let din_norm = din.trim().to_uppercase();
            if !din_norm.is_empty() {
                din_to_vendors
                    .entry(din_norm)
                    .or_default()
                    .insert(vkey.clone());
            }
        }
        let addr = norm_ws_lower(&bidder.registered_address);
        if !addr.is_empty() {
            addr_to_vendors.entry(addr).or_default().insert(vkey);
        }
    }

    let mut shared_dins: Vec<String> = din_to_vendors
        .into_iter()
        .filter(|(_, vs)| vs.len() >= 2)
        .map(|(d, _)| d)
        .collect();
    shared_dins.sort();

    let mut shared_addrs: Vec<String> = addr_to_vendors
        .into_iter()
        .filter(|(_, vs)| vs.len() >= 2)
        .map(|(a, _)| a)
        .collect();
    shared_addrs.sort();

    (shared_dins, shared_addrs)
}

#[derive(Clone)]
struct CsrRecord {
    cin: String,
    company_name: String,
    csr_total_inr: f64,
    csr_rank: Option<i64>,
}

type CsrLookup = (
    HashMap<String, Vec<CsrRecord>>,
    HashMap<String, Vec<CsrRecord>>,
    HashMap<String, CsrRecord>,
);

type SampleBondTuple = (
    i64,
    String,
    f64,
    String,
    Option<NaiveDate>,
    String,
    Option<String>,
);

struct CsrAccumulator {
    cin: String,
    company_name: String,
    csr_total_crore_inr: Option<f64>,
    line_item_sum_inr: f64,
    csr_rank: Option<i64>,
}

fn build_csr_lookup(secondary_records: &[Record]) -> CsrLookup {
    let mut by_cin: BTreeMap<String, CsrAccumulator> = BTreeMap::new();
    for row in secondary_records {
        let cname = first_nonempty_str(row, &["company_name", "Company Name"], "");
        let cin = first_nonempty_str(row, &["cin", "CIN"], "").to_uppercase();
        if cname.is_empty() && cin.is_empty() {
            continue;
        }
        let key = if !cin.is_empty() {
            cin.clone()
        } else {
            cname.to_uppercase()
        };
        let rank_opt = to_int_opt(row.get("csr_total_rank")).filter(|&r| r > 0);
        let entry = by_cin.entry(key).or_insert_with(|| CsrAccumulator {
            cin: cin.clone(),
            company_name: cname.clone(),
            csr_total_crore_inr: None,
            line_item_sum_inr: 0.0,
            csr_rank: rank_opt,
        });
        // Canonicalize metadata independent of row order
        if !cname.is_empty() && (entry.company_name.is_empty() || cname < entry.company_name) {
            entry.company_name = cname;
        }
        if let Some(r) = rank_opt {
            entry.csr_rank = Some(entry.csr_rank.map_or(r, |prev| prev.min(r)));
        }
        // Strictly separate Crore-scaled company totals (`csr_total`) from Rupee line-item
        // `spent`/`outlay` sums, and allow fallback when `csr_total` is `"NA"` or non-numeric.
        if let Some(cr_val) = to_float_opt(row.get("csr_total")).filter(|&v| v >= 0.0) {
            let scaled = cr_val * INR_CRORE;
            if scaled.is_finite() {
                entry.csr_total_crore_inr = Some(
                    entry
                        .csr_total_crore_inr
                        .map_or(scaled, |prev| prev.max(scaled)),
                );
            }
        } else {
            let amt = to_float_opt(row.get("spent"))
                .filter(|&v| v > 0.0)
                .or_else(|| to_float_opt(row.get("outlay")).filter(|&v| v > 0.0))
                .unwrap_or(0.0);
            if amt > 0.0 && (entry.line_item_sum_inr + amt).is_finite() {
                entry.line_item_sum_inr += amt;
            }
        }
    }

    let mut strict_map: HashMap<String, Vec<CsrRecord>> = HashMap::new();
    let mut core_map: HashMap<String, Vec<CsrRecord>> = HashMap::new();
    let mut cin_map: HashMap<String, CsrRecord> = HashMap::new();

    for acc in by_cin.into_values() {
        let entry = CsrRecord {
            cin: acc.cin,
            company_name: acc.company_name,
            csr_total_inr: acc.csr_total_crore_inr.unwrap_or(acc.line_item_sum_inr),
            csr_rank: acc.csr_rank,
        };
        if !entry.cin.is_empty() {
            cin_map.insert(entry.cin.clone(), entry.clone());
        }
        let (strict, core) = normalize_company_name(&entry.company_name);
        if !strict.is_empty() {
            strict_map.entry(strict).or_default().push(entry.clone());
        }
        if !core.is_empty() {
            core_map.entry(core).or_default().push(entry);
        }
    }

    (strict_map, core_map, cin_map)
}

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

fn run_electoral_bond_csr_disclosure(
    records: &[Record],
    ctx: &Context,
) -> Result<EngineOutput, EngineError> {
    let mut eb_rows: Vec<&Record> = Vec::new();
    let mut inline_csr_rows: Vec<Record> = Vec::new();
    let mut already_joined = false;
    let mut unmatched_records: usize = 0;

    for rec in records {
        if is_electoral_bond_record(rec) {
            eb_rows.push(rec);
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

    let (strict_csr, core_csr, cin_csr) = if !inline_csr_rows.is_empty() {
        build_csr_lookup(&inline_csr_rows)
    } else if let Some(Value::Array(arr)) = ctx.get("secondary_records") {
        let sec_recs: Vec<Record> = arr.iter().filter_map(|v| v.as_object().cloned()).collect();
        build_csr_lookup(&sec_recs)
    } else {
        (HashMap::new(), HashMap::new(), HashMap::new())
    };

    let has_csr_mode = already_joined || !strict_csr.is_empty() || !cin_csr.is_empty();
    let min_standalone_inr = to_float_opt(ctx.get("min_disclosure_inr"))
        .filter(|&v| v.is_finite() && v > 0.0)
        .unwrap_or(50.0 * INR_CRORE);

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
        is_csr_linked: bool,
        eb_total_inr: f64,
        bond_count: usize,
        row_indices: Vec<i64>,
        party_totals: BTreeMap<String, f64>,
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

    for (idx, rec) in eb_rows.iter().enumerate() {
        let amt_opt = first_num_opt(rec, &["amount", "Denominations"]);
        let purchaser = first_nonempty_str(rec, &["purchaser_name", "Name of the Purchaser"], "");
        let party = first_nonempty_str(
            rec,
            &["political_party_name", "Name of the Political Party"],
            "Undisclosed / Unmatched Party",
        );
        // Never substitute the redeeming political party as the bond purchaser when
        // purchaser_name is absent (e.g., encashment-only rows).
        let (strict_k, core_k) = normalize_company_name(&purchaser);
        if purchaser.is_empty() || strict_k.is_empty() {
            unevaluable_records += 1;
            continue;
        }
        let Some(amt) = amt_opt.filter(|&a| a >= 0.0) else {
            unevaluable_records += 1;
            continue;
        };
        if (total_audited + amt).is_finite() {
            total_audited += amt;
        }

        let bond_source_cin = {
            let s = first_nonempty_str(rec, &["bond_source_cin", "cin"], "");
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        };
        let mut matched_csr_cin = {
            let s = norm_str(rec.get("matched_csr_cin"), "");
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        };
        let mut csr_name = {
            let s = norm_str(rec.get("csr_company_name"), "");
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        };
        let mut csr_total_inr = to_float_opt(rec.get("csr_total_inr"))
            .filter(|&v| v >= 0.0)
            .unwrap_or(0.0);
        let mut csr_rank = to_int_opt(rec.get("csr_rank"));
        let mut join_basis = {
            let s = norm_str(rec.get("join_basis"), "");
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        };
        let mut join_match_tier = {
            let s = norm_str(rec.get("join_match_tier"), "");
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        };
        let mut exact_verified = rec
            .get("exact_identifier_verified")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut join_ambiguous = rec
            .get("join_ambiguous")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut candidate_cins = as_str_list(rec.get("join_candidate_cins"));
        let mut candidate_names = as_str_list(rec.get("join_candidate_names"));

        if join_basis.is_none() && (!strict_csr.is_empty() || !cin_csr.is_empty()) {
            if let Some(m) = bond_source_cin
                .as_deref()
                .and_then(|c| cin_csr.get(&c.to_uppercase()))
            {
                matched_csr_cin = Some(m.cin.clone());
                csr_name = Some(m.company_name.clone());
                csr_total_inr = clamp_nonneg_finite(m.csr_total_inr);
                csr_rank = m.csr_rank;
                join_basis = Some("exact_cin".to_string());
                join_match_tier = Some("exact_cin".to_string());
                exact_verified = true;
                join_ambiguous = false;
                candidate_cins = vec![m.cin.clone()];
                candidate_names = vec![m.company_name.clone()];
            } else {
                let cands_opt = strict_csr.get(&strict_k).or_else(|| {
                    if core_k.len() >= 6 {
                        core_csr.get(&core_k)
                    } else {
                        None
                    }
                });
                if let Some(cands) = cands_opt {
                    if !cands.is_empty() {
                        join_basis = Some("normalized_name".to_string());
                        join_match_tier = Some(if strict_csr.contains_key(&strict_k) {
                            "strict_normalized_name".to_string()
                        } else {
                            "core_normalized_name".to_string()
                        });
                        exact_verified = false;
                        join_ambiguous = cands.len() > 1;
                        candidate_cins = cands
                            .iter()
                            .filter(|c| !c.cin.is_empty())
                            .map(|c| c.cin.clone())
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        candidate_names = cands
                            .iter()
                            .filter(|c| !c.company_name.is_empty())
                            .map(|c| c.company_name.clone())
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        if !join_ambiguous {
                            let m = &cands[0];
                            matched_csr_cin = (!m.cin.is_empty()).then(|| m.cin.clone());
                            csr_name = (!m.company_name.is_empty()).then(|| m.company_name.clone());
                            csr_total_inr = clamp_nonneg_finite(m.csr_total_inr);
                            csr_rank = m.csr_rank;
                        }
                    }
                }
            }
        }

        let is_csr_linked = matches!(
            join_basis.as_deref(),
            Some("exact_cin") | Some("normalized_name")
        ) && (matched_csr_cin.as_deref().is_some_and(|c| !c.is_empty())
            || csr_name.as_deref().is_some_and(|n| !n.is_empty())
            || !candidate_cins.is_empty()
            || !candidate_names.is_empty());

        let group_key = if let Some(cin) = matched_csr_cin.as_deref().filter(|s| !s.is_empty()) {
            format!("csr:{cin}")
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

        let entry = entities.entry(group_key).or_insert_with(|| EbEntity {
            display_name: csr_name.clone().unwrap_or_else(|| purchaser.clone()),
            bond_source_purchaser_names: BTreeSet::new(),
            bond_source_cin: bond_source_cin.clone(),
            matched_csr_cin: matched_csr_cin.clone(),
            matched_csr_company_name: csr_name.clone(),
            csr_total_inr,
            csr_rank,
            join_basis: join_basis
                .clone()
                .unwrap_or_else(|| "unmatched".to_string()),
            join_match_tier: join_match_tier
                .clone()
                .unwrap_or_else(|| "none".to_string()),
            exact_identifier_verified: exact_verified,
            join_ambiguous,
            join_candidate_cins: BTreeSet::new(),
            join_candidate_names: BTreeSet::new(),
            is_csr_linked,
            eb_total_inr: 0.0,
            bond_count: 0,
            row_indices: Vec::new(),
            party_totals: BTreeMap::new(),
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
        if exact_verified && !entry.exact_identifier_verified {
            entry.exact_identifier_verified = true;
            entry.join_basis = "exact_cin".to_string();
            entry.join_match_tier = "exact_cin".to_string();
            entry.join_ambiguous = false;
        } else if join_ambiguous && !entry.exact_identifier_verified {
            entry.join_ambiguous = true;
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

        let r_i = safe_int(rec.get("source_row_index"), (idx + 1) as i64);
        let row_idx = if r_i > 0 { r_i } else { (idx + 1) as i64 };
        entry.bond_source_purchaser_names.insert(purchaser.clone());
        entry.join_candidate_cins.extend(candidate_cins);
        entry.join_candidate_names.extend(candidate_names);
        if (entry.eb_total_inr + amt.max(0.0)).is_finite() {
            entry.eb_total_inr += amt.max(0.0);
        }
        entry.bond_count += 1;
        entry.row_indices.push(row_idx);
        let party_slot = entry.party_totals.entry(party.clone()).or_insert(0.0);
        if (*party_slot + amt.max(0.0)).is_finite() {
            *party_slot += amt.max(0.0);
        }

        let dt = parse_date(first_non_blank_value(
            rec,
            &[
                "date_of_purchase",
                "Date of Purchase",
                "date_of_encashment",
                "Date of Encashment",
            ],
        ));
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
            party,
            dt,
            purchaser,
            row_source_url,
        ));
    }

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared_records: usize = 0;
    let mut cleared_entities: usize = 0;

    for entry in entities.into_values() {
        let eb_inr = entry.eb_total_inr;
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

        let (top_party, top_party_inr) = entry
            .party_totals
            .iter()
            .max_by(|(ka, va), (kb, vb)| va.total_cmp(vb).then_with(|| ka.cmp(kb)))
            .map(|(k, v)| (k.clone(), *v))
            .unwrap_or_else(|| ("Undisclosed / Unmatched Party".to_string(), 0.0));
        let top_party_share_pct = if eb_inr > 0.0 {
            (top_party_inr / eb_inr) * 100.0
        } else {
            0.0
        };

        let (date_span, fy_start, fy_end) = match (
            entry.dates.iter().min().copied(),
            entry.dates.iter().max().copied(),
        ) {
            (Some(mn), Some(mx)) => (
                format!("{} to {}", mn.format("%Y-%m-%d"), mx.format("%Y-%m-%d")),
                indian_fy_label(mn),
                indian_fy_label(mx),
            ),
            _ => (
                "2019-2024".to_string(),
                "FY 2019-20".to_string(),
                "FY 2023-24".to_string(),
            ),
        };
        let fy_span = if fy_start != fy_end {
            format!("{fy_start} to {fy_end}")
        } else {
            fy_start.clone()
        };

        let display_name = entry
            .matched_csr_company_name
            .clone()
            .or_else(|| raw_purchasers.first().cloned())
            .unwrap_or_else(|| entry.display_name.clone());
        let safe_company = neutralize_text(&display_name);
        let safe_party = neutralize_text(&top_party);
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
                if !safe_cand_cins.is_empty() {
                    format!(
                        "Ambiguous Normalized-Name Match ({} candidate CSR CINs: {}; no CIN in electoral bond source)",
                        safe_cand_cins.len(),
                        safe_cand_cins.join(", ")
                    )
                } else {
                    format!(
                        "Ambiguous Normalized-Name Match ({} candidate CSR records: {}; no CIN recorded)",
                        safe_cand_names.len(),
                        safe_cand_names.join(", ")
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
                let (cand_cnt, cand_disp) = if !safe_cand_cins.is_empty() {
                    (safe_cand_cins.len(), safe_cand_cins.join(", "))
                } else {
                    (safe_cand_names.len(), safe_cand_names.join(", "))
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
        let summary = format!(
            "Corporate-Electoral Public Disclosure summary for {safe_company}: SBI/ECI statutory disclosures ({date_span}; bond purchaser name(s): {}; bond source CIN: {}) record {} electoral bond(s) with disclosed bond value INR {:.2} Cr across {} political recipient(s), with largest recipient {safe_party} receiving {top_party_share_pct:.1}% (INR {:.2} Cr). Join basis: {safe_join_basis} (exact_identifier_verified={exact_py}; ambiguous={ambig_py}). {csr_clause}These inputs describe statutory disclosures only — no tender award establishes a procurement relationship, and this summary makes no allegation of improper conduct, regulatory breach, or quid pro quo.",
            safe_purchasers.join(", "),
            safe_bond_source_cin.as_deref().unwrap_or("absent in bond file"),
            entry.bond_count,
            eb_inr / INR_CRORE,
            entry.party_totals.len(),
            top_party_inr / INR_CRORE,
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
        metrics.insert(
            "join_candidate_count".into(),
            json!(safe_cand_cins.len().max(safe_cand_names.len())),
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
        metrics.insert("top_party_name".into(), json!(safe_party));
        metrics.insert(
            "top_party_share_pct".into(),
            json!(round_dp(top_party_share_pct, 2)),
        );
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
            fiscal_year_start: Some(fy_start),
            fiscal_year_end: Some(fy_end),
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
        "M8 scanned {} electoral bond records across {total_entities} entities (INR {} Cr in disclosed_bond_value): {lead_note}, {cleared_records} cleared record(s), {unevaluable_records} unevaluable record(s).",
        eb_rows.len(),
        format_commas_2(total_audited / INR_CRORE)
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_records));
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
    let mut incompatible_date_count: usize = 0;
    let mut total_audited = 0.0_f64;

    let mut row_cancelled: Vec<bool> = Vec::with_capacity(records.len());
    let mut row_non_inr: Vec<bool> = Vec::with_capacity(records.len());
    let mut tender_bidders: HashMap<String, Vec<BidderRef>> = HashMap::new();
    for rec in records {
        let is_cancelled = record_is_cancelled_award(rec);
        let is_non_inr = record_is_non_inr(rec);
        row_cancelled.push(is_cancelled);
        row_non_inr.push(is_non_inr);
        if is_cancelled || is_non_inr {
            continue;
        }
        let tid = norm_str(rec.get("tender_id"), "");
        if !tid.is_empty()
            && (rec.contains_key("director_dins")
                || rec.contains_key("dins")
                || rec.contains_key("registered_address"))
        {
            let dins = as_str_list(first_non_blank_value(rec, &["director_dins", "dins"]));
            let addr = norm_str(rec.get("registered_address"), "");
            if !dins.is_empty() || !addr.is_empty() {
                tender_bidders.entry(tid).or_default().push(BidderRef {
                    vendor_name: first_nonempty_str(
                        rec,
                        &["vendor_name", "supplier_name", "cin"],
                        "Bidder",
                    ),
                    dins,
                    registered_address: addr,
                });
            }
        }
    }

    // Pre-compute overlaps & deterministic order-independent canonical winner per tender_id
    let mut row_overlaps: Vec<(Vec<String>, Vec<String>)> = Vec::with_capacity(records.len());
    let mut row_has_bidder_data: Vec<bool> = Vec::with_capacity(records.len());
    type RankKey = (f64, String, String, String);
    let mut canonical_overlap_winner: HashMap<String, (RankKey, usize)> = HashMap::new();

    for (idx, rec) in records.iter().enumerate() {
        if row_cancelled[idx] || row_non_inr[idx] {
            row_has_bidder_data.push(false);
            row_overlaps.push((Vec::new(), Vec::new()));
            continue;
        }
        let fallback_tid = format!("PROX-{}", idx + 1);
        let tid = norm_str(rec.get("tender_id"), &fallback_tid);
        let mut bidders_list: Vec<BidderRef> = Vec::new();
        if let Some(Value::Array(arr)) = rec.get("competing_bidders") {
            for item in arr {
                if let Some(obj) = item.as_object() {
                    bidders_list.push(BidderRef {
                        vendor_name: first_nonempty_str(
                            obj,
                            &["vendor_name", "supplier_name", "name", "cin"],
                            "Bidder",
                        ),
                        dins: as_str_list(first_non_blank_value(obj, &["dins", "director_dins"])),
                        registered_address: norm_str(obj.get("registered_address"), ""),
                    });
                }
            }
        } else if let Some(tb) = tender_bidders.get(&tid) {
            if tb.len() >= 2 {
                for b in tb {
                    bidders_list.push(BidderRef {
                        vendor_name: b.vendor_name.clone(),
                        dins: b.dins.clone(),
                        registered_address: b.registered_address.clone(),
                    });
                }
            }
        }

        row_has_bidder_data.push(bidders_list.len() >= 2);
        let (s_dins, s_addrs) = find_bidder_overlaps(&bidders_list);
        let has_overlap = !s_dins.is_empty() || !s_addrs.is_empty();
        row_overlaps.push((s_dins, s_addrs));

        if has_overlap {
            let raw_aw = first_num(rec, &["award_value_inr", "value_inr"], 0.0).max(0.0);
            let v_key =
                first_nonempty_str(rec, &["vendor_name", "supplier_name"], "").to_lowercase();
            let c_key = norm_str(rec.get("cin"), "").to_uppercase();
            let b_key = first_nonempty_str(rec, &["buyer_name", "entity_name", "department"], "")
                .to_lowercase();
            let rank_key: RankKey = (-raw_aw, v_key, c_key, b_key);
            let replace = match canonical_overlap_winner.get(&tid) {
                None => true,
                Some((prev, _)) => rank_key
                    .0
                    .total_cmp(&prev.0)
                    .then_with(|| rank_key.1.cmp(&prev.1))
                    .then_with(|| rank_key.2.cmp(&prev.2))
                    .then_with(|| rank_key.3.cmp(&prev.3))
                    .is_lt(),
            };
            if replace {
                canonical_overlap_winner.insert(tid, (rank_key, idx));
            }
        }
    }

    for (idx, rec) in records.iter().enumerate() {
        if row_cancelled[idx] {
            cleared_count += 1;
            continue;
        }
        if row_non_inr[idx] {
            unevaluable_count += 1;
            continue;
        }
        let award_val_opt = first_num_opt(rec, &["award_value_inr", "value_inr"]);
        let award_val_neg = award_val_opt.is_some_and(|v| v < 0.0);
        let award_val_valid = award_val_opt.filter(|&v| v >= 0.0);
        let award_val = award_val_valid.unwrap_or(0.0);
        if (total_audited + award_val).is_finite() {
            total_audited += award_val;
        }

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
        let cin = neutralize_text(&norm_str(rec.get("cin"), "CIN-UNSPECIFIED"));
        let jurisdiction = norm_str(rec.get("jurisdiction"), "Union of India");
        let safe_jurisdiction = neutralize_text(&jurisdiction);
        let fiscal_year = norm_str(rec.get("fiscal_year"), "Unspecified");
        let safe_fiscal_year = neutralize_text(&fiscal_year);

        let inc_dt = parse_date(rec.get("incorporation_date"));
        let award_dt = parse_date(rec.get("award_date"));
        let explicit_age_flt = to_float_opt(rec.get("company_age_days"));
        let mut date_chronology_incompatible = false;
        let company_age_days: Option<i64> = if let Some(age_f) = explicit_age_flt {
            if !age_f.is_finite() || age_f.abs() > MAX_PLAUSIBLE_DAYS {
                date_chronology_incompatible = true;
                None
            } else {
                let age_i = age_f.round() as i64;
                if age_i < 0 {
                    date_chronology_incompatible = true;
                }
                Some(age_i)
            }
        } else if let (Some(id), Some(ad)) = (inc_dt, award_dt) {
            let diff = (ad - id).num_days();
            if diff < 0 {
                date_chronology_incompatible = true;
            }
            Some(diff)
        } else {
            None
        };

        if date_chronology_incompatible {
            incompatible_date_count += 1;
        }

        let new_entity_flag = company_age_days
            .is_some_and(|age| age >= 0 && age < new_entity_days_cutoff)
            && award_val_valid.is_some_and(|v| v >= major_contract_inr);

        let (ref shared_dins, ref shared_addrs) = row_overlaps[idx];
        let has_row_overlap = !shared_dins.is_empty() || !shared_addrs.is_empty();
        let overlap_flag = has_row_overlap
            && canonical_overlap_winner
                .get(&tender_id)
                .is_some_and(|&(_, winner_idx)| winner_idx == idx);

        let electoral_inr = first_num(
            rec,
            &["electoral_bond_inr", "political_disclosure_inr"],
            0.0,
        )
        .max(0.0);
        let disc_dt = parse_date(first_non_blank_value(
            rec,
            &["disclosure_date", "bond_purchase_date"],
        ));
        let explicit_gap_flt = to_float_opt(rec.get("days_between_disclosure_and_award"));
        let mut gap_out_of_range = false;
        let days_gap: Option<i64> = if let Some(g) = explicit_gap_flt {
            if !g.is_finite() || g.abs() > MAX_PLAUSIBLE_DAYS {
                gap_out_of_range = true;
                None
            } else {
                Some(g.abs().round().min(i64::MAX as f64) as i64)
            }
        } else if let (Some(dd), Some(ad)) = (disc_dt, award_dt) {
            Some((ad - dd).num_days().saturating_abs())
        } else {
            None
        };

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
            || row_has_bidder_data[idx]
            || (electoral_inr > 0.0 && days_gap.is_some() && award_val_valid.is_some());

        if !(new_entity_flag || overlap_flag || disclosure_proximity_flag) {
            if has_row_overlap {
                // Losing co-colliding bidder row on a flagged tender: deduplicated, not cleared.
            } else if date_chronology_incompatible
                || gap_out_of_range
                || disclosure_unmeasured
                || award_val_neg
                || award_missing_for_risk
                || !has_any_evaluable_signal
            {
                unevaluable_count += 1;
            } else {
                cleared_count += 1;
            }
            continue;
        }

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
            "Corporate-Procurement Disclosure / Proximity Lead on tender {safe_tender_id} ({buyer}, {safe_jurisdiction}, {safe_fiscal_year}) involving {vendor} ({cin}, award INR {}). Public registry cross-check notes structural disclosure signal(s): {}. This entry records factual public registry overlap for transparent eligibility verification and makes no allegation of improper conduct or quid pro quo.",
            format_commas_0(award_val),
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
        metrics.insert("award_value_inr".into(), json!(round_dp(award_val, 2)));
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
            json!(round_dp(electoral_inr, 2)),
        );
        metrics.insert(
            "electoral_disclosure_inr".into(),
            json!(round_dp(electoral_inr, 2)),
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
                    "Tender {safe_tender_id} ({vendor}, {cin}): award=INR {}; signals={}",
                    format_commas_0(award_val),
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
        "M8 scanned {} corporate-procurement records (INR {} audited): {lead_note}, {cleared_count} cleared record(s), {unevaluable_count} unevaluable record(s).",
        records.len(),
        format_commas_0(total_audited)
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_count));
    engine_meta.insert("omitted_leads".into(), json!(omitted_leads));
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
        let (_, _, cin_map) = build_csr_lookup(&csr_recs);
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
}
