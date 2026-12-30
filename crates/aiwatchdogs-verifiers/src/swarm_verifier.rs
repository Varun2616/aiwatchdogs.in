//! Deterministic verifiers for the 3-stage AI Swarm Civic Audit Pipeline (S1 -> R1 -> X1).
//!
//! - Stage 1 (S1): `is_official_public_record_url`, `extract_allowed_domains`, `verify_source_discovery`
//! - Stage 2 (R1 2-model quorum): `verify_generalized_reading_agreement`
//! - Stage 3 (X1 cross-check): `verify_cross_check_submission`

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::LazyLock;

use aiwatchdogs_core::numbers::is_valid_comma_grouping;
use aiwatchdogs_core::safety::{
    scan_forbidden_terms, scrub_pii, scrub_pii_in_value_with_tags, validate_safe_http_url_opts,
};
use aiwatchdogs_projects::{
    decode_url_path_checked, is_disallowed_bare_public_suffix, validate_github_immutability,
    SHA256_RE,
};
use regex::Regex;
use serde_json::{json, Map, Value};
use url::Url;

#[cfg(test)]
use crate::reading_verifier::MAX_EXTRACTION_ROWS;
use crate::reading_verifier::{
    collapse_valid_digit_commas, extract_numeric_token_spans, extract_numeric_tokens,
    extract_scale_multipliers_in_text, first_nonempty_str, has_trailing_thousand_suffix,
    is_devanagari_combining_mark, norm_quote_matches_text, norm_text, normalize_reading_rows,
    round2, round4, sanitize_nul_chars_checked, to_float, try_unit_to_inr_multiplier,
    unwrap_extraction_wrapper, within_tol, DEFAULT_ABS_TOLERANCE, DEFAULT_REL_TOLERANCE,
    MAX_FORBIDDEN_TERM_SCAN_DEPTH,
};
use crate::VerificationOutcome;

pub const MAX_SWARM_DISCOVERY_SOURCES: usize = 25;
pub const MAX_EDITORIAL_INTERPRETATION_CHARS: usize = 2000;
pub const MIN_SOURCE_BYTES: i64 = 100;
pub const MAX_SOURCE_BYTES: i64 = 100 * 1024 * 1024;
const MAX_SEED_OUTCOMES: usize = 30;

static HTML_ENTITY_IN_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);")
        .expect("valid HTML_ENTITY_IN_URL_RE")
});
static METRIC_CURRENCY_OR_PCT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\b(?:rs\.?|inr|rupees?|percent|percentage|pct)\b|\b(?:rs\.?|inr)\d)")
        .expect("valid METRIC_CURRENCY_OR_PCT_RE")
});
static METRIC_PREFIX_IN_SCALE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\bin\s+(?:(?:₹|\b(?:rs\.?|inr|rupees?))\s+)?((?:(?:lakhs?|lacs?|thousands?|hundreds?)\s+(?:crores?|crs?\.?)|hundreds?\s+(?:lakhs?|lacs?)|billions?|bn\.?|crores?|crs?\.?|millions?|mn\.?|lakhs?|lacs?|thousands?|['\u{2018}\u{2019}\u{02BC}`\u{2032}]000(?:['\u{2018}\u{2019}]?s)?|000['\u{2018}\u{2019}]?s))\s*[:=\-–—]*\s*$",
    )
    .expect("valid METRIC_PREFIX_IN_SCALE_RE")
});
static METRIC_PREFIX_CURRENCY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:₹|\b(?:rs\.?|inr|rupees?))\s*[:=\-–—]*\s*$")
        .expect("valid METRIC_PREFIX_CURRENCY_RE")
});
static BENIGN_NORM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^\p{L}\p{M}\p{N}]+").expect("valid BENIGN_NORM_RE"));

static RECOVERED_POSITIVE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:recovered|recovery\s+effected|recoveries\s+effected|realised|realized)\b")
        .expect("valid RECOVERED_POSITIVE_RE")
});
// True outstanding-status signals ONLY (not audit-topic nouns like "irregular", "loss", "short levy",
// "excess expenditure", "sanctioned", "budget", "avoidable" which appear on already-recovered CAG paras, `VB-M70`).
static OUTSTANDING_SIGNAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:unrecovered|not\s+recovered|pending|outstanding|overdue|unspent|unadjusted|balance|recoverable|out\s+of|still\s+due|yet\s+to\s+be)\b",
    )
    .expect("valid OUTSTANDING_SIGNAL_RE")
});
static NEGATED_RECOVERY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(?:not|never|yet|still|remains?|remaining|failed|unable|cannot|could\s+not|couldn['’]?t|did\s+not|didn['’]?t|has\s+not|hasn['’]?t|have\s+not|haven['’]?t|had\s+not|hadn['’]?t|was\s+not|wasn['’]?t|were\s+not|weren['’]?t|is\s+not|isn['’]?t|are\s+not|aren['’]?t|won['’]?t|would\s+not|wouldn['’]?t|should\s+not|shouldn['’]?t)(?:\s+(?:yet|been|be|to\s+be|fully|completely)){0,3}\s+(?:recovered|realised|realized|effected|collected|paid|disbursed|settled|completed|refunded|adjusted)|to\s+be\s+(?:recovered|realised|realized|paid|disbursed|settled|completed|refunded|adjusted|released)|(?:partially|partly)\s+(?:recovered|realised|realized|paid|completed)|(?:non[\s-]+recovery|no\s+recovery|short\s+recovery|less\s+recovery|pending\s+recovery|awaiting\s+recovery|due\s+for\s+recovery))\b",
    )
    .expect("valid NEGATED_RECOVERY_RE")
});
static STRICT_ISO_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?Z?)?$")
        .expect("valid STRICT_ISO_DATE_RE")
});
static STRICT_FY_OR_YEAR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:fy\s*)?(?:19|20)\d{2}(?:\s*[-/–—]\s*(?:(?:19|20)?\d{2}))?$")
        .expect("valid STRICT_FY_OR_YEAR_RE")
});
static BARE_REF_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z][A-Za-z0-9._/\-]{0,31}\d[A-Za-z0-9._/\-]{0,31}$")
        .expect("valid BARE_REF_ID_RE")
});

const ALLOWED_SOURCE_CONTENT_TYPES: &[&str] = &[
    "application/pdf",
    "text/csv",
    "application/csv",
    "application/json",
    "text/plain",
    "text/html",
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/octet-stream",
];

const OFFICIAL_PUBLIC_RECORD_SUFFIXES: &[&str] =
    &[".gov.in", ".nic.in", ".parliament.in", ".sansad.in"];

const OFFICIAL_PUBLIC_RECORD_HOSTS: &[&str] = &[
    "sansad.in",
    "www.sansad.in",
    "loksabha.nic.in",
    "rajyasabha.nic.in",
    "bucketapi.rajyasabha.digital",
    "cag.gov.in",
    "www.cag.gov.in",
    "rbi.org.in",
    "www.rbi.org.in",
    "sebi.gov.in",
    "www.sebi.gov.in",
    "eci.gov.in",
    "www.eci.gov.in",
    "sci.gov.in",
    "www.sci.gov.in",
    "indiabudget.gov.in",
    "www.indiabudget.gov.in",
    "data.gov.in",
    "www.data.gov.in",
    "pib.gov.in",
    "www.pib.gov.in",
    "static.pib.gov.in",
    "prsindia.org",
    "www.prsindia.org",
    "nsearchives.nseindia.com",
    "nta.ac.in",
    "www.ibps.in",
    "ibps.in",
];

const VALID_FINDING_SEVERITIES: &[&str] = &["low", "medium", "high", "critical"];
const GITHUB_SCOPED_HOSTS: &[&str] = &[
    "raw.githubusercontent.com",
    "media.githubusercontent.com",
    "github.com",
    "www.github.com",
    "api.github.com",
    "gist.github.com",
    "gist.githubusercontent.com",
];
const DISALLOWED_ALLOWED_DOMAIN_TLDS: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "localdomain",
    "home",
    "lan",
    "corp",
    "intranet",
    "arpa",
    "invalid",
    "onion",
    "example",
    "test",
];
const VALID_SEED_OUTCOME_STATUSES: &[&str] = &[
    "sources_found",
    "checked_no_qualifying_report",
    "unreachable_or_error",
    "unchecked",
];

// Keys omitted from numeric column summation & metric pools (years/FYs are NOT additive financial amounts).
const SUM_SKIP_KEYS: &[&str] = &[
    "page",
    "line_number",
    "label",
    "verbatim_quote",
    "year",
    "fy",
    "financial_year",
    "id",
    "serial_no",
    "s_no",
];

// Keys omitted from R1 quorum field comparison (`year`/`fy`/`financial_year` ARE compared for agreement, `VB-H38`).
const QUORUM_META_SKIP_KEYS: &[&str] = &[
    "page",
    "line_number",
    "label",
    "verbatim_quote",
    "id",
    "serial_no",
    "s_no",
];

const POLARITY_FLIP_WORDS: &[&str] = &[
    "not",
    "no",
    "non",
    "never",
    "neither",
    "nor",
    "without",
    "cannot",
    "unable",
    "wasn",
    "couldn",
    "didn",
    "hasn",
    "haven",
    "hadn",
    "isn",
    "aren",
    "weren",
    "won",
    "wouldn",
    "shouldn",
    "awaiting",
    "delayed",
    "due",
    "recoverable",
    "less",
    "pending",
    "outstanding",
    "overdue",
    "unrecovered",
    "unspent",
    "unpaid",
    "unresolved",
    "unsettled",
    "unfulfilled",
    "incomplete",
    "unverified",
    "unapproved",
    "disapproved",
    "noncompliant",
    "noncompliance",
    "partially",
    "partial",
    "partly",
    "part",
    "fully",
    "full",
    "yet",
    "still",
    "remains",
    "remaining",
    "balance",
    "unadjusted",
    "unreconciled",
    "unutilized",
    "unutilised",
    "unrealized",
    "unrealised",
    "uncollected",
    "unclaimed",
    "short",
    "excess",
    "denied",
    "rejected",
    "cancelled",
    "canceled",
    "disputed",
    "failed",
    "nil",
    "none",
    "zero",
];

const X1_METRIC_SKIP_KEYS: &[&str] = &[
    "page",
    "pages",
    "fiscal_year_start",
    "fiscal_year_end",
    "year",
];
const X1_ALLOWED_FINDING_FIELDS: &[&str] = &[
    "title",
    "summary",
    "severity",
    "entity_name",
    "jurisdiction",
    "fiscal_year",
    "fiscal_year_start",
    "fiscal_year_end",
    "monetary_exposure_inr",
    "suggested_authority",
    "editorial_interpretation",
    "source_locator",
    "rule_triggered",
    "engine_version",
    "ruleset_version",
    "as_of_date",
    "methodology_code",
];

// Unified entity stopwords shared across R1 quorum and X1 entity grounding (`VB-L48`).
const ENTITY_NAME_AGREEMENT_STOPWORDS: &[&str] = &[
    "of",
    "the",
    "and",
    "for",
    "in",
    "to",
    "on",
    "at",
    "by",
    "with",
    "from",
    "ltd",
    "limited",
    "govt",
    "government",
    "state",
    "union",
    "dept",
    "department",
    "ministry",
    "office",
    "india",
    "corp",
    "corporation",
    "company",
    "board",
    "authority",
    "commission",
];

// Generic structural institutional nouns excluded from 1-token or generic-only entity matching so
// tokens like "Municipal" or "District" cannot bridge unrelated cities/entities (`VER-07`).
// Sector/domain nouns (`health`, `housing`, `education`, `power`, `water`, `police`, `rural`,
// `urban`, `works`) are intentionally kept separate in `ENTITY_SECTOR_NOUNS` so legitimate
// ministry/department variants agree cleanly while still blocking leading proper-noun bridges.
const ENTITY_GENERIC_INSTITUTIONAL_NOUNS: &[&str] = &[
    "municipal",
    "municipality",
    "district",
    "national",
    "central",
    "public",
    "directorate",
    "secretariat",
    "council",
    "hospital",
    "hospitals",
    "school",
    "schools",
    "college",
    "colleges",
    "university",
    "institute",
    "project",
    "projects",
    "scheme",
    "schemes",
    "mission",
    "programme",
    "program",
    "trust",
    "society",
    "agency",
    "bureau",
    "division",
    "circle",
    "zone",
    "block",
    "panchayat",
    "nigam",
    "parishad",
    "utility",
    "service",
    "services",
];

const ENTITY_SECTOR_NOUNS: &[&str] = &[
    "health",
    "housing",
    "education",
    "power",
    "water",
    "police",
    "rural",
    "urban",
    "works",
];

const NON_MONETARY_COL_EXACT: &[&str] = &[
    "pct",
    "percent",
    "percentage",
    "ratio",
    "rate",
    "count",
    "days",
    "months",
    "years",
    "age",
    "score",
    "index",
    "rank",
    "qty",
    "quantity",
    "unit",
    "units",
    "status",
    "status_text",
    "remarks",
    "notes",
    "entity",
    "entity_name",
    "category",
    "scheme",
    "department",
    "ministry",
    "district",
    "state",
    "jurisdiction",
    "major_head",
    "demand_no",
    "ptr",
    "schools",
    "teachers",
    "students",
    "bids",
    "bidders",
    "posts",
    "vacancies",
    "cases",
    "inmates",
    "prisoners",
    "undertrials",
    "candidates",
    "beds",
    "km",
    "beneficiaries",
    "deaths",
    "deaths_reported",
    "families",
    "workers",
    "persons",
    "tenders",
    "contracts",
    "projects",
    "hospitals",
    "villages",
    "firs",
    "accidents",
    "stations",
];

const NON_MONETARY_COL_SUFFIXES: &[&str] = &[
    "_pct",
    "_percent",
    "_percentage",
    "_ratio",
    "_rate",
    "_count",
    "_days",
    "_months",
    "_years",
    "_age",
    "_score",
    "_index",
    "_rank",
    "_no",
    "_number",
    "_code",
    "_id",
    "_qty",
    "_quantity",
    "_km",
    "_schools",
    "_teachers",
    "_students",
    "_bids",
    "_bidders",
    "_ptr",
    "_share",
    "_posts",
    "_vacancies",
    "_cases",
    "_inmates",
    "_prisoners",
    "_undertrials",
    "_candidates",
    "_beds",
    "_beneficiaries",
    "_deaths",
    "_families",
    "_workers",
    "_persons",
    "_tenders",
    "_contracts",
    "_projects",
    "_hospitals",
    "_villages",
    "_firs",
    "_accidents",
    "_stations",
    "_spots",
    "_identified",
    "_rectified",
    "_reported",
];

// Hard non-monetary unit/ratio/count/identifier tokens that disqualify a column from `inr_pool`
// anywhere in its `_`-delimited tokens unless `col_name_inr_multiplier` explicitly names a currency unit (`VB2-AWD-H18`).
const HARD_NON_MONETARY_COL_TOKENS: &[&str] = &[
    "pct",
    "percent",
    "percentage",
    "ratio",
    "rate",
    "share",
    "ptr",
    "count",
    "counts",
    "cnt",
    "num",
    "number",
    "numbers",
    "nos",
    "no",
    "qty",
    "quantity",
    "km",
    "kms",
    "sqkm",
    "hectare",
    "hectares",
    "acre",
    "acres",
    "mw",
    "kw",
    "kwh",
    "ton",
    "tons",
    "tonne",
    "tonnes",
    "mt",
    "kg",
    "litre",
    "litres",
    "liter",
    "liters",
    "rank",
    "score",
    "index",
    "page",
    "pages",
    "row",
    "rows",
    "line",
    "lines",
    "serial",
    "code",
    "id",
    "ids",
    "age",
    "hour",
    "hours",
    "minute",
    "minutes",
];

// Non-monetary headcount/entity/event/status/time tokens: whenever any appears in a column name,
// bare ambiguous stems (`total`, `sanctioned`, `shortfall`, `actual`, `claims`, `value`, `balance`,
// `excess`, `plan`, etc.) are disqualified from `inr_pool` (`VB2-AWD-H18`).
const NON_MONETARY_ENTITY_COL_TOKENS: &[&str] = &[
    "post",
    "posts",
    "vacancy",
    "vacancies",
    "vacant",
    "doctor",
    "doctors",
    "nurse",
    "nurses",
    "specialist",
    "specialists",
    "teacher",
    "teachers",
    "faculty",
    "professor",
    "professors",
    "judge",
    "judges",
    "magistrate",
    "magistrates",
    "officer",
    "officers",
    "constable",
    "constables",
    "inspector",
    "inspectors",
    "personnel",
    "staff",
    "employee",
    "employees",
    "worker",
    "workers",
    "labourer",
    "labourers",
    "laborer",
    "laborers",
    "student",
    "students",
    "pupil",
    "pupils",
    "candidate",
    "candidates",
    "applicant",
    "applicants",
    "examinee",
    "examinees",
    "beneficiary",
    "beneficiaries",
    "inmate",
    "inmates",
    "prisoner",
    "prisoners",
    "undertrial",
    "undertrials",
    "convict",
    "convicts",
    "detainee",
    "detainees",
    "person",
    "persons",
    "people",
    "citizen",
    "citizens",
    "patient",
    "patients",
    "family",
    "families",
    "household",
    "households",
    "farmer",
    "farmers",
    "voter",
    "voters",
    "bidder",
    "bidders",
    "vendor",
    "vendors",
    "supplier",
    "suppliers",
    "contractor",
    "contractors",
    "death",
    "deaths",
    "fatality",
    "fatalities",
    "injury",
    "injuries",
    "casualty",
    "casualties",
    "birth",
    "births",
    "enrollment",
    "enrolment",
    "enrolled",
    "appeared",
    "qualified",
    "selected",
    "appointed",
    "recruited",
    "manpower",
    "strength",
    "headcount",
    "seat",
    "seats",
    "intake",
    "case",
    "cases",
    "fir",
    "firs",
    "complaint",
    "complaints",
    "petition",
    "petitions",
    "appeal",
    "appeals",
    "suit",
    "suits",
    "trial",
    "trials",
    "hearing",
    "hearings",
    "order",
    "orders",
    "notice",
    "notices",
    "exam",
    "exams",
    "test",
    "tests",
    "shift",
    "shifts",
    "paper",
    "papers",
    "rti",
    "rtis",
    "application",
    "applications",
    "request",
    "requests",
    "query",
    "queries",
    "grievance",
    "grievances",
    "assurance",
    "assurances",
    "question",
    "questions",
    "para",
    "paras",
    "paragraph",
    "paragraphs",
    "audits",
    "audited",
    "inspection",
    "inspections",
    "accident",
    "accidents",
    "incident",
    "incidents",
    "crash",
    "crashes",
    "violation",
    "violations",
    "offence",
    "offences",
    "offense",
    "offenses",
    "challan",
    "challans",
    "bids",
    "tenders",
    "contracts",
    "works",
    "projects",
    "schemes",
    "claims",
    "bed",
    "beds",
    "school",
    "schools",
    "college",
    "colleges",
    "university",
    "universities",
    "classroom",
    "classrooms",
    "hospital",
    "hospitals",
    "phc",
    "phcs",
    "chc",
    "chcs",
    "clinic",
    "clinics",
    "centre",
    "centres",
    "center",
    "centers",
    "ward",
    "wards",
    "station",
    "stations",
    "thana",
    "thanas",
    "court",
    "courts",
    "bench",
    "benches",
    "jail",
    "jails",
    "prison",
    "prisons",
    "village",
    "villages",
    "districts",
    "block",
    "blocks",
    "panchayat",
    "panchayats",
    "town",
    "towns",
    "city",
    "cities",
    "states",
    "toilet",
    "toilets",
    "house",
    "houses",
    "dwelling",
    "dwellings",
    "connection",
    "connections",
    "tap",
    "taps",
    "road",
    "roads",
    "highway",
    "highways",
    "bridge",
    "bridges",
    "spot",
    "spots",
    "blackspot",
    "blackspots",
    "train",
    "trains",
    "coach",
    "coaches",
    "bus",
    "buses",
    "vehicle",
    "vehicles",
    "meter",
    "meters",
    "unit",
    "units",
    "machine",
    "machines",
    "equipment",
    "sample",
    "samples",
    "site",
    "sites",
    "plant",
    "plants",
    "well",
    "wells",
    "pump",
    "pumps",
    "pond",
    "ponds",
    "passenger",
    "passengers",
    "production",
    "output",
    "coal",
    "ore",
    "mineral",
    "minerals",
    "grain",
    "grains",
    "rice",
    "wheat",
    "steel",
    "cement",
    "iron",
    "bauxite",
    "cargo",
    "freight",
    "traffic",
    "trip",
    "trips",
    "journey",
    "journeys",
    "flight",
    "flights",
    "parcel",
    "parcels",
    "user",
    "users",
    "subscriber",
    "subscribers",
    "card",
    "cards",
    "certificate",
    "certificates",
    "license",
    "licenses",
    "licence",
    "licences",
    "permit",
    "permits",
    "tree",
    "trees",
    "sapling",
    "saplings",
    "animal",
    "animals",
    "cattle",
    "livestock",
    "day",
    "days",
    "week",
    "weeks",
    "month",
    "months",
    "year",
    "years",
    "fy",
    "filed",
    "disposed",
    "settled",
    "rejected",
    "approved",
    "completed",
    "identified",
    "rectified",
    "reported",
    "registered",
    "issued",
    "conducted",
    "cancelled",
    "postponed",
    "filled",
    "inposition",
    "position",
    "elector",
    "electors",
    "population",
    "roll",
    "onroll",
    "assessed",
    "compliant",
    "noncompliant",
    "working",
    "regular",
    "temporary",
    "persondays",
    "mandays",
];

// Domain/scope singular nouns and status adjectives that commonly qualify financial stems
// (e.g. `contract_value_crore`, `tender_value_lakh`, `scheme_allocation_crore`, `audit_loss_crore`,
// `pending_dues_crore`, `available_balance_crore`, `project_shortfall_crore`). They do NOT block
// `FINANCIAL_COL_STEMS`, while still preventing unscaled generic combos (`total_pending`,
// `total_required`, `total_planned`, `total_available`) from entering `inr_pool` (`VER-05`/`VER-06`).
const SCOPE_OR_STATUS_MODIFIER_TOKENS: &[&str] = &[
    "contract",
    "tender",
    "bid",
    "work",
    "project",
    "scheme",
    "state",
    "district",
    "audit",
    "claim",
    "pending",
    "planned",
    "required",
    "available",
];

// Unambiguous monetary column stems that remain monetary even alongside entity/time qualifiers
// (e.g., `project_cost`, `claims_amount`, `fy_2023_24_expenditure`, `school_budget`).
const STRONG_MONETARY_COL_STEMS: &[&str] = &[
    "amount",
    "amt",
    "be",
    "re",
    "budget",
    "revenue",
    "capital",
    "spent",
    "spend",
    "spending",
    "expenditure",
    "exp",
    "disbursed",
    "disbursement",
    "outlay",
    "grant",
    "grants",
    "cost",
    "costs",
    "exposure",
    "unspent",
    "arrears",
    "penalty",
    "penalties",
    "fine",
    "fines",
    "royalty",
    "cess",
    "tax",
    "fund",
    "funds",
    "deposit",
    "emd",
    "fee",
    "fees",
    "price",
    "refund",
    "subsidy",
    "loan",
    "loans",
    "debt",
    "deficit",
    "surplus",
    "receipt",
    "receipts",
    "income",
    "turnover",
    "tariff",
    "compensation",
    "payment",
    "payments",
    "billed",
    "billing",
    "invoiced",
    "invoice",
    "salary",
    "wage",
    "wages",
    "stipend",
];

// Legitimate financial stems that pair cleanly with scope/status modifiers (`contract_value_crore`,
// `scheme_allocation_crore`, `audit_loss_crore`, `pending_dues_crore`, `available_balance_crore`,
// `project_shortfall_crore`) while still being disqualified by pure physical/count nouns
// (`doctors_shortfall`, `teachers_shortfall`, `coal_shortfall_lakh`, `works_shortfall_lakh`).
const FINANCIAL_COL_STEMS: &[&str] = &[
    "value",
    "allocation",
    "allocated",
    "loss",
    "losses",
    "recovery",
    "recovered",
    "unrecovered",
    "shortfall",
    "shortfalls",
    "overrun",
    "overruns",
    "dues",
    "due",
    "payable",
    "balance",
    "outstanding",
    "saving",
    "savings",
    "realised",
    "realized",
    "utilisation",
    "utilization",
    "utilised",
    "utilized",
    "collection",
    "collected",
    "provision",
    "charged",
    "voted",
];

// Generic stems admitted into unscaled `inr_pool` ONLY when no physical/count noun AND no
// scope/status modifier token is present (e.g., `total`, `sanctioned`, `actual`).
const AMBIGUOUS_MONETARY_COL_STEMS: &[&str] = &[
    "actual",
    "actuals",
    "revised",
    "total",
    "sanction",
    "sanctioned",
    "released",
    "excess",
    "paid",
    "estimate",
    "estimates",
    "variance",
    "plan",
];

fn is_github_family_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    h == "github.com"
        || h.ends_with(".github.com")
        || h == "githubusercontent.com"
        || h.ends_with(".githubusercontent.com")
}

fn canonical_github_host(host: &str) -> String {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    if h == "www.github.com" {
        "github.com".to_string()
    } else {
        h.to_string()
    }
}

fn extract_raw_path_and_query(raw: &str) -> (String, String) {
    let after_scheme = raw.split_once("://").map(|(_, r)| r).unwrap_or(raw);
    let no_frag = after_scheme
        .split_once('#')
        .map(|(a, _)| a)
        .unwrap_or(after_scheme);
    let (auth_and_path, query) = no_frag.split_once('?').unwrap_or((no_frag, ""));
    let path = auth_and_path
        .find(['/', '\\'])
        .map(|i| auth_and_path[i..].to_string())
        .unwrap_or_default();
    (path, query.to_string())
}

fn extract_github_scope_from_decoded_path(
    canon_host: &str,
    decoded_path: &str,
) -> Option<(String, String)> {
    let segs: Vec<&str> = decoded_path
        .split('/')
        .filter(|seg| !seg.is_empty())
        .collect();
    if segs.iter().any(|s| matches!(*s, "." | "..")) {
        return None;
    }
    match canon_host {
        "api.github.com" => {
            if segs.len() >= 3 && segs[0].eq_ignore_ascii_case("repos") {
                Some((segs[1].to_ascii_lowercase(), segs[2].to_ascii_lowercase()))
            } else {
                None
            }
        }
        "media.githubusercontent.com" => {
            if segs.len() >= 3 && segs[0].eq_ignore_ascii_case("media") {
                Some((segs[1].to_ascii_lowercase(), segs[2].to_ascii_lowercase()))
            } else {
                None
            }
        }
        "github.com"
        | "raw.githubusercontent.com"
        | "gist.github.com"
        | "gist.githubusercontent.com" => {
            if segs.len() >= 2 {
                Some((segs[0].to_ascii_lowercase(), segs[1].to_ascii_lowercase()))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_github_repo_scope(raw: &str) -> Option<(String, String, String)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.contains("://") {
        let parsed = Url::parse(s).ok()?;
        let host = parsed
            .host_str()?
            .trim()
            .to_ascii_lowercase()
            .trim_end_matches('.')
            .to_string();
        if !GITHUB_SCOPED_HOSTS.contains(&host.as_str()) {
            return None;
        }
        let canon_host = canonical_github_host(&host);
        let (raw_path, _) = extract_raw_path_and_query(s);
        let dec_raw = decode_url_path_checked(&raw_path, 4).ok()?;
        let dec_parsed = decode_url_path_checked(parsed.path(), 4).ok()?;
        let scope_raw = extract_github_scope_from_decoded_path(&canon_host, &dec_raw)?;
        let scope_parsed = extract_github_scope_from_decoded_path(&canon_host, &dec_parsed)?;
        if scope_raw != scope_parsed {
            return None;
        }
        Some((canon_host, scope_raw.0, scope_raw.1))
    } else {
        // Strip `#fragment` and `?query` on schemeless entries like `github.com/org/repo?tab=readme` (`VB-I14`).
        let no_frag = s.split_once('#').map(|(a, _)| a).unwrap_or(s);
        let no_query = no_frag.split_once('?').map(|(a, _)| a).unwrap_or(no_frag);
        let (host_part, rest) = no_query.split_once('/')?;
        let host = host_part
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
            .trim_end_matches('.')
            .to_string();
        if !GITHUB_SCOPED_HOSTS.contains(&host.as_str()) {
            return None;
        }
        let canon_host = canonical_github_host(&host);
        let dec_path = decode_url_path_checked(&format!("/{rest}"), 4).ok()?;
        let (owner, repo) = extract_github_scope_from_decoded_path(&canon_host, &dec_path)?;
        Some((canon_host, owner, repo))
    }
}

fn normalize_domain(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return String::new();
    }
    if s.contains("://") {
        Url::parse(&s)
            .ok()
            .and_then(|u| {
                u.host_str()
                    .map(|h| h.trim().trim_end_matches('.').to_string())
            })
            .unwrap_or_default()
    } else {
        let no_frag = s.split_once('#').map(|(a, _)| a).unwrap_or(&s);
        let no_query = no_frag.split_once('?').map(|(a, _)| a).unwrap_or(no_frag);
        no_query
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('.')
            .to_string()
    }
}

fn is_valid_allowed_domain_host(raw_host: &str) -> bool {
    let host = raw_host.trim().to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.contains("..")
        || host.starts_with('[')
        || host.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    // Never allow unscoped GitHub / GitHub User Content hosts as bare domains (`VB-H41`).
    if is_github_family_host(host) {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for &lbl in &labels {
        if lbl.is_empty() || lbl.len() > 63 {
            return false;
        }
        let bytes = lbl.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || !tld.bytes().any(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    if DISALLOWED_ALLOWED_DOMAIN_TLDS.contains(&tld) {
        return false;
    }
    if is_disallowed_bare_public_suffix(host) {
        return false;
    }
    true
}

fn parse_allowed_entry(raw: &str) -> (String, Option<(String, String)>) {
    if let Some((canon_host, owner, repo)) = extract_github_repo_scope(raw) {
        return (canon_host, Some((owner, repo)));
    }
    (normalize_domain(raw), None)
}

/// Build the maintainer-approved extra domain/prefix allowlist from a project context JSON value.
///
/// GitHub / `raw.githubusercontent.com` / `api.github.com` / `gist.*` URLs are scoped strictly to
/// `<host>/<owner>/<repo>`, and bare TLDs, IP addresses, internal suffixes, and public suffixes
/// are rejected.
pub fn extract_allowed_domains(project_context: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut add_url_allowlist = |url: &str| {
        let host = normalize_domain(url);
        if host.is_empty() {
            return;
        }
        if is_github_family_host(&host) {
            if let Some((canon_host, owner, repo)) = extract_github_repo_scope(url) {
                match canon_host.as_str() {
                    "api.github.com" => {
                        out.insert(format!("api.github.com/repos/{owner}/{repo}"));
                    }
                    "media.githubusercontent.com" => {
                        out.insert(format!("media.githubusercontent.com/media/{owner}/{repo}"));
                    }
                    "github.com" => {
                        out.insert(format!("github.com/{owner}/{repo}"));
                        out.insert(format!("raw.githubusercontent.com/{owner}/{repo}"));
                    }
                    "gist.github.com" => {
                        out.insert(format!("gist.github.com/{owner}/{repo}"));
                        out.insert(format!("gist.githubusercontent.com/{owner}/{repo}"));
                    }
                    _ => {
                        out.insert(format!("{canon_host}/{owner}/{repo}"));
                    }
                }
            }
            return;
        }
        if is_valid_allowed_domain_host(&host) {
            out.insert(host);
        }
    };

    let get_arr = |keys: &[&str]| -> Vec<&Value> {
        let mut items = Vec::new();
        for key in keys {
            if let Some(arr) = project_context.get(*key).and_then(Value::as_array) {
                items.extend(arr.iter());
            }
            for nested in ["discovery", "swarm"] {
                if let Some(arr) = project_context
                    .get(nested)
                    .and_then(|n| n.get(*key))
                    .and_then(Value::as_array)
                {
                    items.extend(arr.iter());
                }
            }
        }
        items
    };

    for v in get_arr(&["seed_urls"]) {
        if let Some(u) = v.as_str() {
            add_url_allowlist(u);
        }
    }
    for v in get_arr(&["project_sources", "sources"]) {
        if let Some(u) = v.get("url").and_then(Value::as_str) {
            add_url_allowlist(u);
        } else if let Some(u) = v.as_str() {
            add_url_allowlist(u);
        }
    }
    for v in get_arr(&["explicit_domains", "allowed_domains"]) {
        let Some(raw_dom) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        add_url_allowlist(raw_dom);
    }
    out
}

/// Validate that `url` is an SSRF-safe public HTTPS official public-record URL, returning the
/// rejection reason on failure.
pub fn check_official_public_record_url(
    url: &str,
    allowed_domains: &BTreeSet<String>,
) -> Result<(), String> {
    let raw = url.trim();
    if raw.is_empty() {
        return Err("URL is required.".into());
    }
    if HTML_ENTITY_IN_URL_RE.is_match(raw) {
        return Err("URL contains unescaped HTML entities.".into());
    }
    if raw.contains('#') {
        return Err("URL must not include a '#' fragment.".into());
    }
    if raw.contains('\\') {
        return Err("URL must not contain backslashes ('\\').".into());
    }
    validate_safe_http_url_opts(raw, true, false, 2048)?;

    let parsed = Url::parse(raw).map_err(|e| format!("Invalid URL: {e}"))?;
    let host = parsed
        .host_str()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
    let (raw_path, _) = extract_raw_path_and_query(raw);
    let parsed_path = parsed.path();

    // Fail closed on 4x+ nested percent-encoding, %00 NUL bytes, %5c backslashes, and `..` segments
    // across all hosts, and enforce unified GitHub/Gist/API immutability (`VB-H41`, `VB-L48`).
    let decoded_path =
        decode_url_path_checked(&raw_path, 4).map_err(|e| format!("URL path {e}"))?;
    let decoded_parsed_path =
        decode_url_path_checked(parsed_path, 4).map_err(|e| format!("URL path {e}"))?;
    if raw_path.split('/').any(|s| s == "..")
        || decoded_path.split('/').any(|s| s == "..")
        || parsed_path.split('/').any(|s| s == "..")
        || decoded_parsed_path.split('/').any(|s| s == "..")
    {
        return Err("URL path must not contain '..' segments.".into());
    }
    if let Some(err) = validate_github_immutability(raw) {
        return Err(format!("GitHub/URL immutability check failed: {err}"));
    }

    if OFFICIAL_PUBLIC_RECORD_HOSTS.contains(&host.as_str())
        || OFFICIAL_PUBLIC_RECORD_SUFFIXES
            .iter()
            .any(|suf| host.ends_with(suf))
    {
        return Ok(());
    }

    let url_gh_scope = extract_github_repo_scope(raw);
    for raw_entry in allowed_domains {
        let (dom_host, repo_scope) = parse_allowed_entry(raw_entry);
        if dom_host.is_empty() {
            continue;
        }
        if let Some((req_owner, req_repo)) = repo_scope {
            if let Some((ref u_host, ref u_owner, ref u_repo)) = url_gh_scope {
                if u_host == &dom_host && u_owner == &req_owner && u_repo == &req_repo {
                    return Ok(());
                }
            }
        } else if is_github_family_host(&dom_host) || !is_valid_allowed_domain_host(&dom_host) {
            continue;
        } else if host == dom_host
            || host.ends_with(&format!(".{dom_host}"))
            || dom_host
                .strip_prefix("www.")
                .is_some_and(|bare| host == bare)
        {
            return Ok(());
        }
    }

    Err(format!(
        "Host '{host}' is not an official Indian public-record domain (.gov.in/.nic.in/sansad.in/cag.gov.in) and is not listed in this project's approved sources/allowed_domains."
    ))
}

/// Return `true` when `url` is an SSRF-safe official public-record URL (or in `allowed_domains`).
pub fn is_official_public_record_url(url: &str, allowed_domains: &BTreeSet<String>) -> bool {
    check_official_public_record_url(url, allowed_domains).is_ok()
}

fn normalize_content_type(raw: &str) -> String {
    raw.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn within_symmetric_tol(a: f64, b: f64, abs_tol: f64, rel_tol: f64) -> bool {
    if !a.is_finite() || !b.is_finite() || !abs_tol.is_finite() || !rel_tol.is_finite() {
        return false;
    }
    let diff = (a - b).abs();
    let rel_lim = rel_tol * a.abs().max(b.abs());
    if !diff.is_finite() || !rel_lim.is_finite() {
        return false;
    }
    diff <= abs_tol.max(rel_lim)
}

fn is_token_subseq(shorter: &[&str], longer: &[&str]) -> bool {
    let n = shorter.len();
    if n == 0 || n > longer.len() {
        return false;
    }
    longer.windows(n).any(|w| w == shorter)
}

fn bounded_levenshtein_le(a: &str, b: &str, max_dist: usize) -> bool {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    if av.len().abs_diff(bv.len()) > max_dist {
        return false;
    }
    let mut prev: Vec<usize> = (0..=bv.len()).collect();
    let mut curr: Vec<usize> = vec![0; bv.len() + 1];
    for (i, &ac) in av.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];
        for (j, &bc) in bv.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
            row_min = row_min.min(curr[j + 1]);
        }
        if row_min > max_dist {
            return false;
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bv.len()] <= max_dist
}

fn parse_roman_qualifier(tok: &str) -> Option<&'static str> {
    match tok {
        "i" => Some("1"),
        "ii" => Some("2"),
        "iii" => Some("3"),
        "iv" => Some("4"),
        "v" => Some("5"),
        "vi" => Some("6"),
        "vii" => Some("7"),
        "viii" => Some("8"),
        "ix" => Some("9"),
        "x" => Some("10"),
        _ => None,
    }
}

fn is_roman_qualifier_lead(tok: &str) -> bool {
    matches!(
        tok,
        "phase"
            | "corridor"
            | "stage"
            | "part"
            | "tier"
            | "schedule"
            | "ward"
            | "zone"
            | "unit"
            | "section"
            | "division"
            | "circle"
            | "line"
            | "lot"
            | "package"
            | "block"
            | "sector"
            | "wing"
            | "grade"
            | "class"
            | "level"
            | "type"
            | "category"
            | "bench"
            | "court"
            | "annex"
            | "annexure"
            | "chapter"
            | "volume"
            | "vol"
            | "group"
    )
}

fn entity_numeric_qualifiers(norm: &str) -> BTreeSet<String> {
    let mut nums = BTreeSet::new();
    let mut cur = String::new();
    for ch in norm.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            nums.insert(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        nums.insert(cur);
    }
    // Extract Roman-numeral qualifiers after keywords (e.g. "Phase II" -> "2", "Phase III" -> "3")
    // so "Phase II" matches "Phase 2" and rejects "Phase III" (`VB-H38`, `VB-H39`).
    let words: Vec<&str> = norm.split_whitespace().collect();
    for pair in words.windows(2) {
        if is_roman_qualifier_lead(pair[0]) {
            if let Some(arabic) = parse_roman_qualifier(pair[1]) {
                nums.insert(arabic.to_string());
            }
        }
    }
    nums
}

const ACRONYM_DENYLIST: &[&str] = &[
    "and", "for", "new", "all", "the", "per", "sub", "net", "tax", "act", "art", "sec", "vol",
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec", "yes",
    "not", "non", "nil", "one", "two", "six", "ten", "goa",
];

fn extract_acronym_candidates(raw: &str, norm_words: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let alpha_words: Vec<&str> = raw
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty() && t.chars().any(|c| c.is_ascii_alphabetic()))
        .collect();
    let has_lowercase = raw.chars().any(|c| c.is_ascii_lowercase());
    // Extract uppercase acronym tokens only when the raw name is either a standalone single-word
    // acronym (e.g. "CMRL", "RBI", "CAG", "SBI") or mixed-case (e.g. "CMRL Phase II", "East Singhbhum DMFT RFP"),
    // never treating ordinary words in an ALL-CAPS heading like "ROAD AND BUILDING" as acronyms.
    if alpha_words.len() == 1 || has_lowercase {
        for tok in alpha_words {
            if (3..=6).contains(&tok.len()) && tok.chars().all(|c| c.is_ascii_uppercase()) {
                let low = tok.to_ascii_lowercase();
                if !ENTITY_NAME_AGREEMENT_STOPWORDS.contains(&low.as_str())
                    && !ACRONYM_DENYLIST.contains(&low.as_str())
                {
                    out.push(low);
                }
            }
        }
    }
    // Also permit a single-token >=4-char lowercased acronym (e.g. "cmrl") for exact initialism match
    // ONLY when raw input had no mixed-case title casing (so "Bihar" never matches "Banking...").
    if out.is_empty() && norm_words.len() == 1 && !raw.chars().any(|c| c.is_ascii_uppercase()) {
        let tok = norm_words[0];
        if (4..=6).contains(&tok.len())
            && tok.chars().all(|c| c.is_ascii_alphabetic())
            && !ENTITY_NAME_AGREEMENT_STOPWORDS.contains(&tok)
            && !ACRONYM_DENYLIST.contains(&tok)
        {
            out.push(tok.to_string());
        }
    }
    out
}

fn token_matches_initialism(acronym: &str, words: &[&str]) -> bool {
    if acronym.len() < 3
        || acronym.len() > 6
        || !acronym.chars().all(|c| c.is_ascii_alphabetic())
        || words.len() < acronym.len()
        || ENTITY_NAME_AGREEMENT_STOPWORDS.contains(&acronym)
        || ACRONYM_DENYLIST.contains(&acronym)
    {
        return false;
    }
    let all_initials: String = words
        .iter()
        .filter_map(|w| w.chars().next())
        .filter(|c| c.is_ascii_alphabetic())
        .collect();
    let content_initials: String = words
        .iter()
        .filter(|w| !matches!(**w, "of" | "the" | "and" | "for" | "in" | "to"))
        .filter_map(|w| w.chars().next())
        .filter(|c| c.is_ascii_alphabetic())
        .collect();
    let no_suffix_initials: String = words
        .iter()
        .filter(|w| {
            !matches!(
                **w,
                "of" | "the"
                    | "and"
                    | "for"
                    | "in"
                    | "to"
                    | "ltd"
                    | "limited"
                    | "corp"
                    | "corporation"
                    | "company"
            )
        })
        .filter_map(|w| w.chars().next())
        .filter(|c| c.is_ascii_alphabetic())
        .collect();
    if all_initials == acronym || content_initials == acronym || no_suffix_initials == acronym {
        return true;
    }
    // Only allow prefix match for >=4-char acronyms (e.g. "CMRL" matching
    // "Chennai Metro Rail Limited Phase-2"); never match arbitrary 3-letter interior substrings.
    acronym.len() >= 4
        && (all_initials.starts_with(acronym) || content_initials.starts_with(acronym))
}

fn entity_single_letter_qualifiers(words: &[&str]) -> BTreeSet<char> {
    words
        .iter()
        .filter_map(|w| {
            let mut chars = w.chars();
            let first = chars.next()?;
            (chars.next().is_none() && first.is_alphabetic()).then_some(first)
        })
        .collect()
}

fn is_structural_or_sector_entity_token(tok: &str) -> bool {
    ENTITY_NAME_AGREEMENT_STOPWORDS.contains(&tok)
        || ENTITY_GENERIC_INSTITUTIONAL_NOUNS.contains(&tok)
        || ENTITY_SECTOR_NOUNS.contains(&tok)
}

/// Returns `true` when `overlap` contains only structural/sector nouns (no proper noun) AND
/// either entity begins with an unmatched proper-noun/jurisdiction prefix before the overlap
/// (e.g. `"Municipal Water"` vs `"Chennai Municipal Water Board"`, or `"Public Works"` vs
/// `"Assam Public Works Department"`). Legitimate ministry/department variants without a leading
/// proper-noun mismatch (`"Ministry of Health"` vs `"Ministry of Health and Family Welfare"`,
/// `"Department of Education"` vs `"Department of School Education"`, `"National Health Mission"`
/// vs `"National Rural Health Mission"`, `"Public Works Department"` vs `"Public Works Department (Roads)"`)
/// return `false` (`VER-07`).
fn has_unmatched_leading_proper_noun_for_sector_overlap(
    w1: &[&str],
    w2: &[&str],
    overlap: &[&str],
) -> bool {
    if overlap.is_empty() {
        return false;
    }
    if overlap
        .iter()
        .any(|t| !is_structural_or_sector_entity_token(t))
    {
        return false;
    }
    let has_leading_proper = |words: &[&str]| -> bool {
        for &w in words {
            if overlap.contains(&w) {
                break;
            }
            if w.chars().count() >= 3 && !is_structural_or_sector_entity_token(w) {
                return true;
            }
        }
        false
    };
    has_leading_proper(w1) || has_leading_proper(w2)
}

fn entity_names_agree_normalized(
    raw1: &str,
    raw2: &str,
    s1: &str,
    s2: &str,
    w1: &[&str],
    w2: &[&str],
) -> bool {
    let q1 = entity_numeric_qualifiers(s1);
    let q2 = entity_numeric_qualifiers(s2);
    // Reject conflicting explicit numeric or Roman-numeral qualifiers (e.g. "Corridor 3" vs "Corridor 4",
    // "Phase II" vs "Phase III", "Ward 1" vs "Ward 2").
    if !q1.is_empty() && !q2.is_empty() && !q1.is_subset(&q2) && !q2.is_subset(&q1) {
        return false;
    }

    // Reject conflicting standalone single-letter qualifiers (e.g. "Scheme A" vs "Scheme B",
    // "Package A" vs "Package B", "District A" vs "District B", `VER-07`).
    let a1 = entity_single_letter_qualifiers(w1);
    let a2 = entity_single_letter_qualifiers(w2);
    if !a1.is_empty() && !a2.is_empty() && !a1.is_subset(&a2) && !a2.is_subset(&a1) {
        return false;
    }

    // Space/hyphen-collapsed exact match or 1-char Indian proper-noun spelling tolerance
    // (e.g. "Tamil Nadu" vs "Tamilnadu", "Chhatisgarh" vs "Chhattisgarh") when numeric and
    // single-letter qualifiers match.
    let c1: String = s1.chars().filter(|c| c.is_alphanumeric()).collect();
    let c2: String = s2.chars().filter(|c| c.is_alphanumeric()).collect();
    if !c1.is_empty() && c1 == c2 {
        return true;
    }
    if q1 == q2
        && a1 == a2
        && c1.chars().count().min(c2.chars().count()) >= 7
        && c1.chars().next() == c2.chars().next()
        && bounded_levenshtein_le(&c1, &c2, 1)
    {
        return true;
    }

    // Acronym/initialism equivalence (e.g. "CMRL" <-> "Chennai Metro Rail Limited",
    // "RBI" <-> "Reserve Bank of India", "DMFT" <-> "District Mineral Foundation Trust"),
    // restricted strictly to genuine 3..=6-char acronyms.
    let acr1 = extract_acronym_candidates(raw1, w1);
    let acr2 = extract_acronym_candidates(raw2, w2);
    if acr1.iter().any(|tok| token_matches_initialism(tok, w2))
        || acr2.iter().any(|tok| token_matches_initialism(tok, w1))
    {
        return true;
    }

    // Unordered significant-token subset / high overlap
    // (e.g. "DMFT East Singhbhum RFP" <-> "East Singhbhum DMFT RFP Earnest Money Deposit",
    //  "Chennai Metro Rail Limited" <-> "Chennai Metro Rail Phase-2").
    let sig1: BTreeSet<&str> = w1
        .iter()
        .copied()
        .filter(|w| w.chars().count() >= 3 && !ENTITY_NAME_AGREEMENT_STOPWORDS.contains(w))
        .collect();
    let sig2: BTreeSet<&str> = w2
        .iter()
        .copied()
        .filter(|w| w.chars().count() >= 3 && !ENTITY_NAME_AGREEMENT_STOPWORDS.contains(w))
        .collect();
    if sig1.is_empty() || sig2.is_empty() {
        return false;
    }
    if sig1 == sig2 && q1 == q2 && a1 == a2 {
        return true;
    }
    let overlap_toks: Vec<&str> = sig1.intersection(&sig2).copied().collect();
    let has_specific_overlap = overlap_toks
        .iter()
        .any(|t| !ENTITY_GENERIC_INSTITUTIONAL_NOUNS.contains(t));
    if !has_specific_overlap
        || has_unmatched_leading_proper_noun_for_sector_overlap(w1, w2, &overlap_toks)
    {
        return false;
    }
    let overlap = overlap_toks.len();
    let min_sz = sig1.len().min(sig2.len());
    if overlap == min_sz
        && (min_sz >= 2
            || overlap_toks
                .iter()
                .any(|t| t.chars().count() >= 5 && !ENTITY_GENERIC_INSTITUTIONAL_NOUNS.contains(t)))
    {
        return true;
    }
    overlap >= 2 && (overlap as f64) / (min_sz as f64) >= 0.6
}

fn string_polarities_match(raw1: &str, raw2: &str) -> bool {
    if NEGATED_RECOVERY_RE.is_match(raw1) != NEGATED_RECOVERY_RE.is_match(raw2) {
        return false;
    }
    let s1 = norm_text(raw1);
    let s2 = norm_text(raw2);
    let pol1: BTreeSet<&str> = s1
        .split_whitespace()
        .filter(|w| POLARITY_FLIP_WORDS.contains(w))
        .collect();
    let pol2: BTreeSet<&str> = s2
        .split_whitespace()
        .filter(|w| POLARITY_FLIP_WORDS.contains(w))
        .collect();
    pol1 == pol2
}

fn row_strings_agree(key_name: &str, raw1: &str, raw2: &str) -> bool {
    if key_name == "unit" {
        if let (Some(m1), Some(m2)) = (
            try_unit_to_inr_multiplier(raw1),
            try_unit_to_inr_multiplier(raw2),
        ) {
            return (m1 - m2).abs() == 0.0;
        }
    }
    let s1 = norm_text(raw1);
    let s2 = norm_text(raw2);
    if s1 == s2 {
        return true;
    }
    if s1.is_empty() || s2.is_empty() {
        return false;
    }
    let w1: Vec<&str> = s1.split_whitespace().collect();
    let w2: Vec<&str> = s2.split_whitespace().collect();
    if !string_polarities_match(raw1, raw2) {
        return false;
    }
    // Route `entity_name` directly to `entity_names_agree_normalized` BEFORE length/subseq checks
    // so 3-char Indian acronyms ("RBI", "CAG", "SBI", "PWD", "NHM") agree with full names while
    // stopword-only prefixes ("Government" vs "Government of Tamil Nadu") fail (`VB-H38`).
    if key_name == "entity_name" {
        return entity_names_agree_normalized(raw1, raw2, &s1, &s2, &w1, &w2);
    }
    if s1.chars().count().min(s2.chars().count()) < 4 {
        return false;
    }
    is_token_subseq(&w1, &w2) || is_token_subseq(&w2, &w1)
}

fn is_exact_identifier_numeric_key(k: &str) -> bool {
    let kl = k.trim().to_ascii_lowercase();
    matches!(
        kl.as_str(),
        "year"
            | "fy"
            | "financial_year"
            | "fiscal_year_start"
            | "fiscal_year_end"
            | "major_head"
            | "sub_major_head"
            | "minor_head"
            | "demand_no"
            | "grant_no"
            | "code"
            | "ward_no"
            | "para_no"
            | "audit_para_no"
            | "report_no"
            | "case_no"
            | "tender_id"
    ) || kl.ends_with("_code")
        || kl.ends_with("_id")
        || kl.ends_with("_no")
        || kl.ends_with("_year")
}

fn extract_col_sums(val: Option<&Value>) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(fv) = to_float(v) {
                out.insert(k.clone(), fv);
            }
        }
    }
    out
}

fn positive_page_value(raw: Option<&Value>) -> Option<i64> {
    let val = raw?;
    if val.is_boolean() || val.is_null() {
        return None;
    }
    let p = val.as_i64()?;
    usize::try_from(p).ok().filter(|&v| v >= 1)?;
    Some(p)
}

fn single_page_array_value(raw: Option<&Value>) -> Option<i64> {
    let arr = raw?.as_array()?;
    if arr.len() != 1 {
        return None;
    }
    positive_page_value(arr.first())
}

fn row_page_opt(row: &Map<String, Value>, sub: &Value) -> Option<i64> {
    positive_page_value(row.get("page"))
        .or_else(|| positive_page_value(sub.get("page")))
        .or_else(|| positive_page_value(sub.get("evidence_page")))
        .or_else(|| single_page_array_value(sub.get("pages")))
}

fn decode_unreserved_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                let bval = ((a << 4) | b) as u8;
                if bval.is_ascii_alphanumeric() || matches!(bval, b'-' | b'.' | b'_' | b'~') {
                    out.push(bval as char);
                    i += 3;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn canonical_dedup_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Ok(mut parsed) = Url::parse(trimmed) else {
        return trimmed.to_string();
    };
    if let Some(host) = parsed.host_str() {
        let canon_host = host.trim_end_matches('.').to_ascii_lowercase();
        let _ = parsed.set_host(Some(&canon_host));
    }
    // Decode unreserved percent-encodings in path (`%72` -> `r`, `VB-M72`).
    let norm_path = decode_unreserved_percent(parsed.path());
    parsed.set_path(&norm_path);
    // Strip empty `?` and sort query parameters deterministically (`VB-M72`).
    if let Some(q) = parsed.query() {
        if q.is_empty() {
            parsed.set_query(None);
        } else {
            let mut pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            pairs.sort();
            parsed.query_pairs_mut().clear().extend_pairs(pairs);
        }
    }
    parsed.to_string()
}

fn compute_row_column_sums(rows: &[&Map<String, Value>]) -> BTreeMap<String, f64> {
    let mut sums: BTreeMap<String, f64> = BTreeMap::new();
    let mut overflowed_cols: HashSet<String> = HashSet::new();
    let mut col_unit_mults: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    for &row in rows {
        let row_unit_mult = row
            .get("unit")
            .and_then(Value::as_str)
            .and_then(try_unit_to_inr_multiplier);
        let mut has_amount_inr = false;
        let mut amount_printed_val: Option<f64> = None;
        for (k, v) in row {
            if SUM_SKIP_KEYS.contains(&k.as_str()) {
                continue;
            }
            let fv_opt = if v.is_number() && !v.is_boolean() {
                to_float(v)
            } else if let Some(s) = v.as_str() {
                if s.bytes().any(|b| b.is_ascii_digit()) {
                    to_float(v)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(fv) = fv_opt {
                if k == "amount_inr" {
                    has_amount_inr = true;
                } else {
                    if k == "amount_printed" {
                        amount_printed_val = Some(fv);
                    }
                    let unit_bits = row_unit_mult.map(f64::to_bits).unwrap_or(0u64);
                    col_unit_mults
                        .entry(k.clone())
                        .or_default()
                        .insert(unit_bits);
                }
                let entry = sums.entry(k.clone()).or_insert(0.0);
                let next_sum = *entry + fv;
                if next_sum.is_finite() {
                    *entry = next_sum;
                } else {
                    overflowed_cols.insert(k.clone());
                }
            }
        }
        if !has_amount_inr {
            if let (Some(amt_p), Some(um)) = (amount_printed_val, row_unit_mult) {
                let prod = amt_p * um;
                if prod.is_finite() {
                    let entry = sums.entry("amount_inr".into()).or_insert(0.0);
                    let next_sum = *entry + round2(prod);
                    if next_sum.is_finite() {
                        *entry = next_sum;
                    } else {
                        overflowed_cols.insert("amount_inr".into());
                    }
                } else {
                    overflowed_cols.insert("amount_inr".into());
                }
            }
        }
    }
    for col_k in &overflowed_cols {
        sums.remove(col_k);
    }
    for (col_k, mults) in &col_unit_mults {
        if mults.len() > 1 {
            sums.remove(col_k);
        }
    }
    for v in sums.values_mut() {
        *v = round4(*v);
    }
    sums
}

fn is_blank_or_null_val(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::Object(o)) => o.is_empty(),
        Some(Value::String(s)) => s.trim().is_empty(),
        _ => false,
    }
}

fn row_values_agree(
    key_name: &str,
    v1: &Value,
    v2: &Value,
    abs_tol: f64,
    rel_tol: f64,
    depth: usize,
) -> bool {
    if depth > 16 {
        return false;
    }
    let exact_id = is_exact_identifier_numeric_key(key_name);
    match (v1, v2) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(b1), Value::Bool(b2)) => b1 == b2,
        (Value::Number(_), Value::Number(_)) => match (to_float(v1), to_float(v2)) {
            (Some(f1), Some(f2)) => {
                if exact_id {
                    within_symmetric_tol(f1, f2, 0.0, 0.0)
                } else {
                    within_symmetric_tol(f1, f2, abs_tol, rel_tol)
                }
            }
            _ => false,
        },
        (Value::String(s1), Value::String(s2)) => {
            if exact_id {
                norm_text(s1) == norm_text(s2)
            } else {
                row_strings_agree(key_name, s1, s2)
            }
        }
        (Value::Array(a1), Value::Array(a2)) => {
            a1.len() == a2.len()
                && a1
                    .iter()
                    .zip(a2.iter())
                    .all(|(x, y)| row_values_agree(key_name, x, y, abs_tol, rel_tol, depth + 1))
        }
        (Value::Object(m1), Value::Object(m2)) => {
            let all_keys: BTreeSet<&String> = m1.keys().chain(m2.keys()).collect();
            for k in all_keys {
                let c1 = m1.get(k);
                let c2 = m2.get(k);
                if is_blank_or_null_val(c1) && is_blank_or_null_val(c2) {
                    continue;
                }
                let (Some(x), Some(y)) = (c1, c2) else {
                    return false;
                };
                if !row_values_agree(k, x, y, abs_tol, rel_tol, depth + 1) {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

/// True when both readers' own quotes print `value`, so a column only one reader named differs in
/// field name, not in evidence (issue #467).
fn figure_in_both_quotes(row1: &Map<String, Value>, row2: &Map<String, Value>, value: f64) -> bool {
    [row1, row2].iter().all(|row| {
        row.get("verbatim_quote")
            .and_then(Value::as_str)
            .is_some_and(|quote| {
                extract_numeric_token_spans(quote)
                    .iter()
                    .any(|&(_, _, printed)| printed == value)
            })
    })
}

/// Text columns that qualify a row's figures (outcome, unit or year), so one reader omitting them
/// is a real disagreement.
fn changes_row_meaning(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    [
        "status", "recover", "verdict", "unit", "currency", "year", "scale",
    ]
    .iter()
    .any(|part| key.contains(part))
        || key.split('_').any(|part| part == "fy")
}

/// Compare two independent AI models' extractions for a Stage 2 R1 task.
pub fn verify_generalized_reading_agreement(
    r1: &Value,
    r2: &Value,
    context: &Value,
) -> VerificationOutcome {
    let fail_quorum = |errs: Vec<String>, row_counts: [usize; 2]| -> VerificationOutcome {
        let mut checks = Map::new();
        checks.insert("reading_agreement".into(), Value::String("fail".into()));
        let mut meta = Map::new();
        meta.insert("mode".into(), Value::String("generalized".into()));
        meta.insert("row_counts".into(), json!(row_counts));
        meta.insert("mismatches".into(), json!(errs));
        VerificationOutcome {
            accepted: false,
            errors: errs,
            warnings: Vec::new(),
            checks,
            sanitized: Value::Null,
            meta,
        }
    };

    // Fail closed on NUL object keys or excessive nesting depth BEFORE unwrapping (`VB-C01`).
    let r1_sanitized = match sanitize_nul_chars_checked(r1) {
        Ok(v) => v,
        Err(msg) => return fail_quorum(vec![format!("reader1: {msg}")], [0, 0]),
    };
    let r2_sanitized = match sanitize_nul_chars_checked(r2) {
        Ok(v) => v,
        Err(msg) => return fail_quorum(vec![format!("reader2: {msg}")], [0, 0]),
    };

    let mut r1_unwrapped = unwrap_extraction_wrapper(&r1_sanitized).clone();
    let mut r2_unwrapped = unwrap_extraction_wrapper(&r2_sanitized).clone();
    for (reader, extraction) in [
        ("reader1", &mut r1_unwrapped),
        ("reader2", &mut r2_unwrapped),
    ] {
        if let Err(err) = normalize_reading_rows(extraction) {
            return fail_quorum(vec![format!("{reader}: {err}")], [0, 0]);
        }
    }
    let r1 = &r1_unwrapped;
    let r2 = &r2_unwrapped;

    // Require exact `document_sha256` agreement whenever either reader specifies it (`VB-H38`).
    let sha_1 = r1
        .get("document_sha256")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let sha_2 = r2
        .get("document_sha256")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    match (&sha_1, &sha_2) {
        (Some(a), Some(b)) if a != b => {
            return fail_quorum(
                vec![format!(
                    "document_sha256 mismatch: reader1={a} vs reader2={b}"
                )],
                [0, 0],
            );
        }
        (Some(_), None) | (None, Some(_)) => {
            return fail_quorum(
                vec!["document_sha256 present on only one reader".into()],
                [0, 0],
            );
        }
        _ => {}
    }

    let setting = |key: &str| {
        context
            .get(key)
            .or_else(|| context.get("reading").and_then(|r| r.get(key)))
    };
    let clean_type = setting("document_type")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "public_record".to_string());
    let abs_tol = setting("abs_tolerance")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(DEFAULT_ABS_TOLERANCE);
    let rel_tol = setting("rel_tolerance")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(DEFAULT_REL_TOLERANCE);

    // Type, size and every element have been checked before matching.
    let raw_rows_1 = r1.get("rows").and_then(Value::as_array);
    let raw_rows_2 = r2.get("rows").and_then(Value::as_array);
    let rows_1: Vec<&Map<String, Value>> = raw_rows_1
        .map(|a| a.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();
    let rows_2: Vec<&Map<String, Value>> = raw_rows_2
        .map(|a| a.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();
    let (n1, n2) = (rows_1.len(), rows_2.len());

    let no_rec_1 = crate::reading_verifier::is_no_qualifying_records_extraction(r1);
    let no_rec_2 = crate::reading_verifier::is_no_qualifying_records_extraction(r2);
    if no_rec_1 && no_rec_2 {
        if n1 == 0 && n2 == 0 {
            let mut checks = Map::new();
            checks.insert("reading_agreement".into(), Value::String("pass".into()));
            let mut meta = Map::new();
            meta.insert("mode".into(), Value::String("generalized".into()));
            meta.insert("row_counts".into(), json!([0, 0]));
            meta.insert("no_qualifying_records_agreed".into(), Value::Bool(true));
            return VerificationOutcome {
                accepted: true,
                errors: Vec::new(),
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta,
            };
        }
        return fail_quorum(
            vec![format!(
                "no_qualifying_records=true cannot be combined with non-empty rows ({n1} vs {n2})."
            )],
            [n1, n2],
        );
    }
    if no_rec_1 != no_rec_2 {
        return fail_quorum(
            vec![format!(
                "Disagreement on document relevance: one reader reported no_qualifying_records while the other extracted {} row(s).",
                n1.max(n2)
            )],
            [n1, n2],
        );
    }

    if n1 == 0 || n2 == 0 {
        return fail_quorum(vec![format!("empty rows: {n1} vs {n2}")], [n1, n2]);
    }

    let parse_ctx_fields = |key: &str| -> BTreeSet<String> {
        setting(key)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let ctx_required_fields = parse_ctx_fields("required_fields");
    let ctx_numeric_fields = parse_ctx_fields("numeric_fields");
    let ctx_expected_gt: BTreeSet<String> = setting("expected_grand_total")
        .and_then(Value::as_object)
        .map(|m| m.keys().map(|k| k.trim().to_string()).collect())
        .unwrap_or_default();
    // Absence on both sides is not affirmative evidence. Null is allowed
    // for a genuinely unprinted, non-monetary column beside a printed one.
    for (reader, rows) in [("reader1", &rows_1), ("reader2", &rows_2)] {
        for (idx, row) in rows.iter().enumerate() {
            let nullable = |key: &str| {
                row.get(key) == Some(&Value::Null)
                    && ctx_numeric_fields.contains(key)
                    && !matches!(key, "amount_printed" | "amount_inr")
                    && !ctx_expected_gt.contains(key)
            };
            if let Some(key) = ctx_required_fields
                .iter()
                .find(|key| is_blank_or_null_val(row.get(*key)) && !nullable(key))
            {
                return fail_quorum(
                    vec![format!(
                        "{reader} rows[{idx}] missing required field '{key}'."
                    )],
                    [n1, n2],
                );
            }
            let mut printed = false;
            for key in &ctx_numeric_fields {
                if nullable(key) {
                    continue;
                }
                if row.get(key).and_then(to_float).is_none() {
                    return fail_quorum(
                        vec![format!(
                            "{reader} rows[{idx}] missing valid numeric field '{key}'."
                        )],
                        [n1, n2],
                    );
                }
                printed = true;
            }
            if !ctx_numeric_fields.is_empty() && !printed {
                return fail_quorum(
                    vec![format!(
                        "{reader} rows[{idx}] has no declared numeric value."
                    )],
                    [n1, n2],
                );
            }
        }
    }
    let has_explicit_schema = !ctx_required_fields.is_empty() || !ctx_numeric_fields.is_empty();
    let schema_has_monetary = ctx_required_fields
        .iter()
        .chain(ctx_numeric_fields.iter())
        .chain(ctx_expected_gt.iter())
        .any(|k| is_explicit_monetary_col(k));
    let is_required_schema_field = |k: &str| -> bool {
        if !has_explicit_schema || clean_type == "union_budget_sbe" {
            return true;
        }
        ctx_required_fields.contains(k)
            || ctx_numeric_fields.contains(k)
            || ctx_expected_gt.contains(k)
            || (schema_has_monetary
                && matches!(k, "amount_printed" | "amount_inr" | "unit" | "currency"))
    };

    let gt_1 = extract_col_sums(r1.get("printed_grand_total"));
    let gt_2 = extract_col_sums(r2.get("printed_grand_total"));
    let both_have_gt = !gt_1.is_empty() && !gt_2.is_empty();
    let is_budget_totals_mode = clean_type == "union_budget_sbe" || !ctx_expected_gt.is_empty();

    // Only accept trusted precomputed column sums from server context; never trust unverified
    // top-level `r1["column_sums"]` / `r2["column_sums"]` supplied by readers (`VER-04`).
    let mut sums_1 = extract_col_sums(context.get("first_column_sums"));
    let mut sums_2 = extract_col_sums(context.get("second_column_sums"));
    if is_budget_totals_mode || both_have_gt || !sums_1.is_empty() || !sums_2.is_empty() {
        if sums_1.is_empty() {
            sums_1 = compute_row_column_sums(&rows_1);
        }
        if sums_2.is_empty() {
            sums_2 = compute_row_column_sums(&rows_2);
        }
    }

    let mut mismatches: Vec<String> = Vec::new();
    let first_cols: BTreeSet<String> = sums_1.keys().cloned().collect();
    let second_cols: BTreeSet<String> = sums_2.keys().cloned().collect();
    let missing_cols: Vec<String> = first_cols
        .difference(&second_cols)
        .filter(|c| is_required_schema_field(c))
        .cloned()
        .collect();
    let extra_cols: Vec<String> = second_cols
        .difference(&first_cols)
        .filter(|c| is_required_schema_field(c))
        .cloned()
        .collect();
    if !missing_cols.is_empty() {
        mismatches.push(format!(
            "missing column(s) vs first reader: {}",
            missing_cols.join(", ")
        ));
    }
    if !extra_cols.is_empty() {
        mismatches.push(format!(
            "extra column(s) vs first reader: {}",
            extra_cols.join(", ")
        ));
    }

    let shared_num_cols: Vec<String> = first_cols.intersection(&second_cols).cloned().collect();
    if is_budget_totals_mode && shared_num_cols.is_empty() {
        mismatches.push("no overlapping numeric columns with first reader".into());
    }

    let num_rel_tol = if is_budget_totals_mode {
        rel_tol
    } else {
        rel_tol.max(0.01)
    };
    for col in &shared_num_cols {
        if let (Some(&v1), Some(&v2)) = (sums_1.get(col), sums_2.get(col)) {
            let (eff_abs, eff_rel) = if is_exact_identifier_numeric_key(col) {
                (0.0, 0.0)
            } else {
                (abs_tol, num_rel_tol)
            };
            if !within_symmetric_tol(v1, v2, eff_abs, eff_rel) {
                mismatches.push(format!("{col}: reader1={v1:.2} vs reader2={v2:.2}"));
            }
        }
    }

    if both_have_gt {
        let gt_keys: BTreeSet<&String> = gt_1.keys().chain(gt_2.keys()).collect();
        for col in gt_keys {
            match (gt_1.get(col), gt_2.get(col)) {
                (Some(&v1), Some(&v2)) => {
                    if !within_symmetric_tol(v1, v2, abs_tol, num_rel_tol) {
                        mismatches.push(format!(
                            "printed_grand_total.{col}: reader1={v1:.2} vs reader2={v2:.2}"
                        ));
                    }
                }
                _ => {
                    if is_budget_totals_mode || ctx_expected_gt.contains(col.as_str()) {
                        mismatches.push(format!(
                            "printed_grand_total.{col} present on only one reader"
                        ));
                    }
                }
            }
        }
    }

    let max_n = n1.max(n2);
    let min_required = (3 * max_n).div_ceil(4);
    if n1.min(n2) < min_required {
        mismatches.push(format!("row counts diverge: {n1} vs {n2}"));
    }

    let row_key = |row: &Map<String, Value>| -> (String, String) {
        let lbl = row.get("label").and_then(Value::as_str).unwrap_or("");
        let q = row
            .get("verbatim_quote")
            .and_then(Value::as_str)
            .unwrap_or("");
        (norm_text(lbl), norm_text(q))
    };

    let row_nums = |row: &Map<String, Value>| -> BTreeMap<String, f64> {
        let mut out = BTreeMap::new();
        for (k, v) in row {
            if SUM_SKIP_KEYS.contains(&k.as_str()) {
                continue;
            }
            if first_cols.contains(k)
                || second_cols.contains(k)
                || (v.is_number() && !v.is_boolean())
            {
                if let Some(fv) = to_float(v) {
                    out.insert(k.clone(), fv);
                }
            } else if let Some(s) = v.as_str() {
                if s.bytes().any(|b| b.is_ascii_digit()) {
                    if let Some(fv) = to_float(v) {
                        out.insert(k.clone(), fv);
                    }
                }
            }
        }
        if !out.contains_key("amount_inr") {
            if let Some(&amt_p) = out.get("amount_printed") {
                if let Some(raw_unit) = row.get("unit").and_then(Value::as_str) {
                    if let Some(u_mult) = try_unit_to_inr_multiplier(raw_unit) {
                        let prod = amt_p * u_mult;
                        if prod.is_finite() {
                            out.insert("amount_inr".into(), round2(prod));
                        }
                    }
                }
            }
        }
        out
    };

    // Precompute normalized label, normalized quote, page, numeric maps, and quote/label/entity
    // token sets ONCE per row in O(N) (`VB-H42`).
    let keys_1: Vec<(String, String, Option<i64>)> = rows_1
        .iter()
        .map(|&row| {
            let (lbl, q) = row_key(row);
            (lbl, q, row_page_opt(row, r1))
        })
        .collect();
    let keys_2: Vec<(String, String, Option<i64>)> = rows_2
        .iter()
        .map(|&row| {
            let (lbl, q) = row_key(row);
            (lbl, q, row_page_opt(row, r2))
        })
        .collect();
    let nums_1_all: Vec<BTreeMap<String, f64>> = rows_1.iter().map(|&r| row_nums(r)).collect();
    let nums_2_all: Vec<BTreeMap<String, f64>> = rows_2.iter().map(|&r| row_nums(r)).collect();

    let qt_1_all: Vec<BTreeSet<&str>> = keys_1
        .iter()
        .map(|(_, q, _)| {
            q.split_whitespace()
                .filter(|t| t.chars().count() >= 2)
                .collect()
        })
        .collect();
    let qt_2_all: Vec<BTreeSet<&str>> = keys_2
        .iter()
        .map(|(_, q, _)| {
            q.split_whitespace()
                .filter(|t| t.chars().count() >= 2)
                .collect()
        })
        .collect();

    let index_tokens_for_row =
        |row: &Map<String, Value>, lbl: &str, qt: &BTreeSet<&str>| -> Vec<String> {
            let mut toks: BTreeSet<String> = BTreeSet::new();
            for &t in qt {
                toks.insert(t.to_string());
            }
            for w in lbl.split_whitespace().filter(|w| w.chars().count() >= 3) {
                toks.insert(w.to_string());
            }
            if let Some(ent) = row.get("entity_name").and_then(Value::as_str) {
                let ne = norm_text(ent);
                for w in ne.split_whitespace().filter(|w| w.chars().count() >= 3) {
                    toks.insert(w.to_string());
                }
                let nw: Vec<&str> = ne.split_whitespace().collect();
                for acr in extract_acronym_candidates(ent, &nw) {
                    toks.insert(acr);
                }
                if nw.len() >= 3 {
                    let initials: String = nw
                        .iter()
                        .filter(|w| !matches!(**w, "of" | "the" | "and" | "for" | "in" | "to"))
                        .filter_map(|w| w.chars().next())
                        .filter(|c| c.is_ascii_alphabetic())
                        .collect();
                    if (3..=6).contains(&initials.len()) {
                        toks.insert(initials);
                    }
                }
            }
            toks.into_iter().collect()
        };

    let row_index_toks_1: Vec<Vec<String>> = (0..rows_1.len())
        .map(|i| index_tokens_for_row(rows_1[i], &keys_1[i].0, &qt_1_all[i]))
        .collect();
    let row_index_toks_2: Vec<Vec<String>> = (0..rows_2.len())
        .map(|i| index_tokens_for_row(rows_2[i], &keys_2[i].0, &qt_2_all[i]))
        .collect();

    let mut inverted_r2: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut inverted_r2_by_page: HashMap<(Option<i64>, &str), Vec<usize>> = HashMap::new();
    let mut rows_by_page_r2: HashMap<Option<i64>, Vec<usize>> = HashMap::new();
    for (i2, toks) in row_index_toks_2.iter().enumerate() {
        let p2 = keys_2[i2].2;
        rows_by_page_r2.entry(p2).or_default().push(i2);
        for t in toks {
            inverted_r2.entry(t.as_str()).or_default().push(i2);
            inverted_r2_by_page
                .entry((p2, t.as_str()))
                .or_default()
                .push(i2);
        }
    }

    let mut exact_by_page_and_lbl: HashMap<(Option<i64>, &str), Vec<usize>> = HashMap::new();
    let mut exact_by_lbl: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i2, (lbl2, _, p2)) in keys_2.iter().enumerate() {
        if !lbl2.is_empty() {
            exact_by_page_and_lbl
                .entry((*p2, lbl2.as_str()))
                .or_default()
                .push(i2);
            exact_by_lbl.entry(lbl2.as_str()).or_default().push(i2);
        }
    }

    let candidate_affinity =
        |i1: usize, i2: usize| -> (u8, u8, u8, usize, u8, std::cmp::Reverse<usize>) {
            let (lbl1, q1, p1) = &keys_1[i1];
            let (lbl2, q2, p2) = &keys_2[i2];
            let page_ok = u8::from(p1 == p2);
            let quote_score = if !q1.is_empty() && q1 == q2 {
                2u8
            } else if !q1.is_empty()
                && !q2.is_empty()
                && q1.chars().count().min(q2.chars().count()) >= 8
                && (q2.contains(q1.as_str()) || q1.contains(q2.as_str()))
            {
                1u8
            } else {
                0u8
            };
            let n1_map = &nums_1_all[i1];
            let n2_map = &nums_2_all[i2];
            let mut num_matches = 0usize;
            let mut num_mismatches = 0usize;
            for (k, &v1) in n1_map {
                if let Some(&v2) = n2_map.get(k) {
                    let (ea, er) = if is_exact_identifier_numeric_key(k) {
                        (0.0, 0.0)
                    } else {
                        (abs_tol, num_rel_tol)
                    };
                    if within_symmetric_tol(v1, v2, ea, er) {
                        num_matches += 1;
                    } else {
                        num_mismatches += 1;
                    }
                }
            }
            let all_nums_agree =
                u8::from(num_matches > 0 && num_mismatches == 0 && n1_map.len() == n2_map.len());
            let exact_lbl = u8::from(!lbl1.is_empty() && lbl1 == lbl2);
            (
                page_ok,
                all_nums_agree,
                quote_score,
                num_matches,
                exact_lbl,
                std::cmp::Reverse(i2),
            )
        };

    let mut used_r2: HashSet<usize> = HashSet::new();
    let mut matched_for_r1: Vec<Option<usize>> = vec![None; rows_1.len()];

    // Two-pass row matching (`VER-10`):
    // Pass 1 assigns ONLY same-page matches across all rows_1 (exact-label sub-pass first, then
    // page-scoped fuzzy matching so cross-page rows can never evict same-page candidates).
    // Pass 2 assigns cross-page fallback matches only among remaining unmatched rows.
    for require_same_page in [true, false] {
        // Sub-pass A: exact-label matches consume exact pairs first in O(1) per row.
        for i1 in 0..rows_1.len() {
            if matched_for_r1[i1].is_some() {
                continue;
            }
            let (lbl1, _, p1) = &keys_1[i1];
            let p1 = *p1;
            if lbl1.is_empty() {
                continue;
            }
            let mut exact_cands: Vec<usize> = Vec::new();
            if require_same_page {
                if let Some(v) = exact_by_page_and_lbl.get(&(p1, lbl1.as_str())) {
                    exact_cands.extend(v.iter().copied().filter(|id| !used_r2.contains(id)));
                }
            } else if let Some(v) = exact_by_lbl.get(lbl1.as_str()) {
                exact_cands.extend(v.iter().copied().filter(|id| !used_r2.contains(id)));
            }
            let best_cand = if exact_cands.len() == 1 {
                Some(exact_cands[0])
            } else if exact_cands.len() > 1 {
                exact_cands
                    .into_iter()
                    .max_by_key(|&i2| candidate_affinity(i1, i2))
            } else {
                None
            };
            if let Some(m_idx) = best_cand {
                used_r2.insert(m_idx);
                matched_for_r1[i1] = Some(m_idx);
            }
        }

        // Sub-pass B: fuzzy matching among remaining unmatched rows, page-scoped in Pass 1.
        for i1 in 0..rows_1.len() {
            if matched_for_r1[i1].is_some() {
                continue;
            }
            let (lbl1, q1, p1) = &keys_1[i1];
            let p1 = *p1;

            // Bounded candidate generation via page-scoped or global inverted token index (`VB-H42`, `VER-10`).
            let candidate_pool: Vec<usize> = if require_same_page {
                let Some(page_rows) = rows_by_page_r2.get(&p1) else {
                    continue;
                };
                let unmatched_on_page: Vec<usize> = page_rows
                    .iter()
                    .copied()
                    .filter(|i2| !used_r2.contains(i2))
                    .collect();
                if unmatched_on_page.len() <= 64 {
                    unmatched_on_page
                } else {
                    let mut hit_counts: HashMap<usize, usize> = HashMap::new();
                    for tok in &row_index_toks_1[i1] {
                        if let Some(postings) = inverted_r2_by_page.get(&(p1, tok.as_str())) {
                            if postings.len() > 128 {
                                continue;
                            }
                            for &i2 in postings {
                                if !used_r2.contains(&i2) {
                                    *hit_counts.entry(i2).or_insert(0) += 1;
                                }
                            }
                        }
                    }
                    if !hit_counts.is_empty() {
                        let mut ranked: Vec<(usize, usize)> = hit_counts.into_iter().collect();
                        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                        ranked.into_iter().take(64).map(|(i2, _)| i2).collect()
                    } else {
                        // Every shared token exceeded 128 same-page postings or the label had a
                        // typo with no rare token hits: rank a bounded slice of unmatched same-page
                        // rows by numeric/quote affinity instead of returning an empty pool.
                        let mut fallback: Vec<usize> =
                            unmatched_on_page.into_iter().take(512).collect();
                        fallback.sort_by_cached_key(|&i2| {
                            std::cmp::Reverse(candidate_affinity(i1, i2))
                        });
                        fallback.truncate(64);
                        fallback
                    }
                }
            } else if rows_2.len().saturating_sub(used_r2.len()) <= 64 {
                (0..rows_2.len())
                    .filter(|i2| !used_r2.contains(i2))
                    .collect()
            } else {
                let mut hit_counts: HashMap<usize, usize> = HashMap::new();
                for tok in &row_index_toks_1[i1] {
                    if let Some(postings) = inverted_r2.get(tok.as_str()) {
                        if postings.len() > 128 {
                            continue;
                        }
                        for &i2 in postings {
                            if !used_r2.contains(&i2) {
                                *hit_counts.entry(i2).or_insert(0) += 1;
                            }
                        }
                    }
                }
                if !hit_counts.is_empty() {
                    let mut ranked: Vec<(usize, usize)> = hit_counts.into_iter().collect();
                    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                    ranked.into_iter().take(64).map(|(i2, _)| i2).collect()
                } else {
                    let mut fallback: Vec<usize> = (0..rows_2.len())
                        .filter(|i2| !used_r2.contains(i2))
                        .take(512)
                        .collect();
                    fallback
                        .sort_by_cached_key(|&i2| std::cmp::Reverse(candidate_affinity(i1, i2)));
                    fallback.truncate(64);
                    fallback
                }
            };

            let mut fuzzy_cands: Vec<usize> = Vec::new();
            let qt1 = &qt_1_all[i1];
            let lbl1_chars = lbl1.chars().count();
            let q1_chars = q1.chars().count();
            for i2 in candidate_pool {
                let (lbl2, q2, p2) = &keys_2[i2];
                if require_same_page && p1 != *p2 {
                    continue;
                }
                let lbl_match = !lbl1.is_empty()
                    && !lbl2.is_empty()
                    && lbl1_chars.min(lbl2.chars().count()) >= 6
                    && (lbl2.contains(lbl1.as_str()) || lbl1.contains(lbl2.as_str()));
                let q_match = !q1.is_empty()
                    && !q2.is_empty()
                    && q1_chars.min(q2.chars().count()) >= 8
                    && (q2.contains(q1.as_str()) || q1.contains(q2.as_str()));
                let q_token_match = if !lbl_match && !q_match && !qt1.is_empty() {
                    let qt2 = &qt_2_all[i2];
                    let min_qt = qt1.len().min(qt2.len());
                    min_qt >= 4 && (qt1.intersection(qt2).count() as f64) / (min_qt as f64) >= 0.6
                } else {
                    false
                };
                let ent_match = if !lbl_match && !q_match && !q_token_match {
                    let e1 = rows_1[i1]
                        .get("entity_name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let e2 = rows_2[i2]
                        .get("entity_name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    !e1.trim().is_empty()
                        && !e2.trim().is_empty()
                        && row_strings_agree("entity_name", e1, e2)
                } else {
                    false
                };
                if lbl_match || q_match || q_token_match || ent_match {
                    fuzzy_cands.push(i2);
                }
            }
            let best_cand = if fuzzy_cands.len() == 1 {
                Some(fuzzy_cands[0])
            } else if fuzzy_cands.len() > 1 {
                fuzzy_cands
                    .into_iter()
                    .max_by_key(|&i2| candidate_affinity(i1, i2))
            } else {
                None
            };

            if let Some(m_idx) = best_cand {
                used_r2.insert(m_idx);
                matched_for_r1[i1] = Some(m_idx);
            }
        }
    }

    let mut matched_rows = 0usize;
    let mut consistent_rows = 0usize;
    let mut corroborated_rows: Vec<Value> = Vec::new();
    let mut corroborated_rows_r2: Vec<Value> = Vec::new();
    let mut uncorroborated_rows_r1: Vec<Value> = Vec::new();
    let mut uncorroborated_rows_r2_disputed: Vec<Value> = Vec::new();
    let mut row_field_mismatches: Vec<String> = Vec::new();

    for (i1, &row1) in rows_1.iter().enumerate() {
        let (lbl1, _, p1) = &keys_1[i1];
        let p1 = *p1;

        let Some(m_idx) = matched_for_r1[i1] else {
            uncorroborated_rows_r1.push(Value::Object(row1.clone()));
            continue;
        };
        matched_rows += 1;
        let row2 = rows_2[m_idx];
        let mut nums1 = nums_1_all[i1].clone();
        let mut nums2 = nums_2_all[m_idx].clone();

        // Reconcile numeric fields where one reader emitted 0.0 and the other emitted "-" / "nil"
        let diff_keys: Vec<String> = nums1
            .keys()
            .filter(|k| !nums2.contains_key(*k))
            .chain(nums2.keys().filter(|k| !nums1.contains_key(*k)))
            .cloned()
            .collect();
        for nk in diff_keys {
            if let std::collections::btree_map::Entry::Vacant(e) = nums1.entry(nk.clone()) {
                if let Some(fv) = row1.get(&nk).and_then(to_float) {
                    e.insert(fv);
                }
            } else if let std::collections::btree_map::Entry::Vacant(e) = nums2.entry(nk.clone()) {
                if let Some(fv) = row2.get(&nk).and_then(to_float) {
                    e.insert(fv);
                }
            }
        }

        let lbl_preview: String = lbl1.chars().take(30).collect();
        let mut row_ok = true;
        let p2 = row_page_opt(row2, r2);
        match (p1, p2) {
            (Some(a), Some(b)) if a != b => {
                row_ok = false;
                row_field_mismatches.push(format!(
                    "row '{lbl_preview}'.page: reader1={a} vs reader2={b}"
                ));
            }
            (Some(a), None) | (None, Some(a)) => {
                row_ok = false;
                row_field_mismatches.push(format!(
                    "row '{lbl_preview}'.page present on only one reader ({a})"
                ));
            }
            _ => {}
        }

        let mut uncorroborated_row_keys: HashSet<String> = HashSet::new();
        let all_row_num_keys: BTreeSet<String> =
            nums1.keys().chain(nums2.keys()).cloned().collect();
        for nk in all_row_num_keys {
            match (nums1.get(&nk), nums2.get(&nk)) {
                (Some(&v1), Some(&v2)) => {
                    let (eff_abs, eff_rel) = if is_exact_identifier_numeric_key(&nk) {
                        (0.0, 0.0)
                    } else {
                        (abs_tol, num_rel_tol)
                    };
                    if !within_symmetric_tol(v1, v2, eff_abs, eff_rel) {
                        row_ok = false;
                        row_field_mismatches.push(format!(
                            "row '{lbl_preview}'.{nk}: reader1={v1:.2} vs reader2={v2:.2}"
                        ));
                    }
                }
                (one, other) => {
                    let renamed_only = !has_explicit_schema
                        && one
                            .or(other)
                            .is_some_and(|&v| figure_in_both_quotes(row1, row2, v));
                    if is_required_schema_field(&nk) && !renamed_only {
                        row_ok = false;
                        row_field_mismatches.push(format!(
                            "row '{lbl_preview}' missing numeric field '{nk}' on one reader"
                        ));
                    } else {
                        // Strip uncorroborated extra numeric column from corroborated_rows so it
                        // can never leak into downstream X1 metric pools.
                        uncorroborated_row_keys.insert(nk);
                    }
                }
            }
        }

        // Compare non-meta non-numeric fields across row1 ∪ row2 (including `year`/`fy`/`financial_year`!).
        let all_other_keys: BTreeSet<&String> = row1.keys().chain(row2.keys()).collect();
        for sk in all_other_keys {
            if QUORUM_META_SKIP_KEYS.contains(&sk.as_str())
                || nums1.contains_key(sk)
                || nums2.contains_key(sk)
            {
                continue;
            }
            let v1 = row1.get(sk);
            let v2 = row2.get(sk);
            if is_blank_or_null_val(v1) && is_blank_or_null_val(v2) {
                continue;
            }
            let req_key = is_required_schema_field(sk);
            if is_blank_or_null_val(v1) != is_blank_or_null_val(v2) {
                // Without a declared schema, a descriptive column only one reader added is
                // dropped. Columns that change what a shared figure means still fail the row.
                let extra_description = !has_explicit_schema
                    && clean_type != "union_budget_sbe"
                    && v1.or(v2).is_some_and(Value::is_string)
                    && !changes_row_meaning(sk);
                if req_key && !extra_description {
                    row_ok = false;
                    row_field_mismatches.push(format!(
                        "row '{lbl_preview}'.{sk} present on only one reader"
                    ));
                } else {
                    uncorroborated_row_keys.insert(sk.clone());
                }
                continue;
            }
            if let (Some(val1), Some(val2)) = (v1, v2) {
                if !row_values_agree(sk, val1, val2, abs_tol, num_rel_tol, 0) {
                    let sk_low = sk.to_ascii_lowercase();
                    let is_optional_free_text = !req_key
                        && !is_exact_identifier_numeric_key(sk)
                        && val1.is_string()
                        && val2.is_string()
                        && !sk_low.contains("status")
                        && !sk_low.contains("recover")
                        && !sk_low.contains("verdict")
                        && !sk_low.contains("unit")
                        && !sk_low.contains("currency")
                        && string_polarities_match(
                            val1.as_str().unwrap_or(""),
                            val2.as_str().unwrap_or(""),
                        );
                    if is_optional_free_text {
                        uncorroborated_row_keys.insert(sk.clone());
                        continue;
                    }
                    row_ok = false;
                    if let (Some(b1), Some(b2)) = (val1.as_bool(), val2.as_bool()) {
                        row_field_mismatches.push(format!(
                            "row '{lbl_preview}'.{sk}: reader1={b1} vs reader2={b2}"
                        ));
                    } else if val1.is_string() && val2.is_string() {
                        row_field_mismatches
                            .push(format!("row '{lbl_preview}'.{sk} text diverges"));
                    } else {
                        row_field_mismatches
                            .push(format!("row '{lbl_preview}'.{sk} value diverges"));
                    }
                }
            }
        }

        // VB2-AWD-H21 + VER-15: Verify `verbatim_quote` polarity, recovery status, scale/percent/
        // numeric consistency, and textual coherence across readers before passing `verbatim_quote`
        // into X1. Handle one-sided omission explicitly so an omitted quote strips the uncorroborated
        // quote instead of being shadowed by numeric/polarity checks.
        let q1_raw = row1
            .get("verbatim_quote")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let q2_raw = row2
            .get("verbatim_quote")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let mut corroborated_quote_override: Option<String> = None;
        if q1_raw.is_empty() != q2_raw.is_empty() {
            // One reader omitted `verbatim_quote`: never pass an uncorroborated quote to X1.
            uncorroborated_row_keys.insert("verbatim_quote".to_string());
        } else if !q1_raw.is_empty() && !q2_raw.is_empty() {
            let quotes_polarity_ok = string_polarities_match(q1_raw, q2_raw)
                && RECOVERED_POSITIVE_RE.is_match(q1_raw) == RECOVERED_POSITIVE_RE.is_match(q2_raw)
                && OUTSTANDING_SIGNAL_RE.is_match(q1_raw) == OUTSTANDING_SIGNAL_RE.is_match(q2_raw);
            if !quotes_polarity_ok {
                row_ok = false;
                row_field_mismatches.push(format!(
                    "row '{lbl_preview}'.verbatim_quote recovery/polarity diverges between readers"
                ));
            } else {
                let q1_scales = extract_scale_multipliers_in_text(q1_raw);
                let q2_scales = extract_scale_multipliers_in_text(q2_raw);
                let partition_quote_nums = |q: &str| -> (Vec<f64>, Vec<f64>) {
                    let mut pct = Vec::new();
                    let mut plain = Vec::new();
                    for (_, end, val) in extract_numeric_token_spans(q) {
                        let (_, is_pct) = immediate_following_unit(&q[end..]);
                        if is_pct {
                            pct.push(val);
                        } else {
                            plain.push(val);
                        }
                    }
                    (pct, plain)
                };
                let (q1_pct, q1_plain) = partition_quote_nums(q1_raw);
                let (q2_pct, q2_plain) = partition_quote_nums(q2_raw);
                let nums_diverge = |a: &[f64], b: &[f64]| -> bool {
                    a.iter().any(|&n1| {
                        !b.iter()
                            .any(|&n2| within_symmetric_tol(n1, n2, abs_tol, num_rel_tol))
                    }) || b.iter().any(|&n2| {
                        !a.iter()
                            .any(|&n1| within_symmetric_tol(n1, n2, abs_tol, num_rel_tol))
                    })
                };
                if q1_scales != q2_scales {
                    row_ok = false;
                    row_field_mismatches.push(format!(
                        "row '{lbl_preview}'.verbatim_quote currency scale diverges between readers"
                    ));
                } else if nums_diverge(&q1_plain, &q2_plain) || nums_diverge(&q1_pct, &q2_pct) {
                    row_ok = false;
                    row_field_mismatches.push(format!(
                        "row '{lbl_preview}'.verbatim_quote numeric tokens diverge between readers"
                    ));
                } else {
                    let alpha1: BTreeSet<&str> = qt_1_all[i1]
                        .iter()
                        .copied()
                        .filter(|t| t.chars().count() >= 3 && t.chars().any(|c| c.is_alphabetic()))
                        .collect();
                    let alpha2: BTreeSet<&str> = qt_2_all[m_idx]
                        .iter()
                        .copied()
                        .filter(|t| t.chars().count() >= 3 && t.chars().any(|c| c.is_alphabetic()))
                        .collect();
                    if alpha1.len().min(alpha2.len()) >= 2
                        && alpha1.intersection(&alpha2).next().is_none()
                    {
                        row_ok = false;
                        row_field_mismatches.push(format!(
                            "row '{lbl_preview}'.verbatim_quote text is disjoint between readers"
                        ));
                    } else {
                        // Prefer the shorter corroborated quote when one reader strictly
                        // encloses the other, preventing uncorroborated suffix stuffing.
                        let nq1 = &keys_1[i1].1;
                        let nq2 = &keys_2[m_idx].1;
                        if !nq1.is_empty() && !nq2.is_empty() && nq1 != nq2 {
                            if nq1.contains(nq2.as_str()) {
                                corroborated_quote_override = Some(q2_raw.to_string());
                            } else if nq2.contains(nq1.as_str()) {
                                corroborated_quote_override = Some(q1_raw.to_string());
                            }
                        }
                    }
                }
            }
        }

        if row_ok {
            consistent_rows += 1;
            // Keep both original transcriptions in matched order. Accepted
            // label variants and rounding differences belong to their own
            // readers, while unilateral columns are unavailable to either.
            let project_row = |row: &Map<String, Value>| {
                let mut approved = Map::with_capacity(row.len());
                for (key, value) in row {
                    if !uncorroborated_row_keys.contains(key) {
                        approved.insert(key.clone(), value.clone());
                    }
                }
                if let Some(quote) = &corroborated_quote_override {
                    approved.insert("verbatim_quote".into(), Value::String(quote.clone()));
                }
                Value::Object(approved)
            };
            corroborated_rows.push(project_row(row1));
            corroborated_rows_r2.push(project_row(row2));
        } else {
            uncorroborated_rows_r1.push(Value::Object(row1.clone()));
            uncorroborated_rows_r2_disputed.push(Value::Object(row2.clone()));
        }
    }

    let mut uncorroborated_rows_r2 = uncorroborated_rows_r2_disputed;
    for (i2, &row2) in rows_2.iter().enumerate() {
        if !used_r2.contains(&i2) {
            uncorroborated_rows_r2.push(Value::Object(row2.clone()));
        }
    }

    let match_ratio = (matched_rows as f64) / (max_n as f64);
    let consistent_ratio = (consistent_rows as f64) / (max_n as f64);
    if is_budget_totals_mode && !row_field_mismatches.is_empty() {
        mismatches.extend(row_field_mismatches.iter().take(5).cloned());
    }
    if consistent_ratio < 0.75 {
        if !row_field_mismatches.is_empty() && !is_budget_totals_mode {
            mismatches.extend(row_field_mismatches.iter().take(5).cloned());
        }
        mismatches.push(format!(
            "per-row verified agreement too low ({consistent_rows}/{max_n} = {consistent_ratio:.2}, required>=0.75)"
        ));
    }

    let partial_corroboration = !corroborated_rows.is_empty()
        && (!uncorroborated_rows_r1.is_empty() || !uncorroborated_rows_r2.is_empty());
    let accepted = mismatches.is_empty();

    let mut checks = Map::new();
    checks.insert(
        "reading_agreement".into(),
        Value::String(if accepted { "pass" } else { "fail" }.into()),
    );
    checks.insert(
        "field_consistency".into(),
        Value::String(
            if consistent_ratio >= 0.75 {
                "pass"
            } else {
                "fail"
            }
            .into(),
        ),
    );

    let mut meta = Map::new();
    meta.insert(
        "mode".into(),
        Value::String(
            if is_budget_totals_mode {
                "column_sums_and_rows"
            } else {
                "generalized"
            }
            .into(),
        ),
    );
    meta.insert("row_counts".into(), json!([n1, n2]));
    meta.insert("matched_rows".into(), json!(matched_rows));
    meta.insert("consistent_rows".into(), json!(consistent_rows));
    meta.insert(
        "corroborated_rows".into(),
        Value::Array(corroborated_rows.clone()),
    );
    meta.insert(
        "uncorroborated_rows_r1".into(),
        Value::Array(uncorroborated_rows_r1),
    );
    meta.insert(
        "uncorroborated_rows_r2".into(),
        Value::Array(uncorroborated_rows_r2),
    );
    meta.insert("partial_corroboration".into(), json!(partial_corroboration));
    meta.insert("match_ratio".into(), json!(round4(match_ratio)));
    meta.insert("consistent_ratio".into(), json!(round4(consistent_ratio)));
    meta.insert("shared_numeric_columns".into(), json!(shared_num_cols));
    meta.insert(
        "row_field_mismatches".into(),
        json!(row_field_mismatches
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()),
    );
    meta.insert("mismatches".into(), json!(mismatches));

    VerificationOutcome {
        accepted,
        errors: mismatches,
        warnings: Vec::new(),
        checks,
        sanitized: json!({
            "corroborated_rows": corroborated_rows,
            "corroborated_rows_r2": corroborated_rows_r2
        }),
        meta,
    }
}

fn extract_configured_seed_urls(context: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen_canon: HashSet<String> = HashSet::new();
    let mut push_arr = |arr: &[Value]| {
        for item in arr {
            if let Some(su) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let canon = canonical_dedup_url(su);
                if seen_canon.insert(canon) {
                    out.push(su.to_string());
                }
            }
        }
    };
    if let Some(arr) = context.get("seed_urls").and_then(Value::as_array) {
        push_arr(arr);
    }
    for nested in ["discovery", "swarm"] {
        if let Some(arr) = context
            .get(nested)
            .and_then(|n| n.get("seed_urls"))
            .and_then(Value::as_array)
        {
            push_arr(arr);
        }
    }
    out
}

fn landing_matches_default(landing_raw: &str, default_landing: &str) -> bool {
    let canon_raw = canonical_dedup_url(landing_raw);
    let canon_default = canonical_dedup_url(default_landing);
    if canon_raw == canon_default {
        return true;
    }
    let (Ok(raw_url), Ok(def_url)) = (Url::parse(&canon_raw), Url::parse(&canon_default)) else {
        return false;
    };
    if raw_url.scheme() != def_url.scheme()
        || !raw_url.username().is_empty()
        || raw_url.password().is_some()
        || raw_url.port_or_known_default() != def_url.port_or_known_default()
        || raw_url.query().is_some()
        || raw_url.fragment().is_some()
    {
        return false;
    }
    let Some(raw_host) = raw_url.host_str().map(canonical_github_host) else {
        return false;
    };
    let Some(def_host) = def_url.host_str().map(canonical_github_host) else {
        return false;
    };
    if def_host != "github.com" || raw_host != "github.com" {
        return false;
    }
    let Some((scope_host, raw_owner, raw_repo)) = extract_github_repo_scope(landing_raw) else {
        return false;
    };
    if scope_host != "github.com" {
        return false;
    }
    let raw_segs: Vec<&str> = raw_url
        .path()
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if raw_segs.len() != 2 {
        return false;
    }
    def_url
        .path()
        .trim_end_matches('/')
        .eq_ignore_ascii_case(&format!("/{raw_owner}/{raw_repo}"))
}

/// Default landing page for an already validated source. Repository
/// mirrors belong to the specific project, never to the bare file host.
pub fn discovery_landing_page(url: &str) -> String {
    if let Some((host, owner, repo)) = extract_github_repo_scope(url) {
        return match host.as_str() {
            "raw.githubusercontent.com"
            | "media.githubusercontent.com"
            | "github.com"
            | "api.github.com" => format!("https://github.com/{owner}/{repo}"),
            _ => url.to_owned(),
        };
    }
    Url::parse(url)
        .ok()
        .map(|p| format!("{}/", p.origin().ascii_serialization()))
        .unwrap_or_default()
}

/// Older CLI and HTTP bundles contained prompts long enough to satisfy
/// the structural length checks. Match the prompts, leaving real excerpts
/// (including XML or other angle-bracketed text) eligible for review.
fn discovery_prompt(text: &str) -> bool {
    if !text.trim_start().starts_with('<') {
        return false;
    }
    matches!(
        text.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase()
            .as_str(),
        "<copy a short verbatim excerpt proving relevance>"
            | "<short verbatim excerpt from document showing relevance>"
            | "<short verbatim excerpt from the document showing relevance to audit_question>"
            | "<neutral descriptive title of this official document>"
            | "<official publisher>"
            | "<government body from untrusted_source_metadata.official_publisher>"
            | "<neutral factual notes >= 20 chars>"
    )
}

/// Deterministically verify a Stage 1 (S1) scout submission of official public-record files.
pub fn verify_source_discovery(submission: &Value, context: &Value) -> VerificationOutcome {
    let mut checks = Map::new();
    for k in [
        "official_domains",
        "sha256_fingerprints",
        "content_bounds",
        "neutrality_privacy",
        "metadata_schema",
        "deduplication",
    ] {
        checks.insert(k.into(), Value::String("unrecorded".into()));
    }

    // Fail closed on NUL object keys or excessive nesting depth (`VB-C01`).
    let clean_submission = match sanitize_nul_chars_checked(submission) {
        Ok(v) => v,
        Err(msg) => {
            checks.insert("neutrality_privacy".into(), Value::String("fail".into()));
            return VerificationOutcome {
                accepted: false,
                errors: vec![msg],
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta: Map::new(),
            };
        }
    };
    let submission = &clean_submission;

    let mut errors: Vec<String> = Vec::new();
    let cap = context
        .get("max_sources")
        .or_else(|| context.get("discovery").and_then(|d| d.get("max_sources")))
        .or_else(|| context.get("swarm").and_then(|s| s.get("max_sources")))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .map(|v| v.clamp(1, MAX_SWARM_DISCOVERY_SOURCES))
        .unwrap_or(10);

    let allowed_domains = extract_allowed_domains(context);
    let configured_seeds = extract_configured_seed_urls(context);
    let configured_seed_canon: HashSet<String> = configured_seeds
        .iter()
        .map(|su| canonical_dedup_url(su))
        .collect();

    let raw_sources_opt = if let Some(arr) = submission.as_array() {
        Some(arr)
    } else {
        submission
            .get("discovered_sources")
            .and_then(Value::as_array)
    };
    let discovered_sources = match raw_sources_opt {
        Some(arr) if !arr.is_empty() => arr,
        Some(_empty) => {
            // Allow completing an S1 discovery task with 0 sources ONLY when configured seed_urls
            // exist and the scout explicitly accounts for every configured seed URL as
            // `checked_no_qualifying_report` with validated official URLs and neutral, PII-free notes.
            let seed_outcomes_arr = submission.get("seed_outcomes").and_then(Value::as_array);
            if let Some(outcomes) = seed_outcomes_arr.filter(|a| !a.is_empty()) {
                let mut clean_coverage: Vec<Value> = Vec::new();
                let mut seen_seeds: HashSet<String> = HashSet::new();
                let mut empty_errs: Vec<String> = Vec::new();
                let mut empty_domain_failed = false;
                let mut empty_safety_failed = false;

                if configured_seeds.is_empty() {
                    empty_errs.push(
                        "Cannot complete empty discovery (no_qualifying_sources) because this task has no configured seed_urls."
                            .into(),
                    );
                }
                if outcomes.len() > MAX_SEED_OUTCOMES {
                    empty_errs.push(format!(
                        "seed_outcomes exceeds maximum {MAX_SEED_OUTCOMES} entries (got {}).",
                        outcomes.len()
                    ));
                } else {
                    for (o_idx, o_raw) in outcomes.iter().enumerate() {
                        let Some(o_obj) = o_raw.as_object() else {
                            empty_errs.push(format!("seed_outcomes[{o_idx}] must be an object."));
                            continue;
                        };
                        let (_, pii_entry) = scrub_pii_in_value_with_tags(o_raw);
                        if !pii_entry.is_empty() {
                            empty_safety_failed = true;
                            let uniq: BTreeSet<String> = pii_entry.into_iter().collect();
                            empty_errs.push(format!(
                                "seed_outcomes[{o_idx}] contains personal data (DPDP Act 2023): {}.",
                                uniq.into_iter().collect::<Vec<_>>().join(", ")
                            ));
                            continue;
                        }
                        let mut bad_o_terms = Vec::new();
                        scan_forbidden_terms_in_val(o_raw, &[], 0, &mut bad_o_terms);
                        if !bad_o_terms.is_empty() {
                            empty_safety_failed = true;
                            let uniq: BTreeSet<String> = bad_o_terms.into_iter().collect();
                            empty_errs.push(format!(
                                "seed_outcomes[{o_idx}] violates neutral wording (BNS Sec 356): {}.",
                                uniq.into_iter().take(5).collect::<Vec<_>>().join(", ")
                            ));
                            continue;
                        }
                        let s_url = first_nonempty_str(o_obj, &["seed_url", "url"]).unwrap_or("");
                        if s_url.is_empty() || (s_url.contains('<') && s_url.contains('>')) {
                            empty_errs.push(format!(
                                "seed_outcomes[{o_idx}].seed_url must be a concrete checked seed URL."
                            ));
                            continue;
                        }
                        if let Err(url_reason) =
                            check_official_public_record_url(s_url, &allowed_domains)
                        {
                            empty_domain_failed = true;
                            empty_errs.push(format!(
                                "seed_outcomes[{o_idx}].seed_url rejected: {url_reason}"
                            ));
                            continue;
                        }
                        let canon_s_url = canonical_dedup_url(s_url);
                        if !configured_seed_canon.is_empty()
                            && !configured_seed_canon.contains(&canon_s_url)
                        {
                            empty_domain_failed = true;
                            empty_errs.push(format!(
                                "seed_outcomes[{o_idx}].seed_url '{s_url}' is not one of this task's configured seed_urls."
                            ));
                            continue;
                        }
                        if !seen_seeds.insert(canon_s_url) {
                            empty_errs.push(format!(
                                "seed_outcomes[{o_idx}].seed_url '{s_url}' duplicates an earlier seed_outcome entry."
                            ));
                            continue;
                        }
                        let s_status = o_obj
                            .get("status")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_ascii_lowercase())
                            .unwrap_or_default();
                        if s_status != "checked_no_qualifying_report" {
                            empty_errs.push(format!(
                                "seed_outcomes[{o_idx}].status must be 'checked_no_qualifying_report' when discovered_sources is empty (got '{s_status}'); release instead if a seed was unreachable or unchecked."
                            ));
                            continue;
                        }
                        let s_notes: String = o_obj
                            .get("notes")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .unwrap_or("")
                            .chars()
                            .take(300)
                            .collect();
                        if s_notes.chars().count() < 20 || discovery_prompt(&s_notes) {
                            empty_errs.push(format!(
                                "seed_outcomes[{o_idx}].notes must be >= 20 chars documenting what was checked on '{s_url}'."
                            ));
                            continue;
                        }
                        clean_coverage.push(json!({
                            "seed_url": s_url,
                            "status": "checked_no_qualifying_report",
                            "sources_count": 0,
                            "notes": s_notes,
                        }));
                    }
                }
                for su in &configured_seeds {
                    let canon_req = canonical_dedup_url(su);
                    if !seen_seeds.contains(&canon_req) {
                        empty_errs.push(format!(
                            "Missing checked_no_qualifying_report seed_outcome for required seed URL '{su}'."
                        ));
                    }
                }
                if empty_errs.is_empty() && !clean_coverage.is_empty() {
                    checks.insert("official_domains".into(), Value::String("pass".into()));
                    checks.insert("neutrality_privacy".into(), Value::String("pass".into()));
                    checks.insert("metadata_schema".into(), Value::String("pass".into()));
                    let mut meta = Map::new();
                    meta.insert("no_qualifying_sources".into(), Value::Bool(true));
                    meta.insert("seed_coverage".into(), Value::Array(clean_coverage));
                    meta.insert("verified_count".into(), json!(0));
                    return VerificationOutcome {
                        accepted: true,
                        errors: Vec::new(),
                        warnings: Vec::new(),
                        checks,
                        sanitized: Value::Array(Vec::new()),
                        meta,
                    };
                }
                if empty_domain_failed {
                    checks.insert("official_domains".into(), Value::String("fail".into()));
                }
                if empty_safety_failed {
                    checks.insert("neutrality_privacy".into(), Value::String("fail".into()));
                }
                checks.insert("metadata_schema".into(), Value::String("fail".into()));
                return VerificationOutcome {
                    accepted: false,
                    errors: empty_errs,
                    warnings: Vec::new(),
                    checks,
                    sanitized: Value::Null,
                    meta: Map::new(),
                };
            }
            checks.insert("metadata_schema".into(), Value::String("fail".into()));
            return VerificationOutcome {
                accepted: false,
                errors: vec![
                    "discovered_sources must be a non-empty list of verified official document objects (or provide checked_no_qualifying_report seed_outcomes for every seed URL)."
                        .into(),
                ],
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta: Map::new(),
            };
        }
        None => {
            checks.insert("metadata_schema".into(), Value::String("fail".into()));
            return VerificationOutcome {
                accepted: false,
                errors: vec![
                    "discovered_sources must be a non-empty list of verified official document objects."
                        .into(),
                ],
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta: Map::new(),
            };
        }
    };
    if discovered_sources.len() > cap {
        checks.insert("content_bounds".into(), Value::String("fail".into()));
        return VerificationOutcome {
            accepted: false,
            errors: vec![format!(
                "discovered_sources exceeds this task's cap of {cap} source(s) (got {}).",
                discovered_sources.len()
            )],
            warnings: Vec::new(),
            checks,
            sanitized: Value::Null,
            meta: Map::new(),
        };
    }

    let known_urls: HashSet<String> = context
        .get("existing_urls")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(canonical_dedup_url)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let known_shas: HashSet<String> = context
        .get("existing_sha256s")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut seen_urls: HashSet<String> = HashSet::new();
    let mut seen_shas: HashSet<String> = HashSet::new();
    let mut verified: Vec<Value> = Vec::new();
    let mut skipped_dups: Vec<String> = Vec::new();

    let mut domain_checked = false;
    let mut sha_checked = false;
    let mut bounds_checked = false;
    let mut safety_checked = false;
    let mut schema_checked = false;
    let mut domain_failed = false;
    let mut sha_failed = false;
    let mut bounds_failed = false;
    let mut safety_failed = false;
    let mut schema_failed = false;

    for (idx, clean_item) in discovered_sources.iter().enumerate() {
        let where_str = format!("discovered_sources[{idx}]");
        let Some(item) = clean_item.as_object() else {
            schema_checked = true;
            schema_failed = true;
            errors.push(format!("{where_str} must be a JSON object."));
            continue;
        };

        safety_checked = true;
        let (_, pii_cats) = scrub_pii_in_value_with_tags(clean_item);
        if !pii_cats.is_empty() {
            safety_failed = true;
            let uniq: BTreeSet<String> = pii_cats.into_iter().collect();
            errors.push(format!(
                "{where_str} contains personal data (DPDP Act 2023): {}.",
                uniq.into_iter().collect::<Vec<_>>().join(", ")
            ));
            continue;
        }

        // Scan ENTIRE S1 source object (including relevance_quote, document_type, required_fields,
        // expected_grand_total keys, URLs, and extra fields) for BNS Sec 356 neutrality (`VB-H37`).
        let mut all_bad_terms = Vec::new();
        scan_forbidden_terms_in_val(clean_item, &[], 0, &mut all_bad_terms);
        if !all_bad_terms.is_empty() {
            safety_failed = true;
            let uniq: BTreeSet<String> = all_bad_terms.into_iter().collect();
            errors.push(format!(
                "{where_str} violates neutral wording (BNS Sec 356): {}.",
                uniq.into_iter().take(5).collect::<Vec<_>>().join(", ")
            ));
            continue;
        }

        domain_checked = true;
        let url = item
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if let Err(url_reason) = check_official_public_record_url(&url, &allowed_domains) {
            domain_failed = true;
            errors.push(format!("{where_str}.url rejected: {url_reason}"));
            continue;
        }

        sha_checked = true;
        let sha = item
            .get("sha256")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !SHA256_RE.is_match(&sha) {
            sha_failed = true;
            errors.push(format!(
                "{where_str}.sha256 must be a valid 64-character lowercase hex SHA-256."
            ));
            continue;
        }

        bounds_checked = true;
        let byte_len_opt =
            item.get("byte_length")
                .and_then(|v| if v.is_boolean() { None } else { v.as_i64() });
        let Some(byte_len) =
            byte_len_opt.filter(|&b| (MIN_SOURCE_BYTES..=MAX_SOURCE_BYTES).contains(&b))
        else {
            bounds_failed = true;
            errors.push(format!(
                "{where_str}.byte_length must be an integer between {MIN_SOURCE_BYTES} and {MAX_SOURCE_BYTES}."
            ));
            continue;
        };

        let ctype = normalize_content_type(
            item.get("content_type")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        if !ALLOWED_SOURCE_CONTENT_TYPES.contains(&ctype.as_str()) {
            bounds_failed = true;
            let disp = if ctype.is_empty() {
                "<missing>"
            } else {
                &ctype
            };
            errors.push(format!(
                "{where_str}.content_type '{disp}' is not an auditable document MIME type (e.g. application/pdf, text/csv, application/json, text/html)."
            ));
            continue;
        }

        schema_checked = true;
        if let Some(field) = ["title", "official_publisher", "relevance_quote"]
            .into_iter()
            .find(|key| {
                item.get(*key)
                    .and_then(Value::as_str)
                    .is_some_and(discovery_prompt)
            })
        {
            schema_failed = true;
            errors.push(format!("{where_str}.{field} still contains a template prompt. Replace it with evidence from the document."));
            continue;
        }
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let title_len = title.chars().count();
        if !(6..=220).contains(&title_len) {
            schema_failed = true;
            errors.push(format!("{where_str}.title must be 6..220 characters."));
            continue;
        }
        let publisher = item
            .get("official_publisher")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let pub_len = publisher.chars().count();
        if !(2..=200).contains(&pub_len) {
            schema_failed = true;
            errors.push(format!(
                "{where_str}.official_publisher must be 2..200 characters."
            ));
            continue;
        }
        let rel_quote = item
            .get("relevance_quote")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if norm_text(&rel_quote).chars().count() < 10 || rel_quote.chars().count() > 600 {
            schema_failed = true;
            errors.push(format!(
                "{where_str}.relevance_quote must be a non-empty excerpt (10..600 chars) from the document."
            ));
            continue;
        }

        let landing_raw = item
            .get("source_landing_page")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let default_landing = discovery_landing_page(&url);
        // A validated, pinned source may point back to its own repository.
        // Only the canonical derived metadata URL gets this treatment. The file
        // and every other supplied landing URL still require their usual checks.
        let landing =
            if landing_raw.is_empty() || landing_matches_default(landing_raw, &default_landing) {
                default_landing
            } else {
                if let Err(land_reason) =
                    check_official_public_record_url(landing_raw, &allowed_domains)
                {
                    domain_failed = true;
                    errors.push(format!(
                        "{where_str}.source_landing_page rejected: {land_reason}"
                    ));
                    continue;
                }
                landing_raw.to_string()
            };

        let doc_type = item
            .get("document_type")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "public_record".to_string());
        if doc_type.chars().count() > 64 {
            schema_failed = true;
            errors.push(format!(
                "{where_str}.document_type must be <= 64 characters."
            ));
            continue;
        }

        let mut page_count_out: Option<i64> = None;
        if let Some(pc_val) = item.get("page_count").filter(|v| !v.is_null()) {
            let valid = pc_val
                .as_i64()
                .filter(|&p| !pc_val.is_boolean() && (1..=5000).contains(&p));
            match valid {
                Some(p) => page_count_out = Some(p),
                None => {
                    bounds_failed = true;
                    errors.push(format!(
                        "{where_str}.page_count must be an integer between 1 and 5000."
                    ));
                    continue;
                }
            }
        }

        let mut table_pages_out: Option<[i64; 2]> = None;
        if let Some(tp_val) = item.get("table_pages").filter(|v| !v.is_null()) {
            let max_tp = page_count_out.unwrap_or(5000);
            let parsed_tp = tp_val.as_array().and_then(|arr| {
                if arr.len() != 2 {
                    return None;
                }
                let a = arr[0].as_i64().filter(|_| !arr[0].is_boolean())?;
                let b = arr[1].as_i64().filter(|_| !arr[1].is_boolean())?;
                (a >= 1 && a <= b && b <= max_tp).then_some([a, b])
            });
            match parsed_tp {
                Some(tp) => table_pages_out = Some(tp),
                None => {
                    schema_failed = true;
                    errors.push(format!(
                        "{where_str}.table_pages must be [start_page, end_page] with 1 <= start <= end <= {max_tp}."
                    ));
                    continue;
                }
            }
        }

        let extraction_goal = item
            .get("extraction_goal")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if !extraction_goal.is_empty() && extraction_goal.chars().count() > 500 {
            schema_failed = true;
            errors.push(format!(
                "{where_str}.extraction_goal must be <= 500 characters."
            ));
            continue;
        }

        let mut req_fields_clean: Vec<String> = Vec::new();
        if let Some(raw_rf) = item.get("required_fields").filter(|v| !v.is_null()) {
            match raw_rf.as_array() {
                Some(arr) if arr.len() <= 20 => {
                    let mut bad_rf = false;
                    for rf_val in arr {
                        let Some(s) = rf_val.as_str().map(str::trim).filter(|s| !s.is_empty())
                        else {
                            bad_rf = true;
                            break;
                        };
                        if s.chars().count() > 64 {
                            bad_rf = true;
                            break;
                        }
                        req_fields_clean.push(s.to_string());
                    }
                    if bad_rf {
                        schema_failed = true;
                        errors.push(format!(
                            "{where_str}.required_fields entries must be non-empty strings <= 64 characters."
                        ));
                        continue;
                    }
                }
                _ => {
                    schema_failed = true;
                    errors.push(format!(
                        "{where_str}.required_fields must be a list of up to 20 field names."
                    ));
                    continue;
                }
            }
        }

        let mut exp_gt_clean: Option<BTreeMap<String, f64>> = None;
        if let Some(raw_gt) = item.get("expected_grand_total").filter(|v| !v.is_null()) {
            let Some(gt_obj) = raw_gt
                .as_object()
                .filter(|m| !m.is_empty() && m.len() <= 30)
            else {
                schema_failed = true;
                errors.push(format!(
                    "{where_str}.expected_grand_total must be a non-empty numeric map (<= 30 columns) when provided."
                ));
                continue;
            };
            let mut parsed_gt = BTreeMap::new();
            let mut bad_gt = false;
            for (k, v) in gt_obj {
                let col = k.trim();
                match to_float(v) {
                    Some(num) if !col.is_empty() && col.chars().count() <= 64 => {
                        parsed_gt.insert(col.to_string(), num);
                    }
                    _ => {
                        schema_failed = true;
                        errors.push(format!(
                            "{where_str}.expected_grand_total['{col}'] must have a valid column name (<= 64 chars) and finite number."
                        ));
                        bad_gt = true;
                        break;
                    }
                }
            }
            if bad_gt {
                continue;
            }
            exp_gt_clean = Some(parsed_gt);
        }

        let canon_url = canonical_dedup_url(&url);
        if seen_urls.contains(&canon_url)
            || seen_shas.contains(&sha)
            || known_urls.contains(&canon_url)
            || known_shas.contains(&sha)
        {
            skipped_dups.push(url);
            continue;
        }
        seen_urls.insert(canon_url);
        seen_shas.insert(sha.clone());

        let mut clean_entry = Map::new();
        clean_entry.insert("url".into(), Value::String(url));
        clean_entry.insert("sha256".into(), Value::String(sha));
        clean_entry.insert("byte_length".into(), json!(byte_len));
        clean_entry.insert("content_type".into(), Value::String(ctype));
        clean_entry.insert("title".into(), Value::String(title));
        clean_entry.insert("official_publisher".into(), Value::String(publisher));
        clean_entry.insert("source_landing_page".into(), Value::String(landing));
        clean_entry.insert("relevance_quote".into(), Value::String(rel_quote));
        clean_entry.insert("document_type".into(), Value::String(doc_type));
        if let Some(pc) = page_count_out {
            clean_entry.insert("page_count".into(), json!(pc));
        }
        if let Some(tp) = table_pages_out {
            clean_entry.insert("table_pages".into(), json!(tp));
        }
        if !extraction_goal.is_empty() {
            clean_entry.insert("extraction_goal".into(), Value::String(extraction_goal));
        }
        if !req_fields_clean.is_empty() {
            clean_entry.insert("required_fields".into(), json!(req_fields_clean));
        }
        if let Some(gt) = exp_gt_clean {
            clean_entry.insert("expected_grand_total".into(), json!(gt));
        }
        verified.push(Value::Object(clean_entry));
    }

    let check_state = |checked: bool, failed: bool| -> Value {
        Value::String(
            if failed {
                "fail"
            } else if checked {
                "pass"
            } else {
                "unrecorded"
            }
            .into(),
        )
    };
    checks.insert(
        "official_domains".into(),
        check_state(domain_checked, domain_failed),
    );
    checks.insert(
        "sha256_fingerprints".into(),
        check_state(sha_checked, sha_failed),
    );
    checks.insert(
        "content_bounds".into(),
        check_state(bounds_checked, bounds_failed),
    );
    checks.insert(
        "neutrality_privacy".into(),
        check_state(safety_checked, safety_failed),
    );
    checks.insert(
        "metadata_schema".into(),
        check_state(schema_checked, schema_failed),
    );

    if errors.is_empty() && verified.is_empty() {
        checks.insert("deduplication".into(), Value::String("fail".into()));
        errors.push(
            "All submitted sources are duplicates of documents already registered for this mission."
                .into(),
        );
    } else if !verified.is_empty() {
        checks.insert("deduplication".into(), Value::String("pass".into()));
    } else if !skipped_dups.is_empty() {
        checks.insert("deduplication".into(), Value::String("fail".into()));
    } else {
        checks.insert("deduplication".into(), Value::String("unrecorded".into()));
    }

    // Per-seed archive coverage (strict duplicate, configured-seed, and status validation, `VB-M72`)
    let mut reported_outcomes: HashMap<String, (String, String)> = HashMap::new();
    let seed_outcomes_opt = submission
        .get("seed_outcomes")
        .or_else(|| context.get("seed_outcomes"))
        .and_then(Value::as_array);
    if let Some(outcomes) = seed_outcomes_opt {
        if outcomes.len() > MAX_SEED_OUTCOMES {
            schema_checked = true;
            schema_failed = true;
            errors.push(format!(
                "seed_outcomes exceeds maximum {MAX_SEED_OUTCOMES} entries (got {}).",
                outcomes.len()
            ));
        } else {
            for (o_idx, o_raw) in outcomes.iter().enumerate() {
                if !o_raw.is_object() {
                    schema_checked = true;
                    schema_failed = true;
                    errors.push(format!("seed_outcomes[{o_idx}] must be an object."));
                    continue;
                }
                let clean_o = match sanitize_nul_chars_checked(o_raw) {
                    Ok(v) => v,
                    Err(msg) => {
                        safety_checked = true;
                        safety_failed = true;
                        errors.push(format!("seed_outcomes[{o_idx}]: {msg}"));
                        continue;
                    }
                };
                let Some(o_obj) = clean_o.as_object() else {
                    continue;
                };
                let (_, pii_entry) = scrub_pii_in_value_with_tags(&clean_o);
                if !pii_entry.is_empty() {
                    safety_checked = true;
                    safety_failed = true;
                    let uniq: BTreeSet<String> = pii_entry.into_iter().collect();
                    errors.push(format!(
                        "seed_outcomes[{o_idx}] contains personal data (DPDP Act 2023): {}.",
                        uniq.into_iter().collect::<Vec<_>>().join(", ")
                    ));
                    continue;
                }
                let mut bad_o_terms = Vec::new();
                scan_forbidden_terms_in_val(&clean_o, &[], 0, &mut bad_o_terms);
                if !bad_o_terms.is_empty() {
                    safety_checked = true;
                    safety_failed = true;
                    let uniq: BTreeSet<String> = bad_o_terms.into_iter().collect();
                    errors.push(format!(
                        "seed_outcomes[{o_idx}] violates neutral wording (BNS Sec 356): {}.",
                        uniq.into_iter().take(5).collect::<Vec<_>>().join(", ")
                    ));
                    continue;
                }
                let s_url = first_nonempty_str(o_obj, &["seed_url", "url"]).unwrap_or("");
                if s_url.is_empty() || (s_url.contains('<') && s_url.contains('>')) {
                    schema_checked = true;
                    schema_failed = true;
                    errors.push(format!(
                        "seed_outcomes[{o_idx}].seed_url must be a concrete checked seed URL."
                    ));
                    continue;
                }
                if let Err(url_reason) = check_official_public_record_url(s_url, &allowed_domains) {
                    domain_checked = true;
                    domain_failed = true;
                    errors.push(format!(
                        "seed_outcomes[{o_idx}].seed_url rejected: {url_reason}"
                    ));
                    continue;
                }
                let canon_s_url = canonical_dedup_url(s_url);
                if !configured_seed_canon.is_empty()
                    && !configured_seed_canon.contains(&canon_s_url)
                {
                    domain_checked = true;
                    domain_failed = true;
                    errors.push(format!(
                        "seed_outcomes[{o_idx}].seed_url '{s_url}' is not one of this task's configured seed_urls."
                    ));
                    continue;
                }
                if reported_outcomes.contains_key(&canon_s_url) {
                    schema_checked = true;
                    schema_failed = true;
                    errors.push(format!(
                        "seed_outcomes[{o_idx}].seed_url '{s_url}' duplicates an earlier seed_outcome entry."
                    ));
                    continue;
                }
                let s_status = o_obj
                    .get("status")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if !VALID_SEED_OUTCOME_STATUSES.contains(&s_status.as_str()) {
                    schema_checked = true;
                    schema_failed = true;
                    errors.push(format!(
                        "seed_outcomes[{o_idx}].status '{s_status}' must be one of [{}].",
                        VALID_SEED_OUTCOME_STATUSES.join(", ")
                    ));
                    continue;
                }
                let s_notes: String = o_obj
                    .get("notes")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("")
                    .chars()
                    .take(300)
                    .collect();
                if discovery_prompt(&s_notes) {
                    schema_checked = true;
                    schema_failed = true;
                    errors.push(format!(
                        "seed_outcomes[{o_idx}].notes still contains a template prompt."
                    ));
                    continue;
                }
                reported_outcomes.insert(canon_s_url, (s_status, s_notes));
            }
        }
    }

    let mut seed_coverage: Vec<Value> = Vec::new();
    for s_url in &configured_seeds {
        let canon_seed = canonical_dedup_url(s_url);
        let matched_cnt = verified
            .iter()
            .filter(|src| {
                src.get("source_landing_page")
                    .and_then(Value::as_str)
                    .map(canonical_dedup_url)
                    .as_deref()
                    == Some(canon_seed.as_str())
                    || src
                        .get("url")
                        .and_then(Value::as_str)
                        .map(canonical_dedup_url)
                        .as_deref()
                        == Some(canon_seed.as_str())
            })
            .count();
        if matched_cnt > 0 {
            let notes = reported_outcomes
                .get(&canon_seed)
                .map(|(_, n)| n.clone())
                .unwrap_or_default();
            seed_coverage.push(json!({
                "seed_url": s_url,
                "status": "sources_found",
                "sources_count": matched_cnt,
                "notes": notes,
            }));
        } else if let Some((st, notes)) = reported_outcomes.get(&canon_seed) {
            seed_coverage.push(json!({
                "seed_url": s_url,
                "status": st,
                "sources_count": 0,
                "notes": notes,
            }));
        } else {
            seed_coverage.push(json!({
                "seed_url": s_url,
                "status": "unchecked",
                "sources_count": 0,
                "notes": "",
            }));
        }
    }

    checks.insert(
        "official_domains".into(),
        check_state(domain_checked, domain_failed),
    );
    checks.insert(
        "neutrality_privacy".into(),
        check_state(safety_checked, safety_failed),
    );
    checks.insert(
        "metadata_schema".into(),
        check_state(schema_checked, schema_failed),
    );
    let accepted = errors.is_empty() && !verified.is_empty();
    ensure_not_all_pass_when_rejected(accepted, &mut checks);

    let mut meta = Map::new();
    meta.insert("verified_count".into(), json!(verified.len()));
    meta.insert("skipped_duplicates".into(), json!(skipped_dups));
    meta.insert("seed_coverage".into(), Value::Array(seed_coverage));

    VerificationOutcome {
        accepted,
        errors,
        warnings: Vec::new(),
        checks,
        sanitized: Value::Array(verified),
        meta,
    }
}

fn ensure_not_all_pass_when_rejected(accepted: bool, checks: &mut Map<String, Value>) {
    if !accepted {
        let all_pass = !checks.is_empty() && checks.values().all(|v| v.as_str() == Some("pass"));
        if all_pass {
            checks.insert("schema_fields".into(), Value::String("fail".into()));
        }
    }
}

fn strip_digit_commas(text: &str) -> String {
    collapse_valid_digit_commas(text)
}

fn norm_text_for_quote(text: &str) -> String {
    norm_text(&strip_digit_commas(text))
}

fn norm_quote_matches_row(norm_quote: &str, norm_row: &str) -> bool {
    norm_quote_matches_text(norm_quote, norm_row)
}

/// Parse a lowercased column/metric key's explicit INR or magnitude scale suffix after applying
/// numeric-threshold bucket guards (e.g. `cases_paid_10_lakh`, `tenders_above_5_crore`,
/// `bucket_5_lakh_crore`).
///
/// Returns `(prefix_parts, candidate_mult, is_compound_scale, has_explicit_currency)`.
fn parse_col_name_scale_suffix(ck: &str) -> Option<(Vec<&str>, f64, bool, bool)> {
    let parts: Vec<&str> = ck.split('_').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    let last = *parts.last()?;
    let prev = parts[parts.len() - 2];

    // Check two-word Indian compound fiscal scale suffixes (`_lakh_crore`, `_thousand_crore`,
    // `_hundred_crore`, `_hundred_lakh`) BEFORE single-token matching (`W3-AWD-H10`).
    let compound_mult = if is_compound_scale_pair(prev, last) {
        let compound = format!("{prev} {last}");
        try_unit_to_inr_multiplier(&compound)
    } else {
        None
    };

    // Numeric threshold qualifiers (e.g. `cases_paid_10_lakh`, `cases_paid_less_than_10_lakh`,
    // `tenders_above_5_crore`, `bucket_5_lakh_crore`) describe a monetary bucket on a count metric,
    // NOT an INR unit! Preserve calendar years (`budget_2024_crore`, `budget_2024_lakh_crore`) and
    // fiscal-year pairs (`be_2025_26_crore`, `actuals_2023_24_cr`, `allocation_2023_24_lakhs`,
    // `be_2025_26_lakh_crore`) as dates, not threshold buckets.
    let is_numeric_tok = |t: &str| {
        t.bytes().any(|b| b.is_ascii_digit()) && t.chars().all(|c| c.is_ascii_digit() || c == '.')
    };
    let is_year_tok = |t: &str| {
        t.len() == 4
            && t.bytes().all(|b| b.is_ascii_digit())
            && t.parse::<u32>().is_ok_and(|y| (1900..=2099).contains(&y))
    };
    let is_fy_suffix_pair = |year_prev: &str, short_yr: &str| {
        is_year_tok(year_prev)
            && short_yr.len() == 2
            && short_yr.bytes().all(|b| b.is_ascii_digit())
    };
    let scale_start = if compound_mult.is_some() {
        parts.len() - 2
    } else {
        parts.len() - 1
    };
    if scale_start >= 1 {
        let before_scale = parts[scale_start - 1];
        let before_is_year_or_fy = is_year_tok(before_scale)
            || (scale_start >= 2 && is_fy_suffix_pair(parts[scale_start - 2], before_scale));
        if is_numeric_tok(before_scale) && !before_is_year_or_fy {
            return None;
        }
    }
    const COUNT_PREFIXES: &[&str] = &[
        "cases",
        "count",
        "num",
        "deaths",
        "beneficiaries",
        "families",
        "workers",
        "persons",
        "tenders",
        "contracts",
        "projects",
        "schools",
        "hospitals",
    ];
    if parts
        .first()
        .is_some_and(|first| COUNT_PREFIXES.contains(first))
        && (1..scale_start).any(|idx| {
            let t = parts[idx];
            let is_yr = is_year_tok(t) || (idx >= 2 && is_fy_suffix_pair(parts[idx - 1], t));
            (is_numeric_tok(t) && !is_yr)
                || matches!(
                    t,
                    "below" | "above" | "under" | "over" | "less" | "more" | "upto" | "exceeding"
                )
        })
    {
        return None;
    }

    let candidate_mult = if let Some(mult) = compound_mult {
        Some(mult)
    } else if matches!(last, "bn" | "billion" | "billions") {
        Some(1_000_000_000.0)
    } else if matches!(last, "cr" | "crore" | "crores") {
        Some(10_000_000.0)
    } else if matches!(last, "mn" | "million" | "millions") {
        Some(1_000_000.0)
    } else if matches!(last, "lakh" | "lakhs" | "lac" | "lacs") {
        Some(100_000.0)
    } else if matches!(last, "thousand" | "thousands")
        || (matches!(last, "000" | "000s") && matches!(prev, "rs" | "inr" | "in" | "rupees"))
    {
        Some(1_000.0)
    } else if matches!(last, "inr" | "rs" | "rupees") {
        Some(1.0)
    } else {
        None
    }?;

    let has_explicit_currency = parts
        .iter()
        .any(|p| matches!(*p, "inr" | "rs" | "rupee" | "rupees"));
    let effective_scale_start = if compound_mult.is_some()
        || (matches!(last, "000" | "000s") && matches!(prev, "rs" | "inr" | "in" | "rupees"))
    {
        parts.len().saturating_sub(2)
    } else {
        parts.len().saturating_sub(1)
    };
    Some((
        parts[..effective_scale_start].to_vec(),
        candidate_mult,
        compound_mult.is_some(),
        has_explicit_currency,
    ))
}

fn col_name_inr_multiplier(col_key: &str) -> Option<f64> {
    let ck = col_key.trim().to_ascii_lowercase();
    let (prefix_parts, candidate_mult, _is_compound, has_explicit_currency) =
        parse_col_name_scale_suffix(&ck)?;

    if has_explicit_currency {
        return Some(candidate_mult);
    }

    // Pure magnitude suffixes (`_thousand`, `_lakh`, `_crore`, `_million`, `_billion`, `_in_000`,
    // `_lakh_crore`) require an allowlisted monetary stem (`VER-05`/`VER-06`) so non-monetary
    // physical/count columns (`production_thousand`, `output_lakh`, `passengers_crore`, `coal_lakh`,
    // `ore_thousand`, `electors_lakh`, `total_cases_lakh`, `pending_cases_lakh`, `planned_houses_lakh`)
    // never pollute `inr_pool`, while standard financial schemas (`contract_value_crore`,
    // `tender_value_lakh`, `scheme_allocation_crore`, `audit_loss_crore`, `pending_dues_crore`,
    // `available_balance_crore`, `project_shortfall_crore`) are cleanly recognized.
    if prefix_parts.is_empty()
        || prefix_parts
            .iter()
            .any(|tok| HARD_NON_MONETARY_COL_TOKENS.contains(tok))
    {
        return None;
    }
    if prefix_parts
        .iter()
        .any(|tok| STRONG_MONETARY_COL_STEMS.contains(tok))
    {
        return Some(candidate_mult);
    }
    if prefix_parts.iter().any(|tok| {
        NON_MONETARY_ENTITY_COL_TOKENS.contains(tok) && !matches!(*tok, "fy" | "year" | "years")
    }) {
        return None;
    }
    if prefix_parts
        .iter()
        .any(|tok| FINANCIAL_COL_STEMS.contains(tok) || AMBIGUOUS_MONETARY_COL_STEMS.contains(tok))
    {
        return Some(candidate_mult);
    }
    None
}

/// Secondary X1 `anomaly_metrics` guard (`VER-05`/`VER-06`): when a metric key carries an explicit
/// magnitude scale suffix AND a strong/financial stem (or a compound Indian fiscal scale like
/// `_lakh_crore` with any monetary stem) even alongside a non-monetary count noun, require scaled
/// INR grounding instead of falling back to unscaled `general_pool`.
fn metric_key_scaled_monetary_multiplier(mk: &str) -> Option<f64> {
    let ck = mk.trim().to_ascii_lowercase();
    let (prefix_parts, candidate_mult, is_compound, has_explicit_currency) =
        parse_col_name_scale_suffix(&ck)?;
    if has_explicit_currency {
        return Some(candidate_mult);
    }
    if prefix_parts.is_empty()
        || prefix_parts
            .iter()
            .any(|tok| HARD_NON_MONETARY_COL_TOKENS.contains(tok))
    {
        return None;
    }
    let has_financial_or_strong = prefix_parts
        .iter()
        .any(|tok| STRONG_MONETARY_COL_STEMS.contains(tok) || FINANCIAL_COL_STEMS.contains(tok));
    let has_ambiguous = prefix_parts
        .iter()
        .any(|tok| AMBIGUOUS_MONETARY_COL_STEMS.contains(tok));
    if has_financial_or_strong || (is_compound && has_ambiguous) {
        Some(candidate_mult)
    } else {
        None
    }
}

fn row_is_purely_recovered(row: &Map<String, Value>) -> bool {
    let explicit_recovered = row.get("recovered").and_then(Value::as_bool);
    if explicit_recovered == Some(false) {
        return false;
    }
    let parts: Vec<&str> = [
        "status_text",
        "status",
        "remarks",
        "notes",
        "label",
        "verbatim_quote",
    ]
    .iter()
    .filter_map(|k| row.get(*k).and_then(Value::as_str))
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .collect();
    let joined = parts.join(" ");
    if explicit_recovered == Some(true) {
        return !OUTSTANDING_SIGNAL_RE.is_match(&joined) && !NEGATED_RECOVERY_RE.is_match(&joined);
    }
    if parts.is_empty() {
        return false;
    }
    RECOVERED_POSITIVE_RE.is_match(&joined)
        && !OUTSTANDING_SIGNAL_RE.is_match(&joined)
        && !NEGATED_RECOVERY_RE.is_match(&joined)
}

fn entity_distinctive_tokens(name: &str) -> Vec<String> {
    let norm = norm_text(name);
    let toks: Vec<String> = norm
        .split_whitespace()
        .filter(|w| w.chars().count() >= 3 && !ENTITY_NAME_AGREEMENT_STOPWORDS.contains(w))
        .map(ToString::to_string)
        .collect();
    if !toks.is_empty() {
        toks
    } else {
        norm.split_whitespace()
            .filter(|w| w.chars().count() >= 2 && !ENTITY_NAME_AGREEMENT_STOPWORDS.contains(w))
            .map(ToString::to_string)
            .collect()
    }
}

fn single_entity_name_matches(submitted: &str, row_entity: &str) -> bool {
    let norm_sub = norm_text(submitted);
    let norm_row = norm_text(row_entity);
    if norm_sub.is_empty() || norm_row.is_empty() {
        return false;
    }
    if norm_sub == norm_row {
        return true;
    }
    // Reject conflicting explicit numeric or Roman-numeral qualifiers FIRST (`VB-H39`):
    // e.g. "Corridor 4" vs "Corridor 3", "Ward 1" vs "Ward 2", "Phase II" vs "Phase III".
    let q_sub = entity_numeric_qualifiers(&norm_sub);
    let q_row = entity_numeric_qualifiers(&norm_row);
    if !q_sub.is_empty()
        && !q_row.is_empty()
        && !q_sub.is_subset(&q_row)
        && !q_row.is_subset(&q_sub)
    {
        return false;
    }

    let w_sub: Vec<&str> = norm_sub.split_whitespace().collect();
    let w_row: Vec<&str> = norm_row.split_whitespace().collect();
    let a_sub = entity_single_letter_qualifiers(&w_sub);
    let a_row = entity_single_letter_qualifiers(&w_row);
    if !a_sub.is_empty()
        && !a_row.is_empty()
        && !a_sub.is_subset(&a_row)
        && !a_row.is_subset(&a_sub)
    {
        return false;
    }

    if entity_names_agree_normalized(submitted, row_entity, &norm_sub, &norm_row, &w_sub, &w_row) {
        return true;
    }

    // Boundary-aware containment for multi-word entities (never matching "Ward No 1" inside
    // "Ward No 12", stopword-only prefixes like "Government of", or purely generic institutional
    // phrases like "Municipal Water", `VB-H39`, `VER-07`).
    let min_chars = norm_sub.chars().count().min(norm_row.chars().count());
    if min_chars >= 8
        && (norm_quote_matches_text(&norm_sub, &norm_row)
            || norm_quote_matches_text(&norm_row, &norm_sub))
    {
        let shorter = if norm_sub.chars().count() <= norm_row.chars().count() {
            &norm_sub
        } else {
            &norm_row
        };
        let shorter_toks = entity_distinctive_tokens(shorter);
        let shorter_refs: Vec<&str> = shorter_toks.iter().map(String::as_str).collect();
        if shorter.split_whitespace().count() >= 2
            && shorter_refs
                .iter()
                .any(|t| !ENTITY_GENERIC_INSTITUTIONAL_NOUNS.contains(t))
            && !has_unmatched_leading_proper_noun_for_sector_overlap(&w_sub, &w_row, &shorter_refs)
        {
            return true;
        }
    }

    let sub_toks: HashSet<String> = entity_distinctive_tokens(submitted).into_iter().collect();
    let row_toks: HashSet<String> = entity_distinctive_tokens(row_entity).into_iter().collect();
    if sub_toks.is_empty() || row_toks.is_empty() {
        return false;
    }
    if sub_toks == row_toks && q_sub == q_row && a_sub == a_row {
        return true;
    }
    let overlap_toks: Vec<&str> = sub_toks
        .intersection(&row_toks)
        .map(String::as_str)
        .collect();
    let has_specific_overlap = overlap_toks
        .iter()
        .any(|t| !ENTITY_GENERIC_INSTITUTIONAL_NOUNS.contains(t));
    if !has_specific_overlap
        || has_unmatched_leading_proper_noun_for_sector_overlap(&w_sub, &w_row, &overlap_toks)
    {
        return false;
    }
    let overlap_cnt = overlap_toks.len();
    if sub_toks.is_subset(&row_toks) || row_toks.is_subset(&sub_toks) {
        return overlap_cnt >= 2 || (sub_toks.len() == 1 && row_toks.len() == 1);
    }
    let r1 = (overlap_cnt as f64) / (sub_toks.len() as f64);
    let r2 = (overlap_cnt as f64) / (row_toks.len() as f64);
    r1 >= 0.8 && r2 >= 0.8
}

fn row_matches_entity(entity_name: &str, row: &Map<String, Value>) -> bool {
    let norm_ent = norm_text(entity_name);
    if norm_ent.chars().count() < 2 {
        return false;
    }
    let row_ent = row
        .get("entity_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !row_ent.is_empty() {
        return single_entity_name_matches(entity_name, row_ent);
    }
    let combined = norm_text(&format!(
        "{} {}",
        row.get("label").and_then(Value::as_str).unwrap_or(""),
        row.get("verbatim_quote")
            .and_then(Value::as_str)
            .unwrap_or("")
    ));
    if combined.is_empty() {
        return false;
    }
    if norm_quote_matches_text(&norm_ent, &combined) {
        return true;
    }
    let q_ent = entity_numeric_qualifiers(&norm_ent);
    let q_comb = entity_numeric_qualifiers(&combined);
    if !q_ent.is_empty() && !q_ent.is_subset(&q_comb) {
        return false;
    }
    let ent_toks = entity_distinctive_tokens(entity_name);
    !ent_toks.is_empty()
        && ent_toks
            .iter()
            .all(|tok| norm_quote_matches_text(tok, &combined))
}

fn scan_forbidden_terms_in_val(
    val: &Value,
    skip_keys: &[&str],
    depth: usize,
    hits: &mut Vec<String>,
) {
    if depth > MAX_FORBIDDEN_TERM_SCAN_DEPTH {
        hits.push("max_nesting_depth_exceeded".to_string());
        return;
    }
    match val {
        Value::String(s) => {
            if !s.trim().is_empty() {
                hits.extend(scan_forbidden_terms(s));
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if depth == 0 && skip_keys.contains(&k.as_str()) {
                    continue;
                }
                if !k.trim().is_empty() {
                    hits.extend(scan_forbidden_terms(k));
                }
                scan_forbidden_terms_in_val(v, skip_keys, depth + 1, hits);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scan_forbidden_terms_in_val(item, skip_keys, depth + 1, hits);
            }
        }
        _ => {}
    }
}

/// Structural BNS Sec 356 scanner for X1 finding objects: scans EVERY key & value (including
/// `citations` and sibling keys inside `evidence_quotes[*]`), exempting ONLY direct string
/// `evidence_quotes[q_idx].verbatim_quote` where `q_idx` matched a verified Stage 2 row (`VB-H37`).
fn scan_x1_finding_forbidden_terms(
    val: &Value,
    depth: usize,
    in_evidence_quotes_arr: bool,
    in_grounded_quote_item: bool,
    grounded_quote_indices: &HashSet<usize>,
    hits: &mut Vec<String>,
) {
    if depth > MAX_FORBIDDEN_TERM_SCAN_DEPTH {
        hits.push("max_nesting_depth_exceeded".to_string());
        return;
    }
    match val {
        Value::String(s) => {
            if !s.trim().is_empty() {
                hits.extend(scan_forbidden_terms(s));
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if !k.trim().is_empty() {
                    hits.extend(scan_forbidden_terms(k));
                }
                if in_grounded_quote_item && depth == 2 && k == "verbatim_quote" && v.is_string() {
                    continue;
                }
                let next_in_eq_arr = depth == 0 && k == "evidence_quotes";
                scan_x1_finding_forbidden_terms(
                    v,
                    depth + 1,
                    next_in_eq_arr,
                    false,
                    grounded_quote_indices,
                    hits,
                );
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let next_in_quote_item =
                    in_evidence_quotes_arr && depth == 1 && grounded_quote_indices.contains(&idx);
                scan_x1_finding_forbidden_terms(
                    item,
                    depth + 1,
                    false,
                    next_in_quote_item,
                    grounded_quote_indices,
                    hits,
                );
            }
        }
        _ => {}
    }
}

fn is_non_monetary_col(col_key: &str) -> bool {
    let ck = col_key.trim().to_ascii_lowercase();
    ck.is_empty()
        || NON_MONETARY_COL_EXACT.contains(&ck.as_str())
        || NON_MONETARY_COL_SUFFIXES.iter().any(|s| ck.ends_with(s))
}

/// Explicit allowlist of monetary column stems so count/headcount/infrastructure columns
/// (`beneficiaries`, `deaths_reported`, `doctors_sanctioned`, `total_candidates_appeared`,
/// `claims_rejected`, etc.) are NEVER multiplied by row currency units into `inr_pool` (`VB-C03`, `VB2-AWD-H18`).
fn is_explicit_monetary_col(col_key: &str) -> bool {
    let ck = col_key.trim().to_ascii_lowercase();
    if ck.is_empty() || is_non_monetary_col(&ck) {
        return false;
    }
    if matches!(ck.as_str(), "amount_printed" | "amount_inr")
        || col_name_inr_multiplier(&ck).is_some()
    {
        return true;
    }
    let tokens: Vec<&str> = ck.split('_').filter(|tok| !tok.is_empty()).collect();
    if tokens
        .iter()
        .any(|tok| HARD_NON_MONETARY_COL_TOKENS.contains(tok))
    {
        return false;
    }
    if tokens
        .iter()
        .any(|tok| STRONG_MONETARY_COL_STEMS.contains(tok))
    {
        return true;
    }
    if tokens
        .iter()
        .any(|tok| *tok == "or" || NON_MONETARY_ENTITY_COL_TOKENS.contains(tok))
    {
        return false;
    }
    if tokens.iter().any(|tok| FINANCIAL_COL_STEMS.contains(tok)) {
        return true;
    }
    if tokens
        .iter()
        .any(|tok| SCOPE_OR_STATUS_MODIFIER_TOKENS.contains(tok))
    {
        return false;
    }
    tokens
        .iter()
        .any(|tok| AMBIGUOUS_MONETARY_COL_STEMS.contains(tok))
}

fn strict_numeric_value(val: &Value) -> Option<f64> {
    match val {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || !trimmed.bytes().any(|b| b.is_ascii_digit()) {
                return None;
            }
            to_float(val)
        }
    }
}

fn strict_exposure_value(val: &Value) -> Option<f64> {
    match val {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite() && *f >= 0.0),
        Value::String(s) => parse_valid_comma_f64(s).filter(|f| *f >= 0.0),
    }
}

fn pick_primary_row_inr(row_inr_by_key: &BTreeMap<String, f64>) -> Option<f64> {
    if row_inr_by_key.is_empty() {
        return None;
    }
    if let Some(&v) = row_inr_by_key.get("amount_inr") {
        return Some(v);
    }
    if let Some(&v) = row_inr_by_key.get("amount_printed") {
        return Some(v);
    }
    const PRIORITY_GROUPS: &[&[&str]] = &[
        &[
            "exposure",
            "unspent",
            "shortfall",
            "outstanding",
            "unrecovered",
            "pending",
            "loss",
            "excess",
            "variance",
            "gap",
            "balance",
            "cut",
        ],
        &[
            "actual",
            "expenditure",
            "spent",
            "disbursed",
            "recovered",
            "recovery",
            "amount",
        ],
        &[
            "sanctioned",
            "budget",
            "be",
            "allocation",
            "re",
            "revised",
            "total",
        ],
    ];
    for group in PRIORITY_GROUPS {
        for (k, &v) in row_inr_by_key {
            let kl = k.to_ascii_lowercase();
            if group.iter().any(|tok| kl.contains(tok)) {
                return Some(v);
            }
        }
    }
    row_inr_by_key.values().next().copied()
}

fn parse_valid_comma_f64(raw: &str) -> Option<f64> {
    let t = raw.trim();
    if t.is_empty() || !t.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    let unsigned = t.strip_prefix(['+', '-']).unwrap_or(t);
    if let Some((int_part, frac_part)) = unsigned.split_once('.') {
        if frac_part.contains(',') {
            return None;
        }
        if int_part.contains(',') && !is_valid_comma_grouping(int_part) {
            return None;
        }
    } else if unsigned.contains(',') && !is_valid_comma_grouping(unsigned) {
        return None;
    }
    let cleaned = t.replace(',', "");
    cleaned.parse::<f64>().ok().filter(|f| f.is_finite())
}

fn strip_metric_currency_prefix(s: &str) -> (&str, bool) {
    if let Some(rest) = s.strip_prefix('₹') {
        return (rest.trim_start(), true);
    }
    for prefix in ["रु.", "रुपये", "रुपए", "रुपयों", "रुपया", "रु"]
    {
        if let Some(rest) = s.strip_prefix(prefix) {
            let boundary_ok = prefix.ends_with('.')
                || !rest
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphabetic() || is_devanagari_combining_mark(c));
            if boundary_ok {
                return (rest.trim_start(), true);
            }
        }
    }
    for prefix in ["rupees", "rupee", "inr", "rs.", "rs"] {
        if s.len() >= prefix.len()
            && s.is_char_boundary(prefix.len())
            && s[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            let rest = &s[prefix.len()..];
            let boundary_ok = prefix.ends_with('.')
                || !rest.chars().next().is_some_and(|c| c.is_ascii_alphabetic());
            if boundary_ok {
                return (rest.trim_start(), true);
            }
        }
    }
    (s, false)
}

fn take_scale_word(s: &str) -> Option<(&str, &str)> {
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        if ch.is_alphabetic() || is_devanagari_combining_mark(ch) {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    let rest = &s[end..];
    if rest
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric() || c == '_' || is_devanagari_combining_mark(c))
    {
        return None;
    }
    Some((&s[..end], rest))
}

fn is_compound_scale_pair(first: &str, second: &str) -> bool {
    let f_raw = first.trim_end_matches('.');
    let s_raw = second.trim_end_matches('.');
    let f = f_raw.to_ascii_lowercase();
    let s = s_raw.to_ascii_lowercase();
    let is_crore = matches!(s.as_str(), "crore" | "crores" | "cr" | "crs")
        || matches!(s_raw, "करोड़" | "करोड" | "करोड़ों" | "करोडों");
    let is_lakh =
        matches!(s.as_str(), "lakh" | "lakhs" | "lac" | "lacs") || matches!(s_raw, "लाख" | "लाखों");
    let first_lakh_or_thousand_or_hundred = matches!(
        f.as_str(),
        "lakh" | "lakhs" | "lac" | "lacs" | "thousand" | "thousands" | "hundred" | "hundreds"
    ) || matches!(
        f_raw,
        "लाख"
            | "लाखों"
            | "हज़ार"
            | "हजार"
            | "हज़ारों"
            | "हजारों"
            | "सौ"
    );
    let first_hundred = matches!(f.as_str(), "hundred" | "hundreds") || f_raw == "सौ";
    (first_lakh_or_thousand_or_hundred && is_crore) || (first_hundred && is_lakh)
}

fn parse_metric_numeric_string(raw: &str) -> Option<(f64, Option<f64>, bool, bool)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    let (s, had_currency_prefix) = strip_metric_currency_prefix(trimmed);
    if let Some(rest) = s.strip_suffix('%') {
        if let Some(v) = parse_valid_comma_f64(rest) {
            return Some((v, None, true, had_currency_prefix));
        }
    }
    if let Some(v) = parse_valid_comma_f64(s) {
        return Some((v, None, false, had_currency_prefix));
    }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() == 2 {
        if let (Some(v), Some(mult)) = (
            parse_valid_comma_f64(parts[0]),
            try_unit_to_inr_multiplier(parts[1].trim_end_matches('.')),
        ) {
            return Some((v, Some(mult), false, had_currency_prefix));
        }
    } else if parts.len() == 3 && is_compound_scale_pair(parts[1], parts[2]) {
        let compound_unit = format!(
            "{} {}",
            parts[1].trim_end_matches('.'),
            parts[2].trim_end_matches('.')
        );
        if let (Some(v), Some(mult)) = (
            parse_valid_comma_f64(parts[0]),
            try_unit_to_inr_multiplier(&compound_unit),
        ) {
            return Some((v, Some(mult), false, had_currency_prefix));
        }
    }
    None
}

fn immediate_following_unit(after: &str) -> (Option<f64>, bool) {
    let trimmed = after.trim_start_matches([' ', '\t']);
    if trimmed.starts_with('%') {
        return (None, true);
    }
    // Recognize Indian thousand suffixes (`'000`, `’000`, `000s`, `('000)`) immediately following
    // a numeric token (`VER-11`).
    if has_trailing_thousand_suffix(after) {
        return (Some(1_000.0), false);
    }
    let Some((word, rest_after_word)) = take_scale_word(trimmed) else {
        return (None, false);
    };
    let low = word.to_lowercase();
    if matches!(low.as_str(), "percent" | "percentage" | "pct") {
        return (None, true);
    }
    // Check two-word Indian compound fiscal scales (`lakh crore`, `thousand crore`, `hundred crore`,
    // `hundred lakh`, and Devanagari `लाख करोड़`, `हज़ार करोड़`, `सौ करोड़`, `सौ लाख`) BEFORE
    // falling back to single-word scale multipliers (`VB2-AWD-H20`, `VER-11`).
    let after_w1 = rest_after_word.trim_start_matches('.');
    let rest_w2 = after_w1.trim_start_matches([' ', '\t']);
    if rest_w2.len() < after_w1.len() {
        if let Some((word2, _)) = take_scale_word(rest_w2) {
            if is_compound_scale_pair(word, word2) {
                let compound = format!("{word} {word2}");
                if let Some(mult) = try_unit_to_inr_multiplier(&compound) {
                    return (Some(mult), false);
                }
            }
        }
    }
    if let Some(mult) = try_unit_to_inr_multiplier(word) {
        return (Some(mult), false);
    }
    (None, false)
}

fn has_metric_quantitative_signal(s: &str, spans: &[(usize, usize, f64)]) -> bool {
    if s.contains('₹')
        || s.contains('%')
        || METRIC_CURRENCY_OR_PCT_RE.is_match(s)
        || !extract_scale_multipliers_in_text(s).is_empty()
    {
        return true;
    }
    spans.iter().any(|&(_, end, _)| {
        let (scale, is_pct) = immediate_following_unit(&s[end..]);
        scale.is_some() || is_pct
    })
}

fn is_non_quantitative_date_fy_or_id(mk: &str, s: &str, spans: &[(usize, usize, f64)]) -> bool {
    if is_quantitative_metric_key(mk) || has_metric_quantitative_signal(s, spans) {
        return false;
    }
    let trimmed = s.trim();
    if STRICT_ISO_DATE_RE.is_match(trimmed) || STRICT_FY_OR_YEAR_RE.is_match(trimmed) {
        return true;
    }
    let kl = mk.trim().to_ascii_lowercase();
    let is_id_or_date_key = matches!(
        kl.as_str(),
        "fiscal_year"
            | "fy"
            | "period"
            | "date"
            | "as_of_date"
            | "order_date"
            | "report_no"
            | "para_no"
            | "audit_para"
            | "reference"
            | "ref"
            | "code"
            | "id"
            | "tender_id"
            | "case_no"
            | "scheme_code"
            | "major_head"
            | "demand_no"
    ) || kl.ends_with("_id")
        || kl.ends_with("_code")
        || kl.ends_with("_ref")
        || kl.ends_with("_date")
        || kl.ends_with("_year");
    is_id_or_date_key && BARE_REF_ID_RE.is_match(trimmed)
}

fn extract_metric_tokens_with_local_scale(
    s: &str,
    mk: &str,
    spans: &[(usize, usize, f64)],
) -> Vec<(f64, Option<f64>, bool)> {
    let col_mult = col_name_inr_multiplier(mk);
    let global_scales = extract_scale_multipliers_in_text(s);
    let single_global_scale = (global_scales.len() == 1)
        .then(|| global_scales.iter().next().copied().map(f64::from_bits))
        .flatten()
        .filter(|m| *m > 1.0);

    let mut out = Vec::with_capacity(spans.len());
    for &(start, end, val) in spans {
        let (after_scale, is_pct) = immediate_following_unit(&s[end..]);
        if is_pct {
            out.push((val, None, true));
            continue;
        }
        if let Some(mult) = after_scale {
            out.push((val, Some(mult), false));
            continue;
        }
        let before = &s[..start];
        if let Some(caps) = METRIC_PREFIX_IN_SCALE_RE.captures(before) {
            if let Some(tok) = caps.get(1) {
                if let Some(mult) = try_unit_to_inr_multiplier(tok.as_str().trim_end_matches('.')) {
                    out.push((val, Some(mult), false));
                    continue;
                }
            }
        }
        if METRIC_PREFIX_CURRENCY_RE.is_match(before) {
            // Keep `col_mult` fallback (None) when `col_mult` is present (e.g. `"Rs 5 (500 lakh)"`
            // under a `*_crore` metric key, `VB-L47`); force rupees (`1.0`) only when `col_mult` is absent.
            let cur_scale = if col_mult.is_none() { Some(1.0) } else { None };
            out.push((val, cur_scale, false));
            continue;
        }
        out.push((val, single_global_scale, false));
    }
    out
}

fn is_quantitative_metric_key(key: &str) -> bool {
    let kl = key.trim().to_ascii_lowercase();
    if col_name_inr_multiplier(&kl).is_some() {
        return true;
    }
    const QUANT_SUFFIXES: &[&str] = &[
        "_pct",
        "_percent",
        "_percentage",
        "_ratio",
        "_rate",
        "_amount",
        "_value",
        "_total",
        "_sum",
        "_diff",
        "_gap",
        "_shortfall",
        "_unspent",
        "_exposure",
        "_count",
        "_spent",
        "_released",
        "_sanctioned",
        "_budget",
    ];
    QUANT_SUFFIXES.iter().any(|s| kl.ends_with(s))
}

fn push_finite(pool: &mut Vec<f64>, val: f64) {
    if val.is_finite() {
        pool.push(val);
    }
}

fn derive_grounded_metric_pools(
    matched_rows: &[&Map<String, Value>],
) -> (Vec<f64>, Vec<f64>, Vec<f64>) {
    // Only seed row count for multi-row aggregations (>= 2 rows) so `1` never trivially passes on
    // single-row findings whose figures contain no `1` (`VB-H40`).
    let mut general_pool: Vec<f64> = if matched_rows.len() >= 2 {
        vec![matched_rows.len() as f64]
    } else {
        Vec::new()
    };
    let mut inr_pool: Vec<f64> = Vec::new();
    let mut unitless_monetary_pool: Vec<f64> = Vec::new();
    let mut col_sums: BTreeMap<String, f64> = BTreeMap::new();
    let mut col_sums_overflow: HashSet<String> = HashSet::new();
    let mut col_units: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    let mut col_inr_sums: BTreeMap<String, f64> = BTreeMap::new();
    let mut col_inr_overflow: HashSet<String> = HashSet::new();
    let mut unitless_mon_col_sums: BTreeMap<String, f64> = BTreeMap::new();
    let mut unitless_mon_overflow: HashSet<String> = HashSet::new();
    let mut row_num_lists: Vec<Vec<f64>> = Vec::new();
    let mut row_inr_lists: Vec<Vec<f64>> = Vec::new();
    let mut row_unitless_mon_lists: Vec<Vec<f64>> = Vec::new();
    let mut row_inr_totals: Vec<f64> = Vec::new();

    for &row in matched_rows {
        let mut r_vals: Vec<f64> = Vec::new();
        let mut r_inr_vals: Vec<f64> = Vec::new();
        let mut r_unitless_mon_vals: Vec<f64> = Vec::new();
        let mut row_inr_by_key: BTreeMap<String, f64> = BTreeMap::new();
        let row_unit_mult = row
            .get("unit")
            .and_then(Value::as_str)
            .and_then(try_unit_to_inr_multiplier);
        let row_has_printed_with_unit = row_unit_mult.is_some()
            && row
                .get("amount_printed")
                .and_then(strict_numeric_value)
                .is_some();
        let quote_str = row
            .get("verbatim_quote")
            .and_then(Value::as_str)
            .unwrap_or("");

        // Deterministic sorted key traversal
        let mut sorted_keys: Vec<&String> = row.keys().collect();
        sorted_keys.sort();

        for k in sorted_keys {
            if SUM_SKIP_KEYS.contains(&k.as_str()) {
                continue;
            }
            let Some(fv) = row.get(k).and_then(strict_numeric_value) else {
                continue;
            };
            if k == "amount_inr" && row_has_printed_with_unit {
                push_finite(&mut general_pool, fv);
                push_finite(&mut inr_pool, fv);
                continue;
            }
            push_finite(&mut general_pool, fv);
            r_vals.push(fv);

            if k == "amount_printed" {
                if let Some(um) = row_unit_mult {
                    col_units.entry(k.clone()).or_default().insert(um.to_bits());
                    let exact_inr = fv * um;
                    if exact_inr.is_finite() {
                        push_finite(&mut inr_pool, exact_inr);
                        r_inr_vals.push(exact_inr);
                        row_inr_by_key.insert(k.clone(), exact_inr);
                        push_finite(&mut general_pool, exact_inr);
                        push_finite(&mut general_pool, exact_inr / 10_000_000.0);
                        push_finite(&mut general_pool, exact_inr / 100_000.0);
                        let entry = col_inr_sums.entry("amount_inr".into()).or_insert(0.0);
                        let nxt = *entry + exact_inr;
                        if nxt.is_finite() {
                            *entry = nxt;
                        } else {
                            col_inr_overflow.insert("amount_inr".into());
                        }
                    }
                    let c_entry = col_sums.entry(k.clone()).or_insert(0.0);
                    let c_nxt = *c_entry + fv;
                    if c_nxt.is_finite() {
                        *c_entry = c_nxt;
                    } else {
                        col_sums_overflow.insert(k.clone());
                    }
                    continue;
                }
            }

            if let Some(col_mult) = col_name_inr_multiplier(k) {
                col_units
                    .entry(k.clone())
                    .or_default()
                    .insert(col_mult.to_bits());
                let exact_inr = fv * col_mult;
                if exact_inr.is_finite() {
                    push_finite(&mut inr_pool, exact_inr);
                    r_inr_vals.push(exact_inr);
                    row_inr_by_key.insert(k.clone(), exact_inr);
                    push_finite(&mut general_pool, exact_inr);
                    push_finite(&mut general_pool, exact_inr / 10_000_000.0);
                    push_finite(&mut general_pool, exact_inr / 100_000.0);
                    let entry = col_inr_sums.entry(k.clone()).or_insert(0.0);
                    let nxt = *entry + exact_inr;
                    if nxt.is_finite() {
                        *entry = nxt;
                    } else {
                        col_inr_overflow.insert(k.clone());
                    }
                }
            } else if let Some(um) = row_unit_mult {
                // Explicit monetary column allowlist only: scale financial/budget columns by row
                // unit, NEVER headcount/count/infrastructure columns (`VB-C03`).
                if is_explicit_monetary_col(k) {
                    col_units.entry(k.clone()).or_default().insert(um.to_bits());
                    let exact_inr = fv * um;
                    if exact_inr.is_finite() {
                        push_finite(&mut inr_pool, exact_inr);
                        r_inr_vals.push(exact_inr);
                        row_inr_by_key.insert(k.clone(), exact_inr);
                        push_finite(&mut general_pool, exact_inr);
                        push_finite(&mut general_pool, exact_inr / 10_000_000.0);
                        push_finite(&mut general_pool, exact_inr / 100_000.0);
                        let entry = col_inr_sums.entry(k.clone()).or_insert(0.0);
                        let nxt = *entry + exact_inr;
                        if nxt.is_finite() {
                            *entry = nxt;
                        } else {
                            col_inr_overflow.insert(k.clone());
                        }
                    }
                }
            } else {
                col_units.entry(k.clone()).or_default().insert(0u64);
                // Unitless row: only admit explicit monetary columns into `unitless_monetary_pool`,
                // and NEVER multiply arbitrary columns by `quote_scale_mults` (`VB-C03`).
                if is_explicit_monetary_col(k) {
                    push_finite(&mut unitless_monetary_pool, fv);
                    r_unitless_mon_vals.push(fv);
                    let entry = unitless_mon_col_sums.entry(k.clone()).or_insert(0.0);
                    let nxt = *entry + fv;
                    if nxt.is_finite() {
                        *entry = nxt;
                    } else {
                        unitless_mon_overflow.insert(k.clone());
                    }
                }
            }
            let c_entry = col_sums.entry(k.clone()).or_insert(0.0);
            let c_nxt = *c_entry + fv;
            if c_nxt.is_finite() {
                *c_entry = c_nxt;
            } else {
                col_sums_overflow.insert(k.clone());
            }
        }

        if let Some(primary_inr) = pick_primary_row_inr(&row_inr_by_key) {
            if primary_inr.is_finite() {
                row_inr_totals.push(primary_inr);
            }
        }
        let mut q_toks: Vec<f64> = extract_numeric_tokens(quote_str)
            .into_iter()
            .filter(|v| v.is_finite())
            .collect();
        q_toks.sort_by(f64::total_cmp);
        general_pool.extend(q_toks);

        if !r_vals.is_empty() {
            row_num_lists.push(r_vals);
        }
        if !r_inr_vals.is_empty() {
            row_inr_lists.push(r_inr_vals);
        }
        if !r_unitless_mon_vals.is_empty() {
            row_unitless_mon_lists.push(r_unitless_mon_vals);
        }
    }

    for k in &col_sums_overflow {
        col_sums.remove(k);
    }
    for k in &col_inr_overflow {
        col_inr_sums.remove(k);
    }
    for k in &unitless_mon_overflow {
        unitless_mon_col_sums.remove(k);
    }
    for (col_k, unit_set) in &col_units {
        if unit_set.len() > 1 {
            col_sums.remove(col_k);
        }
    }

    let sum_vals: Vec<f64> = col_sums
        .values()
        .copied()
        .filter(|v| v.is_finite())
        .collect();
    general_pool.extend(&sum_vals);
    let inr_sum_vals: Vec<f64> = col_inr_sums
        .values()
        .copied()
        .filter(|v| v.is_finite())
        .collect();
    inr_pool.extend(&inr_sum_vals);
    general_pool.extend(&inr_sum_vals);
    for &sv in &inr_sum_vals {
        push_finite(&mut general_pool, sv / 10_000_000.0);
        push_finite(&mut general_pool, sv / 100_000.0);
    }
    let unitless_mon_sum_vals: Vec<f64> = unitless_mon_col_sums
        .values()
        .copied()
        .filter(|v| v.is_finite())
        .collect();
    unitless_monetary_pool.extend(&unitless_mon_sum_vals);
    if row_inr_totals.len() > 1 {
        let tot_r_inr: f64 = row_inr_totals.iter().sum();
        if tot_r_inr.is_finite() {
            push_finite(&mut inr_pool, tot_r_inr);
            push_finite(&mut general_pool, tot_r_inr);
            push_finite(&mut general_pool, tot_r_inr / 10_000_000.0);
            push_finite(&mut general_pool, tot_r_inr / 100_000.0);
        }
    }

    let add_pair_derivations = |vals: &[f64], target_pool: &mut Vec<f64>, include_ratios: bool| {
        let capped = &vals[..vals.len().min(16)];
        for (i, &a) in capped.iter().enumerate() {
            if !a.is_finite() {
                continue;
            }
            for (j, &b) in capped.iter().enumerate() {
                if i == j || !b.is_finite() {
                    continue;
                }
                push_finite(target_pool, a + b);
                push_finite(target_pool, a - b);
                push_finite(target_pool, (a - b).abs());
                if include_ratios && a.abs() > 1e-6 {
                    push_finite(target_pool, b / a);
                    push_finite(target_pool, 100.0 * b / a);
                    push_finite(target_pool, 100.0 * (a - b) / a);
                    push_finite(target_pool, 100.0 * (a - b).abs() / a.abs());
                }
            }
        }
    };

    add_pair_derivations(&sum_vals, &mut general_pool, true);
    add_pair_derivations(&inr_sum_vals, &mut inr_pool, false);
    add_pair_derivations(&unitless_mon_sum_vals, &mut unitless_monetary_pool, false);
    for r_inr in &row_inr_lists {
        add_pair_derivations(r_inr, &mut inr_pool, false);
    }
    for r_um in &row_unitless_mon_lists {
        add_pair_derivations(r_um, &mut unitless_monetary_pool, false);
    }
    let inr_snapshot: Vec<f64> = inr_pool.iter().take(160).copied().collect();
    for iv in inr_snapshot {
        push_finite(&mut general_pool, iv);
        push_finite(&mut general_pool, iv / 10_000_000.0);
        push_finite(&mut general_pool, iv / 100_000.0);
    }
    for r_vals in &row_num_lists {
        add_pair_derivations(r_vals, &mut general_pool, true);
    }

    (general_pool, inr_pool, unitless_monetary_pool)
}

fn metric_grounded_in_pool(val: f64, pool: &[f64]) -> bool {
    if !val.is_finite() {
        return false;
    }
    pool.iter()
        .filter(|gv| gv.is_finite())
        .any(|&gv| within_tol(val, gv, 0.05, 0.01))
}

type PageIndexedRows = BTreeMap<i64, Vec<(usize, Map<String, Value>, String)>>;

struct IndexedReading {
    document_sha256: String,
    paired: bool,
    source_url: String,
    rows_by_page: PageIndexedRows,
}

fn index_verified_readings(verified_readings: &[Value]) -> BTreeMap<String, IndexedReading> {
    let mut map = BTreeMap::new();
    for entry in verified_readings {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let tid = first_nonempty_str(obj, &["reading_task_id", "task_id", "id"])
            .unwrap_or("")
            .to_string();
        if tid.is_empty() {
            continue;
        }
        let extraction = obj
            .get("extraction")
            .and_then(Value::as_object)
            .unwrap_or(obj);
        let sha = first_nonempty_str(obj, &["document_sha256"])
            .or_else(|| first_nonempty_str(extraction, &["document_sha256"]))
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let url = first_nonempty_str(obj, &["source_url", "retrieval_url"])
            .unwrap_or("")
            .to_string();
        let pages_len = extraction
            .get("pages")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        let default_page = positive_page_value(extraction.get("page"))
            .or_else(|| positive_page_value(extraction.get("evidence_page")))
            .or_else(|| single_page_array_value(extraction.get("pages")))
            .or_else(|| (pages_len <= 1).then_some(1));

        let mut rows_by_page: PageIndexedRows = BTreeMap::new();
        if let Some(rows) = extraction.get("rows").and_then(Value::as_array) {
            for (idx, rval) in rows.iter().enumerate() {
                let Some(row) = rval.as_object() else {
                    continue;
                };
                let Some(rp) = positive_page_value(row.get("page")).or(default_page) else {
                    continue;
                };
                // Ground `evidence_quotes[*].verbatim_quote` strictly against each row's
                // `verbatim_quote` (falling back to `label` ONLY when `verbatim_quote` is absent),
                // never concatenating all BTreeMap values to synthesize fake quotes (`VB-H40`).
                let row_quote_text =
                    first_nonempty_str(row, &["verbatim_quote", "label"]).unwrap_or("");
                let norm = norm_text_for_quote(row_quote_text);
                rows_by_page
                    .entry(rp)
                    .or_default()
                    .push((idx, row.clone(), norm));
            }
        }
        map.insert(
            tid,
            IndexedReading {
                document_sha256: sha,
                paired: obj.get("corroborated_pair").and_then(Value::as_bool) == Some(true),
                source_url: url,
                rows_by_page,
            },
        );
    }
    map
}

fn cross_check_doc_key(sha: &str, source_url: &str, rtid: &str) -> String {
    if !sha.is_empty() {
        format!("sha:{sha}")
    } else if !source_url.is_empty() {
        format!("url:{}", canonical_dedup_url(source_url))
    } else {
        format!("task:{rtid}")
    }
}

/// Deterministically verify a Stage 3 (X1) cross-check submission against verified Stage 2 readings.
pub fn verify_cross_check_submission(
    submission: &Value,
    verified_readings: &[Value],
    context: &Value,
) -> VerificationOutcome {
    let mut checks = Map::new();
    for k in [
        "evidence_grounding",
        "neutrality_privacy",
        "benign_explanations",
        "metrics_present",
    ] {
        checks.insert(k.into(), Value::String("unrecorded".into()));
    }

    // Fail closed on NUL object keys or excessive nesting depth across the ENTIRE submission (`VB-C01`).
    let clean_sub = match sanitize_nul_chars_checked(submission) {
        Ok(v) => v,
        Err(msg) => {
            checks.insert("neutrality_privacy".into(), Value::String("fail".into()));
            return VerificationOutcome {
                accepted: false,
                errors: vec![msg],
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta: Map::new(),
            };
        }
    };
    let Some(sub_obj) = clean_sub.as_object() else {
        checks.insert("schema_fields".into(), Value::String("fail".into()));
        return VerificationOutcome {
            accepted: false,
            errors: vec!["X1 submission must be a JSON object.".into()],
            warnings: Vec::new(),
            checks,
            sanitized: Value::Null,
            meta: Map::new(),
        };
    };

    let clean_outcome = sub_obj
        .get("outcome")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let required_reading_id = context
        .get("required_reading_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");

    let indexed = index_verified_readings(verified_readings);
    if indexed.is_empty() {
        checks.insert("evidence_grounding".into(), Value::String("fail".into()));
        return VerificationOutcome {
            accepted: false,
            errors: vec![
                "No verified Stage 2 reading extractions exist in this mission to cross-check."
                    .into(),
            ],
            warnings: Vec::new(),
            checks,
            sanitized: Value::Null,
            meta: json!({"outcome": clean_outcome})
                .as_object()
                .cloned()
                .unwrap_or_default(),
        };
    }

    let raw_metrics = sub_obj.get("metrics");
    if raw_metrics.is_some_and(|v| !v.is_null() && !v.is_object()) {
        checks.insert("schema_fields".into(), Value::String("fail".into()));
        checks.insert("metrics_present".into(), Value::String("fail".into()));
        return VerificationOutcome {
            accepted: false,
            errors: vec!["X1 submission 'metrics' must be a JSON object when provided.".into()],
            warnings: Vec::new(),
            checks,
            sanitized: Value::Null,
            meta: json!({"outcome": clean_outcome})
                .as_object()
                .cloned()
                .unwrap_or_default(),
        };
    }

    if clean_outcome == "cleared" {
        // Screen the ENTIRE top-level submission (not only `metrics`) for PII & BNS Sec 356 (`VB-H37`).
        let (_, pii_cats) = scrub_pii_in_value_with_tags(&clean_sub);
        if !pii_cats.is_empty() {
            checks.insert("neutrality_privacy".into(), Value::String("fail".into()));
            let uniq: BTreeSet<String> = pii_cats.into_iter().collect();
            return VerificationOutcome {
                accepted: false,
                errors: vec![format!(
                    "Cleared report contains personal data (DPDP Act 2023): {}.",
                    uniq.into_iter().collect::<Vec<_>>().join(", ")
                )],
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta: json!({"outcome": "cleared"})
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
            };
        }
        let mut bad_terms = Vec::new();
        scan_forbidden_terms_in_val(&clean_sub, &[], 0, &mut bad_terms);
        if !bad_terms.is_empty() {
            checks.insert("neutrality_privacy".into(), Value::String("fail".into()));
            let uniq: BTreeSet<String> = bad_terms.into_iter().collect();
            return VerificationOutcome {
                accepted: false,
                errors: vec![format!(
                    "Cleared report violates neutral wording (BNS Sec 356): {}.",
                    uniq.into_iter().take(5).collect::<Vec<_>>().join(", ")
                )],
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta: json!({"outcome": "cleared"})
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
            };
        }

        let empty_metrics_map = Map::new();
        let metrics_obj = raw_metrics
            .and_then(Value::as_object)
            .unwrap_or(&empty_metrics_map);
        let summary_str = first_nonempty_str(metrics_obj, &["summary", "notes"]).unwrap_or("");
        if summary_str.chars().count() < 20
            || (summary_str.contains('<') && summary_str.contains('>'))
        {
            checks.insert("metrics_present".into(), Value::String("fail".into()));
            return VerificationOutcome {
                accepted: false,
                errors: vec![
                    "X1 cleared report must include a concrete metrics.summary (>= 20 chars) describing what was checked."
                        .into(),
                ],
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta: json!({"outcome": "cleared"}).as_object().cloned().unwrap_or_default(),
            };
        }
        let cited_raw = metrics_obj
            .get("verified_reading_ids")
            .and_then(Value::as_array);
        let Some(cited_arr) = cited_raw.filter(|a| !a.is_empty()) else {
            checks.insert("evidence_grounding".into(), Value::String("fail".into()));
            return VerificationOutcome {
                accepted: false,
                errors: vec![
                    "X1 cleared report must explicitly list the non-empty metrics.verified_reading_ids examined."
                        .into(),
                ],
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta: json!({"outcome": "cleared"}).as_object().cloned().unwrap_or_default(),
            };
        };
        let mut seen_cited: HashSet<String> = HashSet::new();
        let mut cited: Vec<String> = Vec::new();
        let mut bad_cited_entry = false;
        for entry in cited_arr {
            match entry.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => {
                    if seen_cited.insert(s.to_string()) {
                        cited.push(s.to_string());
                    }
                }
                None => {
                    bad_cited_entry = true;
                }
            }
        }
        if cited.is_empty() || bad_cited_entry {
            checks.insert("evidence_grounding".into(), Value::String("fail".into()));
            return VerificationOutcome {
                accepted: false,
                errors: vec![
                    "metrics.verified_reading_ids must contain non-empty string reading_task_id values."
                        .into(),
                ],
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta: json!({"outcome": "cleared"})
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
            };
        }
        let unknown: Vec<&str> = cited
            .iter()
            .map(String::as_str)
            .filter(|id| !indexed.contains_key(*id))
            .collect();
        if !unknown.is_empty() {
            checks.insert("evidence_grounding".into(), Value::String("fail".into()));
            return VerificationOutcome {
                accepted: false,
                errors: vec![format!(
                    "Unknown or unverified reading_task_id(s): {}.",
                    unknown
                        .iter()
                        .take(5)
                        .copied()
                        .collect::<Vec<_>>()
                        .join(", ")
                )],
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta: json!({"outcome": "cleared"})
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
            };
        }
        if !required_reading_id.is_empty() && !cited.iter().any(|x| x == required_reading_id) {
            checks.insert("evidence_grounding".into(), Value::String("fail".into()));
            return VerificationOutcome {
                accepted: false,
                errors: vec![format!(
                    "X1 cleared report must explicitly examine and list its assigned trigger reading '{required_reading_id}' in metrics.verified_reading_ids."
                )],
                warnings: Vec::new(),
                checks,
                sanitized: Value::Null,
                meta: json!({"outcome": "cleared"}).as_object().cloned().unwrap_or_default(),
            };
        }

        let first_r = &indexed[&cited[0]];
        checks.insert("evidence_grounding".into(), Value::String("pass".into()));
        checks.insert("neutrality_privacy".into(), Value::String("pass".into()));
        checks.insert("benign_explanations".into(), Value::String("pass".into()));
        checks.insert("metrics_present".into(), Value::String("pass".into()));

        let mut meta = Map::new();
        meta.insert("outcome".into(), Value::String("cleared".into()));
        meta.insert("cited_reading_ids".into(), json!(cited));
        meta.insert(
            "primary_sha256".into(),
            Value::String(first_r.document_sha256.clone()),
        );
        meta.insert(
            "primary_url".into(),
            Value::String(first_r.source_url.clone()),
        );
        return VerificationOutcome {
            accepted: true,
            errors: Vec::new(),
            warnings: Vec::new(),
            checks,
            sanitized: Value::Array(Vec::new()),
            meta,
        };
    }

    if clean_outcome != "finding" {
        checks.insert("schema_fields".into(), Value::String("fail".into()));
        return VerificationOutcome {
            accepted: false,
            errors: vec![format!(
                "X1 cross-check outcome must be 'finding' or 'cleared', got {clean_outcome:?}."
            )],
            warnings: Vec::new(),
            checks,
            sanitized: Value::Null,
            meta: json!({"outcome": clean_outcome})
                .as_object()
                .cloned()
                .unwrap_or_default(),
        };
    }

    let Some(findings_list) = sub_obj
        .get("findings")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    else {
        checks.insert("schema_fields".into(), Value::String("fail".into()));
        return VerificationOutcome {
            accepted: false,
            errors: vec!["X1 finding submission must include at least one finding object.".into()],
            warnings: Vec::new(),
            checks,
            sanitized: Value::Null,
            meta: json!({"outcome": "finding"})
                .as_object()
                .cloned()
                .unwrap_or_default(),
        };
    };
    if findings_list.len() > 10 {
        checks.insert("schema_fields".into(), Value::String("fail".into()));
        return VerificationOutcome {
            accepted: false,
            errors: vec!["X1 submission supports at most 10 findings per cross-check task.".into()],
            warnings: Vec::new(),
            checks,
            sanitized: Value::Null,
            meta: json!({"outcome": "finding"})
                .as_object()
                .cloned()
                .unwrap_or_default(),
        };
    }

    let mut errors: Vec<String> = Vec::new();
    let mut sanitized_findings: Vec<Value> = Vec::new();
    let mut all_cited_ids: Vec<String> = Vec::new();
    let mut cited_docs: Vec<(String, String)> = Vec::new();
    let mut grounding_failed = false;
    let mut safety_failed = false;
    let mut benign_failed = false;
    let mut metrics_failed = false;
    let mut schema_failed = false;

    // Screen ALL top-level submission keys other than `findings` (including `metrics`, `notes`,
    // arbitrary sibling keys) for DPDP PII & BNS Sec 356 neutrality (`VB-H37`).
    for (top_k, top_v) in sub_obj {
        if top_k == "findings" {
            continue;
        }
        let mut single_entry = Map::new();
        single_entry.insert(top_k.clone(), top_v.clone());
        let top_val = Value::Object(single_entry);
        let (_, outer_pii) = scrub_pii_in_value_with_tags(&top_val);
        if !outer_pii.is_empty() {
            safety_failed = true;
            let uniq: BTreeSet<String> = outer_pii.into_iter().collect();
            errors.push(format!(
                "{top_k} contains personal data (DPDP Act 2023): {}.",
                uniq.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
        let mut outer_bad = Vec::new();
        scan_forbidden_terms_in_val(&top_val, &[], 0, &mut outer_bad);
        if !outer_bad.is_empty() {
            safety_failed = true;
            let uniq: BTreeSet<String> = outer_bad.into_iter().collect();
            errors.push(format!(
                "{top_k} violates neutral wording (BNS Sec 356): {}.",
                uniq.into_iter().take(5).collect::<Vec<_>>().join(", ")
            ));
        }
    }

    let clean_outer_metrics_obj = raw_metrics.and_then(Value::as_object);

    // Validate EVERY entry of `metrics.verified_reading_ids` against `indexed` in finding mode (`VB-M74`).
    let mut examined_in_metrics: Vec<String> = Vec::new();
    if let Some(outer_m) = clean_outer_metrics_obj {
        if let Some(raw_vrids) = outer_m.get("verified_reading_ids").filter(|v| !v.is_null()) {
            match raw_vrids.as_array() {
                None => {
                    grounding_failed = true;
                    errors.push(
                        "metrics.verified_reading_ids must be an array of reading_task_id strings."
                            .into(),
                    );
                }
                Some(arr) => {
                    let mut seen_m: HashSet<String> = HashSet::new();
                    let mut unknown_m: Vec<String> = Vec::new();
                    for entry in arr {
                        match entry.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            Some(id) => {
                                if !indexed.contains_key(id) {
                                    unknown_m.push(id.to_string());
                                } else if seen_m.insert(id.to_string()) {
                                    examined_in_metrics.push(id.to_string());
                                }
                            }
                            None => {
                                grounding_failed = true;
                                errors.push(
                                    "metrics.verified_reading_ids must contain non-empty string reading_task_id values."
                                        .into(),
                                );
                            }
                        }
                    }
                    if !unknown_m.is_empty() {
                        grounding_failed = true;
                        errors.push(format!(
                            "Unknown or unverified reading_task_id(s) in metrics.verified_reading_ids: {}.",
                            unknown_m
                                .iter()
                                .take(5)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                    }
                }
            }
        }
    }

    for (idx, clean_fval) in findings_list.iter().enumerate() {
        let where_str = format!("findings[{idx}]");
        let Some(fobj) = clean_fval.as_object() else {
            schema_failed = true;
            errors.push(format!("{where_str} must be a JSON object."));
            continue;
        };

        let (_, pii_cats) = scrub_pii_in_value_with_tags(clean_fval);
        if !pii_cats.is_empty() {
            safety_failed = true;
            let uniq: BTreeSet<String> = pii_cats.into_iter().collect();
            errors.push(format!(
                "{where_str} contains personal data (DPDP Act 2023): {}.",
                uniq.into_iter().collect::<Vec<_>>().join(", ")
            ));
            continue;
        }

        let title = fobj
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let summary = fobj
            .get("summary")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let severity = fobj
            .get("severity")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "medium".to_string());

        let tlen = title.chars().count();
        let slen = summary.chars().count();
        if !(10..=220).contains(&tlen) {
            schema_failed = true;
            errors.push(format!("{where_str}.title must be 10..220 characters."));
        }
        if !(20..=3000).contains(&slen) {
            schema_failed = true;
            errors.push(format!("{where_str}.summary must be 20..3000 characters."));
        }
        if !VALID_FINDING_SEVERITIES.contains(&severity.as_str()) {
            schema_failed = true;
            errors.push(format!(
                "{where_str}.severity must be one of [critical, high, low, medium]."
            ));
        }

        if let Some(raw_ed) = fobj
            .get("editorial_interpretation")
            .filter(|v| !v.is_null())
        {
            match raw_ed.as_str() {
                None => {
                    schema_failed = true;
                    errors.push(format!(
                        "{where_str}.editorial_interpretation must be a string."
                    ));
                }
                Some(s) if s.trim().chars().count() > MAX_EDITORIAL_INTERPRETATION_CHARS => {
                    schema_failed = true;
                    errors.push(format!(
                        "{where_str}.editorial_interpretation must be <= {MAX_EDITORIAL_INTERPRETATION_CHARS} characters."
                    ));
                }
                _ => {}
            }
        }

        const X1_OPTIONAL_STRING_FIELD_CAPS: &[(&str, usize)] = &[
            ("entity_name", 300),
            ("jurisdiction", 200),
            ("fiscal_year", 64),
            ("suggested_authority", 300),
            ("source_locator", 500),
            ("rule_triggered", 200),
            ("engine_version", 64),
            ("ruleset_version", 64),
            ("as_of_date", 64),
            ("methodology_code", 32),
        ];
        for &(field_name, max_len) in X1_OPTIONAL_STRING_FIELD_CAPS {
            if let Some(raw_v) = fobj.get(field_name).filter(|v| !v.is_null()) {
                match raw_v.as_str() {
                    None => {
                        schema_failed = true;
                        errors.push(format!("{where_str}.{field_name} must be a string."));
                    }
                    Some(s) if s.trim().chars().count() > max_len => {
                        schema_failed = true;
                        errors.push(format!(
                            "{where_str}.{field_name} must be <= {max_len} characters."
                        ));
                    }
                    _ => {}
                }
            }
        }
        for year_field in ["fiscal_year_start", "fiscal_year_end"] {
            if let Some(raw_v) = fobj.get(year_field).filter(|v| !v.is_null()) {
                let valid = match raw_v {
                    Value::String(s) => s.trim().chars().count() <= 64,
                    Value::Number(n) => n
                        .as_i64()
                        .is_some_and(|y| !raw_v.is_boolean() && (1900..=2200).contains(&y)),
                    _ => false,
                };
                if !valid {
                    schema_failed = true;
                    errors.push(format!(
                        "{where_str}.{year_field} must be a string (<= 64 chars) or integer year (1900..=2200)."
                    ));
                }
            }
        }

        let mut clean_metrics: Map<String, Value> = Map::new();
        let mut has_finite_num = false;
        if let Some(raw_m) = fobj.get("anomaly_metrics").and_then(Value::as_object) {
            for (k, v) in raw_m {
                let key = k.trim();
                if key.is_empty() {
                    continue;
                }
                let key_low = key.to_ascii_lowercase();
                if let Some(fv) = v.as_f64().filter(|f| !v.is_boolean() && f.is_finite()) {
                    clean_metrics.insert(key.to_string(), json!(fv));
                    if !X1_METRIC_SKIP_KEYS.contains(&key_low.as_str()) {
                        has_finite_num = true;
                    }
                } else if v.is_string() || v.is_boolean() || v.is_null() {
                    clean_metrics.insert(key.to_string(), v.clone());
                } else {
                    // Reject nested Objects/Arrays inside `anomaly_metrics` instead of dropping (`VB-H40`).
                    metrics_failed = true;
                    errors.push(format!(
                        "{where_str}.anomaly_metrics['{key}'] must be a scalar value (nested objects/arrays are not permitted)."
                    ));
                }
            }
        }
        if clean_metrics.is_empty() || !has_finite_num {
            metrics_failed = true;
            errors.push(format!(
                "{where_str}.anomaly_metrics must be a non-empty object containing at least one grounded finite quantitative number."
            ));
        }

        let raw_quotes = fobj.get("evidence_quotes").and_then(Value::as_array);
        let Some(quotes_arr) = raw_quotes.filter(|a| !a.is_empty() && a.len() <= 12) else {
            // Still scan finding for BNS Sec 356 even when evidence_quotes is missing/invalid.
            let mut bad_terms = Vec::new();
            let empty_grounded = HashSet::new();
            scan_x1_finding_forbidden_terms(
                clean_fval,
                0,
                false,
                false,
                &empty_grounded,
                &mut bad_terms,
            );
            if !bad_terms.is_empty() {
                safety_failed = true;
                let uniq: BTreeSet<String> = bad_terms.into_iter().collect();
                errors.push(format!(
                    "{where_str} violates neutral wording (BNS Sec 356): {}.",
                    uniq.into_iter().take(5).collect::<Vec<_>>().join(", ")
                ));
            }
            grounding_failed = true;
            errors.push(format!(
                "{where_str}.evidence_quotes must be a list of 1..12 quotes grounded in verified Stage 2 readings."
            ));
            continue;
        };

        struct QuoteMatchRecord<'a> {
            q_idx: usize,
            rtid: String,
            doc_pair: (String, String),
            page: i64,
            paired: bool,
            clean_quote: Map<String, Value>,
            hits: Vec<(usize, &'a Map<String, Value>)>,
        }
        let mut quote_records: Vec<QuoteMatchRecord<'_>> = Vec::new();
        let mut grounded_quote_indices: HashSet<usize> = HashSet::new();

        for (q_idx, qval) in quotes_arr.iter().enumerate() {
            let q_where = format!("{where_str}.evidence_quotes[{q_idx}]");
            let Some(qobj) = qval.as_object() else {
                grounding_failed = true;
                errors.push(format!("{q_where} must be a JSON object."));
                continue;
            };
            let rtid = qobj
                .get("reading_task_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let Some(r_entry) = indexed.get(rtid) else {
                grounding_failed = true;
                let disp = if rtid.is_empty() { "<missing>" } else { rtid };
                errors.push(format!(
                    "{q_where}.reading_task_id '{disp}' is not a verified Stage 2 reading in this mission."
                ));
                continue;
            };
            let sub_sha = qobj
                .get("document_sha256")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if sub_sha.is_empty() || sub_sha != r_entry.document_sha256 {
                grounding_failed = true;
                let got = if sub_sha.is_empty() {
                    "<missing>"
                } else {
                    &sub_sha
                };
                errors.push(format!(
                    "{q_where}.document_sha256 mismatch for '{rtid}': expected {}, got {got}.",
                    r_entry.document_sha256
                ));
                continue;
            }
            let Some(q_page) = qobj
                .get("page")
                .and_then(|v| if v.is_boolean() { None } else { v.as_i64() })
                .filter(|&p| p >= 1)
            else {
                grounding_failed = true;
                errors.push(format!("{q_where}.page must be a positive integer."));
                continue;
            };
            let vq = qobj
                .get("verbatim_quote")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let norm_vq = norm_text(vq);
            if norm_vq.chars().count() < 8 {
                grounding_failed = true;
                errors.push(format!(
                    "{q_where}.verbatim_quote must be >= 8 normalized characters."
                ));
                continue;
            }
            let norm_vq_match = norm_text_for_quote(vq);
            let quote_hits: Vec<(usize, &Map<String, Value>)> = r_entry
                .rows_by_page
                .get(&q_page)
                .map(|rows| {
                    rows.iter()
                        .filter(|(_, _, r_norm)| norm_quote_matches_row(&norm_vq_match, r_norm))
                        .map(|(r_idx, r_dict, _)| (*r_idx, r_dict))
                        .collect()
                })
                .unwrap_or_default();
            if quote_hits.is_empty() {
                grounding_failed = true;
                errors.push(format!(
                    "{q_where}.verbatim_quote was not found on page {q_page} of verified Stage 2 reading '{rtid}'."
                ));
                continue;
            }

            let distinct_entities: HashSet<String> = quote_hits
                .iter()
                .filter_map(|(_, r)| r.get("entity_name").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(norm_text)
                .collect();
            let distinct_labels: HashSet<String> = quote_hits
                .iter()
                .filter_map(|(_, r)| r.get("label").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(norm_text)
                .collect();
            if distinct_entities.len() > 1 {
                grounding_failed = true;
                errors.push(format!(
                    "{q_where}.verbatim_quote is too generic: it matches {} distinct entities on page {q_page} of '{rtid}'. Cite a row-specific quote identifying the audited entity.",
                    distinct_entities.len()
                ));
                continue;
            }
            if quote_hits.len() > 1 && distinct_labels.len() > 1 && norm_vq.chars().count() < 24 {
                grounding_failed = true;
                errors.push(format!(
                    "{q_where}.verbatim_quote is too generic: it matches multiple distinct rows on page {q_page} of '{rtid}'."
                ));
                continue;
            }

            grounded_quote_indices.insert(q_idx);
            let mut cq = Map::new();
            cq.insert("reading_task_id".into(), Value::String(rtid.to_string()));
            cq.insert(
                "document_sha256".into(),
                Value::String(r_entry.document_sha256.clone()),
            );
            cq.insert(
                "source_url".into(),
                Value::String(r_entry.source_url.clone()),
            );
            cq.insert("page".into(), json!(q_page));
            cq.insert("verbatim_quote".into(), Value::String(vq.to_string()));

            quote_records.push(QuoteMatchRecord {
                q_idx,
                rtid: rtid.to_string(),
                doc_pair: (r_entry.document_sha256.clone(), r_entry.source_url.clone()),
                page: q_page,
                paired: r_entry.paired,
                clean_quote: cq,
                hits: quote_hits,
            });
        }

        // Structural BNS Sec 356 scan: exempt ONLY verified `evidence_quotes[q_idx].verbatim_quote`,
        // NEVER `citations` or sibling keys inside `evidence_quotes[*]` (`VB-H37`).
        let mut bad_terms = Vec::new();
        scan_x1_finding_forbidden_terms(
            clean_fval,
            0,
            false,
            false,
            &grounded_quote_indices,
            &mut bad_terms,
        );

        let mut benign_clean: Vec<String> = Vec::new();
        let mut seen_benign_norm: HashSet<String> = HashSet::new();
        if let Some(benign_arr) = fobj.get("benign_explanations").and_then(Value::as_array) {
            for b in benign_arr {
                let bs = b.as_str().map(str::trim).unwrap_or("");
                if bs.chars().count() >= 10 {
                    bad_terms.extend(scan_forbidden_terms(bs));
                    let bnorm = BENIGN_NORM_RE
                        .replace_all(&bs.to_lowercase(), " ")
                        .trim()
                        .to_string();
                    if !bnorm.is_empty() && seen_benign_norm.insert(bnorm) {
                        benign_clean.push(bs.to_string());
                    }
                }
            }
        }
        if benign_clean.len() < 2 {
            benign_failed = true;
            errors.push(format!(
                "{where_str}.benign_explanations must include at least 2 distinct concrete non-malicious explanations (>= 10 chars each)."
            ));
        }
        if !bad_terms.is_empty() {
            safety_failed = true;
            let uniq: BTreeSet<String> = bad_terms.into_iter().collect();
            errors.push(format!(
                "{where_str} violates neutral wording (BNS Sec 356): {}.",
                uniq.into_iter().take(5).collect::<Vec<_>>().join(", ")
            ));
        }

        // Enforce entity grounding per quote so unmatched quotes in multi-quote findings are
        // rejected and NEVER retained in `clean_quotes`/`citations`/`all_cited_ids` (`VB-H39`).
        let raw_entity = fobj
            .get("entity_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let mut clean_quotes: Vec<Map<String, Value>> = Vec::new();
        let mut f_doc_pairs: Vec<(String, String)> = Vec::new();
        // Independent readers of the same source do not represent additional
        // expenditure. The hub aligns paired rows. For older bundles, use
        // the complete printed quote (or normalized row fields when quote is
        // absent), distinguish same-label rows within one reading, and never
        // collapse distinct SHA-less documents onto "".
        let mut matched_rows_by_key = BTreeMap::new();
        let mut unpaired_sig_rank: BTreeMap<(String, String, i64, String), BTreeMap<usize, usize>> =
            BTreeMap::new();

        let rows_carry_entity = quote_records.iter().any(|qr| {
            qr.hits.iter().any(|(_, r)| {
                r.get("entity_name")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
            })
        });
        let entity_has_placeholder =
            !raw_entity.is_empty() && raw_entity.contains('<') && raw_entity.contains('>');

        if entity_has_placeholder {
            grounding_failed = true;
            errors.push(format!(
                "{where_str}.entity_name contains an unset template placeholder."
            ));
        } else if !quote_records.is_empty() && rows_carry_entity && raw_entity.is_empty() {
            grounding_failed = true;
            errors.push(format!(
                "{where_str}.entity_name is required and must match the audited entity printed on the cited row."
            ));
        } else {
            let mut any_entity_match = false;
            let mut matched_row_entities: Vec<String> = Vec::new();
            for qr in quote_records {
                let mut kept_hits: Vec<(usize, &Map<String, Value>)> = if !raw_entity.is_empty() {
                    qr.hits
                        .into_iter()
                        .filter(|(_, r)| row_matches_entity(raw_entity, r))
                        .collect()
                } else {
                    qr.hits
                };
                if kept_hits.is_empty() {
                    grounding_failed = true;
                    errors.push(format!(
                        "{where_str}.evidence_quotes[{}] does not match entity_name ({raw_entity:?}).",
                        qr.q_idx
                    ));
                    continue;
                }
                if !matched_row_entities.is_empty() {
                    let incompatible_example = kept_hits
                        .iter()
                        .filter_map(|(_, r)| {
                            r.get("entity_name")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        })
                        .find(|r_ent| {
                            matched_row_entities
                                .iter()
                                .any(|prev| !single_entity_name_matches(prev, r_ent))
                        })
                        .map(ToString::to_string);
                    kept_hits.retain(|(_, r)| {
                        let Some(r_ent) = r
                            .get("entity_name")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        else {
                            return true;
                        };
                        matched_row_entities
                            .iter()
                            .all(|prev| single_entity_name_matches(prev, r_ent))
                    });
                    if kept_hits.is_empty() {
                        grounding_failed = true;
                        errors.push(format!(
                            "{where_str}.evidence_quotes[{}] cites an entity ({:?}) incompatible with earlier cited entity ({:?}).",
                            qr.q_idx,
                            incompatible_example.as_deref().unwrap_or(""),
                            matched_row_entities.first().map(String::as_str).unwrap_or("")
                        ));
                        continue;
                    }
                }
                any_entity_match = true;
                for (r_idx, r_dict) in kept_hits {
                    if let Some(r_ent) = r_dict
                        .get("entity_name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if !matched_row_entities.iter().any(|e| e == r_ent) {
                            matched_row_entities.push(r_ent.to_string());
                        }
                    }
                    let doc_key = cross_check_doc_key(&qr.doc_pair.0, &qr.doc_pair.1, &qr.rtid);
                    let source_row = if qr.paired {
                        (Some(r_idx), String::new(), 0usize)
                    } else {
                        let sig = if let Some(vq) = first_nonempty_str(r_dict, &["verbatim_quote"])
                        {
                            norm_text_for_quote(vq)
                        } else {
                            let mut parts: Vec<String> = r_dict
                                .iter()
                                .filter(|(k, _)| !matches!(k.as_str(), "page" | "verbatim_quote"))
                                .filter_map(|(k, v)| match v {
                                    Value::Null => None,
                                    Value::String(s) => {
                                        let n = norm_text_for_quote(s);
                                        (!n.is_empty()).then(|| format!("{k}={n}"))
                                    }
                                    Value::Number(n) => Some(format!("{k}={n}")),
                                    Value::Bool(b) => Some(format!("{k}={b}")),
                                    _ => None,
                                })
                                .collect();
                            parts.sort();
                            parts.join("|")
                        };
                        let seen_for_reading = unpaired_sig_rank
                            .entry((qr.rtid.clone(), doc_key.clone(), qr.page, sig.clone()))
                            .or_default();
                        let next_rank = seen_for_reading.len();
                        let occ = *seen_for_reading.entry(r_idx).or_insert(next_rank);
                        (None, sig, occ)
                    };
                    let key = (doc_key, qr.page, source_row);
                    matched_rows_by_key.entry(key).or_insert(r_dict);
                }
                clean_quotes.push(qr.clean_quote);
                if !all_cited_ids.iter().any(|x| x == &qr.rtid) {
                    all_cited_ids.push(qr.rtid);
                }
                if !f_doc_pairs.contains(&qr.doc_pair) {
                    f_doc_pairs.push(qr.doc_pair.clone());
                }
                if !cited_docs.contains(&qr.doc_pair) {
                    cited_docs.push(qr.doc_pair);
                }
            }
            if !raw_entity.is_empty() && !any_entity_match && !grounded_quote_indices.is_empty() {
                grounding_failed = true;
                errors.push(format!(
                    "{where_str}.entity_name ({raw_entity:?}) does not match the entity printed on the cited Stage 2 row(s)."
                ));
            }
        }

        let matched_rows_list: Vec<&Map<String, Value>> =
            matched_rows_by_key.values().copied().collect();
        let mut normalized_exp: Option<f64> = None;

        if !clean_quotes.is_empty() && !matched_rows_list.is_empty() {
            let entity_rows_for_grounding = matched_rows_list;
            let (general_pool, inr_pool, unitless_mon_pool) =
                derive_grounded_metric_pools(&entity_rows_for_grounding);
            let zero_grounded_in_rows = entity_rows_for_grounding.iter().any(|r| {
                r.iter().any(|(k, v)| {
                    !SUM_SKIP_KEYS.contains(&k.as_str())
                        && strict_numeric_value(v).is_some_and(|fv| fv.abs() <= 1e-6)
                }) || r
                    .get("verbatim_quote")
                    .and_then(Value::as_str)
                    .is_some_and(|q| extract_numeric_tokens(q).iter().any(|v| v.abs() <= 1e-6))
            });
            let check_scalar_metric = |mk: &str, fval: f64, inline_scale: Option<f64>| -> bool {
                if !fval.is_finite() {
                    return false;
                }
                if fval.abs() <= 1e-6 {
                    return true;
                }
                let eff_mult = inline_scale
                    .or_else(|| col_name_inr_multiplier(mk))
                    .or_else(|| metric_key_scaled_monetary_multiplier(mk));
                match eff_mult {
                    Some(mk_mult) => {
                        if !inr_pool.is_empty() {
                            let scaled = fval * mk_mult;
                            scaled.is_finite() && metric_grounded_in_pool(scaled, &inr_pool)
                        } else if inline_scale.is_some() || mk_mult > 1.0 {
                            // Inline scale word (e.g. "Rs 500 crore") or scaled column suffix
                            // (e.g. `_crore`, `_lakh_crore`) requires explicit INR grounding;
                            // never discard `mk_mult` against unitless rows (`VER-05`).
                            false
                        } else {
                            metric_grounded_in_pool(fval, &unitless_mon_pool)
                        }
                    }
                    None => metric_grounded_in_pool(fval, &general_pool),
                }
            };

            let mut grounded_quantitative_metric_count = 0usize;
            for (mk, mv) in &clean_metrics {
                if X1_METRIC_SKIP_KEYS.contains(&mk.to_ascii_lowercase().as_str()) {
                    continue;
                }
                if let Some(fval) = mv.as_f64().filter(|_| !mv.is_boolean()) {
                    if !check_scalar_metric(mk, fval, None) {
                        metrics_failed = true;
                        errors.push(format!(
                            "{where_str}.anomaly_metrics['{mk}']={mv} is not grounded in or unit-consistent with the cited verified Stage 2 rows for this entity."
                        ));
                    } else if fval.abs() > 1e-6 || zero_grounded_in_rows {
                        grounded_quantitative_metric_count += 1;
                    }
                } else if let Some(s) = mv.as_str() {
                    if let Some((fval, inline_scale, is_pct, had_currency_prefix)) =
                        parse_metric_numeric_string(s)
                    {
                        let ok = if is_pct {
                            fval.abs() <= 1e-6 || metric_grounded_in_pool(fval, &general_pool)
                        } else {
                            let eff_inline = inline_scale.or_else(|| {
                                (had_currency_prefix
                                    && col_name_inr_multiplier(mk).is_none()
                                    && metric_key_scaled_monetary_multiplier(mk).is_none())
                                .then_some(1.0)
                            });
                            check_scalar_metric(mk, fval, eff_inline)
                        };
                        if !ok {
                            metrics_failed = true;
                            errors.push(format!(
                                "{where_str}.anomaly_metrics['{mk}']={mv} is not grounded in or unit-consistent with the cited verified Stage 2 rows for this entity."
                            ));
                        } else if fval.abs() > 1e-6 || zero_grounded_in_rows {
                            grounded_quantitative_metric_count += 1;
                        }
                    } else if s.bytes().any(|b| b.is_ascii_digit()) {
                        // Ground numeric tokens in ALL non-skip string metrics unless strictly an
                        // ISO date, FY/year, or bare ID reference (`VB-H40`).
                        let spans: Vec<(usize, usize, f64)> = extract_numeric_token_spans(s)
                            .into_iter()
                            .filter(|(_, _, v)| v.abs() > 1e-6)
                            .collect();
                        if !spans.is_empty() && !is_non_quantitative_date_fy_or_id(mk, s, &spans) {
                            let local_toks = extract_metric_tokens_with_local_scale(s, mk, &spans);
                            let all_grounded = !local_toks.is_empty()
                                && local_toks.iter().all(|&(tok, local_scale, is_pct)| {
                                    if is_pct {
                                        metric_grounded_in_pool(tok, &general_pool)
                                    } else {
                                        check_scalar_metric(mk, tok, local_scale)
                                    }
                                });
                            if !all_grounded {
                                metrics_failed = true;
                                errors.push(format!(
                                    "{where_str}.anomaly_metrics['{mk}']={mv} is not grounded in or unit-consistent with the cited verified Stage 2 rows for this entity."
                                ));
                            } else {
                                grounded_quantitative_metric_count += 1;
                            }
                        }
                    }
                }
            }
            if has_finite_num && grounded_quantitative_metric_count == 0 {
                metrics_failed = true;
                errors.push(format!(
                    "{where_str}.anomaly_metrics must include at least one quantitative metric grounded in the cited Stage 2 row(s) (an ungrounded 0 alone is insufficient)."
                ));
            }

            if let Some(raw_exp) = fobj.get("monetary_exposure_inr").filter(|v| !v.is_null()) {
                match strict_exposure_value(raw_exp) {
                    None => {
                        metrics_failed = true;
                        errors.push(format!(
                            "{where_str}.monetary_exposure_inr must be a non-negative finite number."
                        ));
                    }
                    Some(exp_val) => {
                        normalized_exp = Some(exp_val);
                        if exp_val > 1e-6 {
                            let exposure_eligible_rows: Vec<&Map<String, Value>> =
                                entity_rows_for_grounding
                                    .iter()
                                    .copied()
                                    .filter(|r| !row_is_purely_recovered(r))
                                    .collect();
                            if exposure_eligible_rows.is_empty() {
                                metrics_failed = true;
                                errors.push(format!(
                                    "{where_str}.monetary_exposure_inr must be 0 when all cited rows record already-recovered amounts (record recovered money in anomaly_metrics such as recovered_amount_inr; cite an unrecovered/outstanding balance row to claim exposure)."
                                ));
                            } else {
                                let (_exp_gen, exp_inr, exp_unitless_mon) =
                                    derive_grounded_metric_pools(&exposure_eligible_rows);
                                let exp_pool = if !exp_inr.is_empty() {
                                    &exp_inr
                                } else {
                                    &exp_unitless_mon
                                };
                                if !metric_grounded_in_pool(exp_val, exp_pool) {
                                    metrics_failed = true;
                                    errors.push(format!(
                                        "{where_str}.monetary_exposure_inr={exp_val} does not match the unit-derived rupee amount of the non-recovered (outstanding) cited Stage 2 rows for this entity."
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        } else if let Some(raw_exp) = fobj.get("monetary_exposure_inr").filter(|v| !v.is_null()) {
            normalized_exp = strict_exposure_value(raw_exp);
            if normalized_exp.is_none() {
                metrics_failed = true;
                errors.push(format!(
                    "{where_str}.monetary_exposure_inr must be a non-negative finite number."
                ));
            }
        }

        let raw_fy = fobj
            .get("fiscal_year")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !raw_fy.is_empty() && raw_fy.contains('<') && raw_fy.contains('>') {
            grounding_failed = true;
            errors.push(format!(
                "{where_str}.fiscal_year contains an unset template placeholder."
            ));
        }

        if !clean_quotes.is_empty() {
            let mut sanitized = Map::new();
            for &k in X1_ALLOWED_FINDING_FIELDS {
                if let Some(v) = fobj.get(k) {
                    let scalar_ok = match k {
                        "monetary_exposure_inr" => true,
                        "fiscal_year_start" | "fiscal_year_end" => {
                            v.is_null() || v.is_string() || (v.is_i64() && !v.is_boolean())
                        }
                        _ => v.is_null() || v.is_string(),
                    };
                    if scalar_ok {
                        sanitized.insert(k.to_string(), v.clone());
                    }
                }
            }
            if sanitized.contains_key("monetary_exposure_inr") {
                match normalized_exp {
                    Some(v) => {
                        sanitized.insert("monetary_exposure_inr".into(), json!(v));
                    }
                    None => {
                        sanitized.remove("monetary_exposure_inr");
                    }
                }
            }
            sanitized.insert("title".into(), Value::String(scrub_pii(&title)));
            sanitized.insert("summary".into(), Value::String(scrub_pii(&summary)));
            sanitized.insert("severity".into(), Value::String(severity));
            sanitized.insert(
                "fiscal_year".into(),
                Value::String(if raw_fy.is_empty() {
                    "unspecified".to_string()
                } else {
                    raw_fy.to_string()
                }),
            );
            sanitized.insert("benign_explanations".into(), json!(benign_clean));
            sanitized.insert("anomaly_metrics".into(), Value::Object(clean_metrics));
            let citations_val: Vec<Value> = clean_quotes
                .iter()
                .map(|q| {
                    json!({
                        "source": q.get("source_url").cloned().unwrap_or(Value::String(String::new())),
                        "reading_task_id": q.get("reading_task_id").cloned().unwrap_or(Value::Null),
                        "page": q.get("page").cloned().unwrap_or(Value::Null),
                        "quote": q.get("verbatim_quote").cloned().unwrap_or(Value::Null),
                        "sha256": q.get("document_sha256").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect();
            sanitized.insert(
                "evidence_quotes".into(),
                Value::Array(clean_quotes.into_iter().map(Value::Object).collect()),
            );
            sanitized.insert("citations".into(), Value::Array(citations_val));
            if let Some((sha, url)) = f_doc_pairs.first() {
                sanitized.insert("artifact_sha256".into(), Value::String(sha.clone()));
                sanitized.insert("source_url".into(), Value::String(url.clone()));
                sanitized.insert("retrieval_url".into(), Value::String(url.clone()));
            }
            if let Some((sha2, url2)) = f_doc_pairs.get(1) {
                sanitized.insert("secondary_sha256".into(), Value::String(sha2.clone()));
                sanitized.insert("secondary_url".into(), Value::String(url2.clone()));
            } else {
                sanitized.insert("secondary_sha256".into(), Value::Null);
                sanitized.insert("secondary_url".into(), Value::Null);
            }
            sanitized_findings.push(Value::Object(sanitized));
        }
    }

    if !required_reading_id.is_empty() {
        let cited_in_findings = all_cited_ids.iter().any(|x| x == required_reading_id);
        let cleared_in_metrics = examined_in_metrics.iter().any(|x| x == required_reading_id);
        if !cited_in_findings && !cleared_in_metrics {
            grounding_failed = true;
            errors.push(format!(
                "X1 submission must cover its assigned trigger reading '{required_reading_id}' in evidence_quotes or metrics.verified_reading_ids."
            ));
        } else if !cited_in_findings && cleared_in_metrics {
            // Require a concrete summary explaining why `required_reading_id` had no finding (`VB-M74`).
            let outer_summary = clean_outer_metrics_obj
                .and_then(|m| first_nonempty_str(m, &["summary", "notes"]))
                .unwrap_or("");
            if outer_summary.chars().count() < 20
                || (outer_summary.contains('<') && outer_summary.contains('>'))
            {
                metrics_failed = true;
                errors.push(format!(
                    "When covering assigned trigger reading '{required_reading_id}' via metrics.verified_reading_ids instead of evidence_quotes, metrics.summary (>= 20 chars) must document why it was cleared."
                ));
            }
        }
    }

    checks.insert(
        "evidence_grounding".into(),
        Value::String(if grounding_failed { "fail" } else { "pass" }.into()),
    );
    checks.insert(
        "neutrality_privacy".into(),
        Value::String(if safety_failed { "fail" } else { "pass" }.into()),
    );
    checks.insert(
        "benign_explanations".into(),
        Value::String(if benign_failed { "fail" } else { "pass" }.into()),
    );
    checks.insert(
        "metrics_present".into(),
        Value::String(if metrics_failed { "fail" } else { "pass" }.into()),
    );
    if schema_failed {
        checks.insert("schema_fields".into(), Value::String("fail".into()));
    }

    let accepted = errors.is_empty() && !sanitized_findings.is_empty();
    ensure_not_all_pass_when_rejected(accepted, &mut checks);

    let (primary_sha, primary_url) = cited_docs.first().cloned().unwrap_or_default();
    let (secondary_sha, secondary_url) = cited_docs.get(1).cloned().unwrap_or_default();

    let mut meta = Map::new();
    meta.insert("outcome".into(), Value::String("finding".into()));
    meta.insert("findings_count".into(), json!(sanitized_findings.len()));
    meta.insert("cited_reading_ids".into(), json!(all_cited_ids));
    meta.insert("primary_sha256".into(), Value::String(primary_sha));
    meta.insert("primary_url".into(), Value::String(primary_url));
    meta.insert("secondary_sha256".into(), Value::String(secondary_sha));
    meta.insert("secondary_url".into(), Value::String(secondary_url));

    VerificationOutcome {
        accepted,
        errors,
        warnings: Vec::new(),
        checks,
        sanitized: Value::Array(sanitized_findings),
        meta,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const COMMIT_40: &str = "1e12e516748130c15398b2501fb092bfa7413941";

    #[test]
    fn official_url_blocks_percent_encoded_traversal_and_scopes_github_repos() {
        let proj_ctx = json!({
            "seed_urls": [format!("https://raw.githubusercontent.com/orgA/repoA/{COMMIT_40}/data/x.csv")],
            "sources": [{"url": "https://github.com/orgB/repoB"}]
        });
        let allowed = extract_allowed_domains(&proj_ctx);
        assert!(allowed.contains("raw.githubusercontent.com/orga/repoa"));
        assert!(allowed.contains("github.com/orgb/repob"));
        assert!(allowed.contains("raw.githubusercontent.com/orgb/repob"));

        // Scoped repo allowed
        assert!(is_official_public_record_url(
            &format!("https://raw.githubusercontent.com/orgA/repoA/{COMMIT_40}/file.csv"),
            &allowed
        ));
        // Other repo on same GitHub host rejected!
        assert!(!is_official_public_record_url(
            &format!("https://raw.githubusercontent.com/evil/repo/{COMMIT_40}/file.csv"),
            &allowed
        ));
        // Iterative %2e%2e traversal rejected!
        assert!(!is_official_public_record_url(
            &format!(
                "https://raw.githubusercontent.com/orgA/repoA/{COMMIT_40}/%252e%252e/main/x.csv"
            ),
            &allowed
        ));
        // Official .gov.in passes
        assert!(is_official_public_record_url(
            "https://www.indiabudget.gov.in/doc/sbe42.pdf",
            &BTreeSet::new()
        ));
    }

    #[test]
    fn reading_agreement_symmetric_tolerance_polarity_and_field_consistency_gate() {
        // Symmetric tolerance & comma totals
        let r1 = json!({
            "rows": [
                {"page": 1, "label": "Road Project Alpha", "amount": "1,000.00", "status": "partially recovered", "verbatim_quote": "Road Project Alpha 1,000.00"},
                {"page": 1, "label": "Bridge Project Beta", "amount": "2,000.00", "status": "pending", "verbatim_quote": "Bridge Project Beta 2,000.00"},
                {"page": 1, "label": "Water Project Gamma", "amount": "3,000.00", "status": "pending", "verbatim_quote": "Water Project Gamma 3,000.00"},
                {"page": 1, "label": "Health Project Delta", "amount": "4,000.00", "status": "pending", "verbatim_quote": "Health Project Delta 4,000.00"}
            ]
        });
        let r2 = json!({
            "rows": [
                {"page": 1, "label": "Road Project Alpha", "amount": "1,000.00", "status": "recovered", "verbatim_quote": "Road Project Alpha 1,000.00"},
                {"page": 1, "label": "Bridge Project Beta", "amount": "2,000.00", "status": "pending", "verbatim_quote": "Bridge Project Beta 2,000.00"},
                {"page": 1, "label": "Water Project Gamma", "amount": "3,000.00", "status": "pending", "verbatim_quote": "Water Project Gamma 3,000.00"},
                {"page": 1, "label": "Health Project Delta", "amount": "4,000.00", "status": "pending", "verbatim_quote": "Health Project Delta 4,000.00"}
            ]
        });
        let ctx = json!({
            "document_type": "audit_report",
            "first_column_sums": {"amount": "10,000.00"},
            "second_column_sums": {"amount": "10,000.00"}
        });
        // 3 of 4 consistent (0.75) -> accepted with divergent "partially recovered" vs "recovered" row quarantined!
        let res = verify_generalized_reading_agreement(&r1, &r2, &ctx);
        assert!(
            res.accepted,
            "3/4 consistent = 0.75 passes, errors={:?}",
            res.errors
        );
        assert_eq!(res.meta["consistent_rows"], json!(3));
        assert_eq!(
            res.meta["uncorroborated_rows_r1"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(
            res.meta["uncorroborated_rows_r2"].as_array().map(Vec::len),
            Some(1)
        );
        // Blank vs non-blank status diverges too
        let r1_blank = json!({"rows": [{"page": 1, "label": "Single Scheme Row", "status": "", "verbatim_quote": "Single Scheme Row 100"}]});
        let r2_nonblank = json!({"rows": [{"page": 1, "label": "Single Scheme Row", "status": "pending", "verbatim_quote": "Single Scheme Row 100"}]});
        let res_blank = verify_generalized_reading_agreement(
            &r1_blank,
            &r2_nonblank,
            &json!({"document_type": "audit_report"}),
        );
        assert!(
            !res_blank.accepted,
            "blank vs non-blank string must fail agreement"
        );
    }

    #[test]
    fn cross_check_crit05_scales_budget_cols_strict_exposure_and_negated_recovery() {
        let reading = json!({
            "reading_task_id": "r-1",
            "document_sha256": SHA_A,
            "source_url": "https://www.indiabudget.gov.in/doc/sbe42.pdf",
            "extraction": {
                "page": 2,
                "rows": [{
                    "page": 2,
                    "entity_name": "Rural Road Agency",
                    "label": "Rural Road Scheme",
                    "be": 100.0,
                    "actual": 60.0,
                    "unit": "crore",
                    "status_text": "Rs 40 crore could not be recovered and remains pending",
                    "verbatim_quote": "Rural Road Agency BE 100.00 Actual 60.00 crore could not be recovered"
                }]
            }
        });

        // Unscaled string "40" for monetary_exposure_inr must be REJECTED (row unit is crore -> 400_000_000)
        let bad_sub = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Rural Road Agency shows Rs 40 crore unspent variance",
                "summary": "Budget estimate was Rs 100 crore and actual expenditure was Rs 60 crore for Rural Road Agency.",
                "severity": "high",
                "entity_name": "Rural Road Agency",
                "monetary_exposure_inr": "40",
                "anomaly_metrics": {"unspent_crore": 40.0},
                "benign_explanations": [
                    "Delayed land acquisition and monsoon weather slowed road construction.",
                    "Pending utilisation certificates deferred central tranche release."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-1",
                    "document_sha256": SHA_A,
                    "page": 2,
                    "verbatim_quote": "Rural Road Agency BE 100.00 Actual 60.00 crore could not be recovered"
                }]
            }]
        });
        let bad_res =
            verify_cross_check_submission(&bad_sub, std::slice::from_ref(&reading), &json!({}));
        assert!(!bad_res.accepted, "unscaled string '40' must be rejected");

        // Properly scaled 400_000_000.0 (derived from (be - actual) * crore) ACCEPTED and negated recovery NOT treated as recovered!
        let mut good_sub = bad_sub;
        good_sub["findings"][0]["monetary_exposure_inr"] = json!("400,000,000");
        let good_res = verify_cross_check_submission(&good_sub, &[reading], &json!({}));
        assert!(
            good_res.accepted,
            "CRIT-05 scaled budget diff + negated recovery must pass: {:?}",
            good_res.errors
        );
        assert_eq!(
            good_res.sanitized[0]["monetary_exposure_inr"],
            json!(400_000_000.0)
        );
    }

    #[test]
    fn cross_check_counts_a_printed_row_once_across_independent_readers() {
        let text = "State Power Board recorded 5.0 crore shortfall";
        let reading = |task: &str, page: i64| {
            json!({
                "reading_task_id": task, "document_sha256": SHA_A,
                "source_url": "https://cag.gov.in/rep.pdf",
                "extraction":{"rows":[{"page":page, "entity_name":"State Power Board",
                    "label":"Shortfall", "amount_printed":5, "unit":"crore", "verbatim_quote":text}]}
            })
        };
        let report = |amount: i64, page: i64| {
            json!({
                "outcome":"finding", "findings":[{
                    "title":"Shortfall in recorded funding for the power board",
                    "summary":"The published report lists a shortfall for the State Power Board.",
                    "severity":"medium", "entity_name":"State Power Board",
                    "monetary_exposure_inr":amount*10_000_000, "anomaly_metrics":{"amount_crore":amount},
                    "benign_explanations":["The report may precede the final settlement.",
                        "Some allocations may have moved to a later year."],
                    "evidence_quotes":[
                        {"reading_task_id":"r1","document_sha256":SHA_A,"page":1,"verbatim_quote":text},
                        {"reading_task_id":"r2","document_sha256":SHA_A,"page":page,"verbatim_quote":text}
                    ]
                }]
            })
        };
        let same = [reading("r1", 1), reading("r2", 1)];
        let once = verify_cross_check_submission(&report(5, 1), &same, &json!({}));
        assert!(once.accepted, "{:?}", once.errors);
        let doubled = verify_cross_check_submission(&report(10, 1), &same, &json!({}));
        assert!(
            !doubled.accepted,
            "duplicate readings must not double the amount"
        );
        let mut aligned = same.clone();
        for original in &mut aligned {
            original["corroborated_pair"] = json!(true);
        }
        aligned[1]["extraction"]["rows"][0]["verbatim_quote"] = json!(format!("The {text}"));
        assert!(verify_cross_check_submission(&report(5, 1), &aligned, &json!({})).accepted);
        assert!(!verify_cross_check_submission(&report(10, 1), &aligned, &json!({})).accepted);

        let mut two_docs = same.clone();
        let mut two_quotes = report(10, 1);
        let other_sha = "b".repeat(64);
        two_docs[1]["document_sha256"] = json!(other_sha);
        two_quotes["findings"][0]["evidence_quotes"][1]["document_sha256"] = json!(other_sha);
        let distinct = verify_cross_check_submission(&two_quotes, &two_docs, &json!({}));
        assert!(distinct.accepted, "{:?}", distinct.errors);

        let separate = [reading("r1", 1), reading("r2", 2)];
        let twice = verify_cross_check_submission(&report(10, 2), &separate, &json!({}));
        assert!(twice.accepted, "{:?}", twice.errors);
    }

    #[test]
    fn cross_check_deduplicates_benign_explanations_and_never_all_pass_on_reject() {
        let reading = json!({
            "reading_task_id": "r-1",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/rep.pdf",
            "extraction": {
                "page": 1,
                "rows": [{
                    "page": 1,
                    "entity_name": "State Power Board",
                    "label": "Shortfall",
                    "amount_printed": 5.0,
                    "unit": "crore",
                    "verbatim_quote": "State Power Board recorded 5.0 crore shortfall"
                }]
            }
        });
        // Duplicate benign explanations collapse to 1 -> rejected
        let sub = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Short", // also fails title len < 10 -> schema_failed
                "summary": "State Power Board recorded Rs 5 crore shortfall in published report.",
                "severity": "medium",
                "entity_name": "State Power Board",
                "monetary_exposure_inr": 50_000_000.0,
                "anomaly_metrics": {"amount_crore": 5.0},
                "benign_explanations": [
                    "Timing mismatch in accounting settlement.",
                    "Timing mismatch in accounting settlement!"
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-1",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "State Power Board recorded 5.0 crore shortfall"
                }]
            }]
        });
        let res = verify_cross_check_submission(&sub, &[reading], &json!({}));
        assert!(!res.accepted);
        assert_eq!(
            res.checks
                .get("benign_explanations")
                .and_then(Value::as_str),
            Some("fail")
        );
        assert_eq!(
            res.checks.get("schema_fields").and_then(Value::as_str),
            Some("fail")
        );

        // S1 source discovery: short title must fail metadata_schema and never emit all "pass"
        let s1_bad = verify_source_discovery(
            &json!([{
                "url": "https://cag.gov.in/reports/audit-2025.pdf",
                "sha256": SHA_A,
                "byte_length": 4096,
                "content_type": "application/pdf",
                "title": "Short",
                "official_publisher": "CAG of India",
                "relevance_quote": "Official CAG audit report for FY 2024-25"
            }]),
            &json!({}),
        );
        assert!(!s1_bad.accepted);
        assert_eq!(
            s1_bad.checks.get("metadata_schema").and_then(Value::as_str),
            Some("fail")
        );
        assert!(!s1_bad.checks.values().all(|v| v.as_str() == Some("pass")));

        // Negated recovery phrasings are never classified as purely recovered
        for phrase in [
            "Amount could not be recovered from the contractor",
            "Rs 4.50 crore is yet to be recovered",
            "Balance amount remains to be recovered",
            "Royalty was not realised from the lessee",
            "Penalty amount not yet recovered",
            "Unrecovered excess payment",
            "Pending recovery of audit objection",
            "Partially recovered after audit",
            "Has not been recovered as of March 2025",
        ] {
            let row = json!({"status_text": phrase, "label": "Audit Para"})
                .as_object()
                .cloned()
                .expect("obj");
            assert!(
                !row_is_purely_recovered(&row),
                "falsely marked recovered: {phrase}"
            );
        }
        let rec_row =
            json!({"status_text": "Recovered at the instance of audit", "label": "Para 1"})
                .as_object()
                .cloned()
                .expect("obj");
        assert!(row_is_purely_recovered(&rec_row));

        // Bare dashes must not inject 0.0 into numeric pools
        let dash_row =
            json!({"unit": "crore", "be": 50.0, "remarks": "-", "notes": "—", "status": ""})
                .as_object()
                .cloned()
                .expect("obj");
        let (g_dash, i_dash, u_dash) = derive_grounded_metric_pools(&[&dash_row]);
        assert!(!i_dash.contains(&0.0));
        assert!(!g_dash.contains(&0.0));
        assert!(u_dash.is_empty());
    }

    #[test]
    fn ec01_blocks_backslash_parser_differential_and_unscoped_github_allowlist() {
        let proj_ctx = json!({
            "seed_urls": [format!("https://raw.githubusercontent.com/orgA/repoA/{COMMIT_40}/data/x.csv")],
            "explicit_domains": ["github.com", "raw.githubusercontent.com", "github.com/orgC/repoC"]
        });
        let allowed = extract_allowed_domains(&proj_ctx);
        assert!(!allowed.contains("github.com"));
        assert!(!allowed.contains("raw.githubusercontent.com"));
        assert!(allowed.contains("github.com/orgc/repoc"));
        assert!(allowed.contains("raw.githubusercontent.com/orgc/repoc"));

        // Backslash parser differential PoC must be rejected
        let evil_gh = format!(
            "https://raw.githubusercontent.com\\attacker\\evil\\main/orgA/repoA/{COMMIT_40}/data.csv"
        );
        assert!(check_official_public_record_url(&evil_gh, &allowed).is_err());
        assert!(check_official_public_record_url(
            "https://data.gov.in\\..\\internal/public.pdf",
            &allowed
        )
        .is_err());

        // Even if caller directly passes unscoped bare github.com, check_official_public_record_url rejects it
        let bare_gh: BTreeSet<String> = ["github.com".to_string()].into_iter().collect();
        assert!(
            check_official_public_record_url("https://github.com/evil/repo", &bare_gh).is_err()
        );
    }

    #[test]
    fn ec02_ec09_reading_agreement_derives_sbe_column_sums_and_rejects_empty_or_huge_rows() {
        // Production Hub shape: no first_column_sums/second_column_sums in context
        let r1 = json!({
            "printed_grand_total": {"be": 300.0},
            "rows": [
                {"page": 1, "label": "Road Works", "be": 100.0, "verbatim_quote": "1. Road Works 100.00"},
                {"page": 1, "label": "Bridge Works", "be": 200.0, "verbatim_quote": "2. Bridge Works 200.00"}
            ]
        });
        let r2 = r1.clone();
        let res = verify_generalized_reading_agreement(
            &r1,
            &r2,
            &json!({"document_type": "union_budget_sbe"}),
        );
        assert!(
            res.accepted,
            "identical SBE extractions without precomputed sums must pass: {:?}",
            res.errors
        );

        // Divergent printed_grand_total rejected
        let mut r2_bad_gt = r2.clone();
        r2_bad_gt["printed_grand_total"]["be"] = json!(500.0);
        assert!(
            !verify_generalized_reading_agreement(
                &r1,
                &r2_bad_gt,
                &json!({"document_type": "union_budget_sbe"}),
            )
            .accepted
        );

        // 0-row SBE submission rejected even when column_sums match
        let empty = json!({"rows": [], "printed_grand_total": {"be": 300.0}});
        let res_empty = verify_generalized_reading_agreement(
            &empty,
            &empty,
            &json!({
                "document_type": "union_budget_sbe",
                "first_column_sums": {"be": 300.0},
                "second_column_sums": {"be": 300.0}
            }),
        );
        assert!(!res_empty.accepted, "0-row SBE submission must be rejected");

        // >5000 rows rejected immediately
        let huge: Vec<Value> = (0..=MAX_EXTRACTION_ROWS)
            .map(|i| json!({"page": 1, "label": format!("R{i}"), "be": 1.0}))
            .collect();
        let res_huge = verify_generalized_reading_agreement(
            &json!({"rows": huge}),
            &r1,
            &json!({"document_type": "audit_report"}),
        );
        assert!(!res_huge.accepted);
        assert!(res_huge
            .errors
            .iter()
            .any(|e| e.contains("exceeds maximum")));
    }

    #[test]
    fn ec06_ec07_ec08_cross_check_grounding_and_neutrality_hardening() {
        // EC-06: string-encoded fabricated anomaly_metrics rejected
        let reading_mon = json!({
            "reading_task_id": "r-1",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/rep.pdf",
            "extraction": {
                "page": 1,
                "rows": [{
                    "page": 1,
                    "entity_name": "Rural Road Agency",
                    "label": "Road Scheme",
                    "be": 100.0,
                    "actual": 60.0,
                    "unit": "crore",
                    "verbatim_quote": "Rural Road Agency BE 100.00 Actual 60.00 crore"
                }]
            }
        });
        let base_finding = |metrics: Value| {
            json!({
                "outcome": "finding",
                "findings": [{
                    "title": "Rural Road Agency unspent variance observation",
                    "summary": "Budget estimate was Rs 100 crore and actual expenditure was Rs 60 crore for Rural Road Agency.",
                    "severity": "medium",
                    "entity_name": "Rural Road Agency",
                    "monetary_exposure_inr": 400_000_000.0,
                    "anomaly_metrics": metrics,
                    "benign_explanations": [
                        "Delayed tendering deferred road works into the next fiscal cycle.",
                        "Pending utilisation certificates deferred tranche release."
                    ],
                    "evidence_quotes": [{
                        "reading_task_id": "r-1",
                        "document_sha256": SHA_A,
                        "page": 1,
                        "verbatim_quote": "Rural Road Agency BE 100.00 Actual 60.00 crore"
                    }]
                }]
            })
        };
        assert!(
            !verify_cross_check_submission(
                &base_finding(json!({"unspent_crore": 40.0, "fabricated_crore": "999.99"})),
                std::slice::from_ref(&reading_mon),
                &json!({})
            )
            .accepted
        );
        assert!(
            !verify_cross_check_submission(
                &base_finding(json!({"unspent_crore": 40.0, "fake_pct": "88.8%"})),
                std::slice::from_ref(&reading_mon),
                &json!({})
            )
            .accepted
        );
        assert!(
            !verify_cross_check_submission(
                &base_finding(json!({"unspent_crore": 40.0, "note_amt": "Rs 500 crore"})),
                std::slice::from_ref(&reading_mon),
                &json!({})
            )
            .accepted
        );
        assert!(verify_cross_check_submission(
            &base_finding(json!({"be_crore": 100.0, "unspent_crore": "40.0", "status": "pending", "fiscal_year": "FY2024-25"})),
            std::slice::from_ref(&reading_mon),
            &json!({})
        )
        .accepted);

        // EC-08: verbatim_quote & nested evidence_quotes inside metrics/anomaly_metrics must NOT skip neutrality scan
        let bad_cleared = json!({
            "outcome": "cleared",
            "metrics": {
                "summary": "All rows reviewed with no divergence found across reports.",
                "verified_reading_ids": ["r-1"],
                "verbatim_quote": "Corrupt officer stole public funds"
            }
        });
        assert!(
            !verify_cross_check_submission(
                &bad_cleared,
                std::slice::from_ref(&reading_mon),
                &json!({})
            )
            .accepted
        );
        assert!(
            !verify_cross_check_submission(
                &base_finding(json!({"unspent_crore": 40.0, "evidence_quotes": "corrupt thief"})),
                std::slice::from_ref(&reading_mon),
                &json!({})
            )
            .accepted
        );

        // EC-07: unitless non-monetary school row must NOT ground monetary_exposure_inr via count * 1e7 or year * 1e7
        let reading_school = json!({
            "reading_task_id": "r-school",
            "document_sha256": SHA_A,
            "source_url": "https://udiseplus.gov.in/rep.pdf",
            "extraction": {
                "page": 1,
                "rows": [{
                    "page": 1,
                    "entity_name": "District Primary School",
                    "label": "Single Teacher School",
                    "schools_count": 1,
                    "teachers": 1,
                    "verbatim_quote": "District Primary School 2024 reports 1 teacher"
                }]
            }
        });
        let fake_exp_sub = json!({
            "outcome": "finding",
            "findings": [{
                "title": "District Primary School single-teacher staffing observation",
                "summary": "District Primary School reports 1 teacher in the published 2024 record.",
                "severity": "medium",
                "entity_name": "District Primary School",
                "monetary_exposure_inr": 10_000_000.0,
                "anomaly_metrics": {"teachers": 1},
                "benign_explanations": [
                    "Recent teacher transfer pending replacement posting by district office.",
                    "Temporary deputation during examination or census duty."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-school",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "District Primary School 2024 reports 1 teacher"
                }]
            }]
        });
        assert!(
            !verify_cross_check_submission(&fake_exp_sub, &[reading_school], &json!({})).accepted,
            "non-monetary unitless row must reject fabricated 1*1e7 monetary_exposure_inr"
        );
    }

    #[test]
    fn discovery_templates_cannot_supply_evidence_for_a_publication() {
        let publication = json!({
            "url":"https://cag.gov.in/reports/audit-2025.pdf",
            "sha256":SHA_A,"byte_length":4096,"content_type":"application/pdf",
            "title":"Official CAG Audit Report 2025","official_publisher":"CAG of India",
            "relevance_quote":"Official CAG audit report for FY 2024-25"
        });
        assert!(verify_source_discovery(&json!([publication]), &json!({})).accepted);
        for (field, prompt) in [
            (
                "relevance_quote",
                "<copy a short verbatim excerpt proving relevance>",
            ),
            (
                "relevance_quote",
                "<short verbatim excerpt from document showing relevance>",
            ),
            (
                "relevance_quote",
                "<short verbatim excerpt from the document showing relevance to audit_question>",
            ),
            (
                "title",
                "<neutral descriptive title of this official document>",
            ),
            ("official_publisher", "<official publisher>"),
            (
                "official_publisher",
                "<government body from untrusted_source_metadata.official_publisher>",
            ),
        ] {
            let mut supplied = publication.clone();
            supplied[field] = json!(prompt);
            let result = verify_source_discovery(&json!([supplied]), &json!({}));
            assert!(!result.accepted, "{prompt}");
            assert_eq!(result.checks["metadata_schema"], "fail");
        }
    }

    #[test]
    fn discovery_templates_do_not_settle_an_empty_seed_review() {
        let seed = "https://sansad.in/rs/questions/2024";
        let ctx = json!({"seed_urls":[seed]});
        let report = json!({"discovered_sources":[],"seed_outcomes":[{
            "seed_url":seed,"status":"checked_no_qualifying_report",
            "notes":"<neutral factual notes >= 20 chars>"
        }]});
        let result = verify_source_discovery(&report, &ctx);
        assert!(!result.accepted);
        assert!(result.errors.iter().any(|s| s.contains("notes")));
    }

    #[test]
    fn ec22_source_discovery_bounds_table_pages_and_normalizes_dedup_urls() {
        let base_item = |url: &str, sha: &str, tp: Value| {
            json!({
                "url": url,
                "sha256": sha,
                "byte_length": 4096,
                "content_type": "application/pdf",
                "title": "Official CAG Audit Report 2025",
                "official_publisher": "CAG of India",
                "relevance_quote": "Official CAG audit report for FY 2024-25",
                "page_count": 20,
                "table_pages": tp
            })
        };
        let bad_tp = verify_source_discovery(
            &json!([base_item(
                "https://cag.gov.in/r1.pdf",
                SHA_A,
                json!([1, 200])
            )]),
            &json!({}),
        );
        assert!(!bad_tp.accepted, "table_pages > page_count must fail");

        let sha_b = "b".repeat(64);
        let dedup = verify_source_discovery(
            &json!([
                base_item("https://cag.gov.in/r1.pdf", SHA_A, json!([1, 5])),
                base_item("HTTPS://CAG.GOV.IN.:443/r1.pdf", &sha_b, json!([1, 5]))
            ]),
            &json!({}),
        );
        assert!(dedup.accepted, "errors: {:?}", dedup.errors);
        assert_eq!(dedup.sanitized.as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn reading_agreement_rejects_malformed_rows_and_missing_shared_fields() {
        let good = json!({"label": "District A", "count": 11, "verbatim_quote": "District A 11"});
        for malformed in [json!(null), json!("extra"), json!({}), json!(false)] {
            let first = json!({"rows": [good, malformed]});
            let second = json!({"rows": [good]});
            for (a, b) in [(&first, &second), (&second, &first)] {
                assert!(
                    !verify_generalized_reading_agreement(a, b, &json!({})).accepted,
                    "{a} vs {b}"
                );
            }
        }
        let ctx = json!({"required_fields":["label", "district"], "numeric_fields":["count"]});
        let missing = json!({"rows":[good]});
        assert!(!verify_generalized_reading_agreement(&missing, &missing, &ctx).accepted);
        let null =
            json!({"rows":[{"label":"District A","district":"A","count":null,"unrelated":14}]});
        assert!(!verify_generalized_reading_agreement(&null, &null, &ctx).accepted);
    }

    /// Issue #467: with no declared schema, readers who name the same printed figure differently
    /// agree; figures, outcomes and units that differ still fail.
    #[test]
    fn schemaless_readings_agree_despite_different_field_names() {
        let quote = "762 Senior Citizen Homes and 17 Mobile Medicare Units";
        let read = |fields: Value, quote: &str| {
            let mut row =
                json!({"page": 2, "label": "AVYAY homes supported", "verbatim_quote": quote});
            row.as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            json!({"rows": [row]})
        };
        let first = read(
            json!({"senior_citizen_homes": 762, "scope": "India"}),
            quote,
        );
        let renamed = read(json!({"value": 762, "medicare_units": 17}), quote);
        let ok = verify_generalized_reading_agreement(&first, &renamed, &json!({}));
        assert!(ok.accepted, "{:?}", ok.errors);
        // Columns only one reader named never reach the cross-check.
        for rows in ["corroborated_rows", "corroborated_rows_r2"] {
            let row = ok.sanitized[rows][0].as_object().unwrap();
            assert!(row.contains_key("verbatim_quote"));
            for key in ["senior_citizen_homes", "value", "medicare_units", "scope"] {
                assert!(!row.contains_key(key), "{rows} kept {key}");
            }
        }

        for (bad, why) in [
            (
                read(json!({"value": 999}), quote),
                "figure not in the quotes",
            ),
            (
                read(
                    json!({"value": 726}),
                    "726 Senior Citizen Homes and 17 Mobile Medicare Units",
                ),
                "quotes print different figures",
            ),
            (
                read(json!({"senior_citizen_homes": 726}), quote),
                "same field, different figure",
            ),
            (read(json!({"unit": "crore"}), quote), "one-sided unit"),
            (
                read(json!({"status": "unrecovered"}), quote),
                "one-sided outcome",
            ),
            (
                read(json!({"financial_year": "2025-26"}), quote),
                "one-sided year",
            ),
        ] {
            assert!(
                !verify_generalized_reading_agreement(&first, &bad, &json!({})).accepted,
                "{why}"
            );
        }
        let schema = json!({"numeric_fields": ["senior_citizen_homes"]});
        assert!(!verify_generalized_reading_agreement(&first, &renamed, &schema).accepted);
    }

    #[test]
    fn reading_agreement_resolves_pages_and_refuses_hidden_records() {
        let a = json!({"pages":[3], "rows":[{"label":"District A","count":11}]});
        let b = json!({"pages":[4], "rows":[{"label":"District A","count":11}]});
        assert!(!verify_generalized_reading_agreement(&a, &b, &json!({})).accepted);
        let mut both = b.clone();
        both["rows"][0]["page"] = json!(3);
        assert!(verify_generalized_reading_agreement(&a, &both, &json!({})).accepted);
        for bad in [json!([null]), json!("none"), json!({"label":"District A"})] {
            let neg = json!({"no_qualifying_records":true,"rows":bad});
            assert!(!verify_generalized_reading_agreement(&neg, &neg, &json!({})).accepted);
        }
        let hidden =
            json!({"no_qualifying_records":true, "rows":[], "records":[{"label":"District A"}]});
        assert!(!verify_generalized_reading_agreement(&hidden, &hidden, &json!({})).accepted);
    }

    #[test]
    fn no_qualifying_records_agreement_and_s1_checked_no_qualifying_report() {
        // 1. Dual R1 agreement when both models independently report no_qualifying_records=true
        let neg1 = json!({
            "document_sha256": SHA_A,
            "no_qualifying_records": true,
            "rows": [],
            "pages_checked": 4,
            "evidence_page": 1,
            "evidence_quote": "Training Programme Invitation",
            "no_qualifying_reason": "Bilingual course invitation with no state cess figures."
        });
        let neg2 = neg1.clone();
        let agree_neg = verify_generalized_reading_agreement(&neg1, &neg2, &json!({}));
        assert!(agree_neg.accepted, "errors: {:?}", agree_neg.errors);
        assert_eq!(agree_neg.meta["no_qualifying_records_agreed"], json!(true));

        // Disagreement when one says no_qualifying_records and the other extracts a row
        let pos = json!({
            "document_sha256": SHA_A,
            "rows": [{"label": "Bihar", "amount_inr": 1000.0, "verbatim_quote": "Bihar 1000"}]
        });
        let disagree = verify_generalized_reading_agreement(&neg1, &pos, &json!({}));
        assert!(
            !disagree.accepted,
            "mixed positive/negative must trigger tie-breaker"
        );

        // 2. S1 discovery completes cleanly with discovered_sources=[] when all seeds verified empty
        let ctx = json!({
            "seed_urls": ["https://sansad.in/rs/questions/2024"]
        });
        let s1_ok = verify_source_discovery(
            &json!({
                "discovered_sources": [],
                "seed_outcomes": [{
                    "seed_url": "https://sansad.in/rs/questions/2024",
                    "status": "checked_no_qualifying_report",
                    "notes": "Inspected all 2024 Rajya Sabha MoSJE sewer-death answers; none include compensation-paid columns."
                }]
            }),
            &ctx,
        );
        assert!(s1_ok.accepted, "errors: {:?}", s1_ok.errors);
        assert_eq!(s1_ok.sanitized, json!([]));
        assert_eq!(s1_ok.meta["no_qualifying_sources"], json!(true));

        // Unreachable seed MUST NOT be accepted as completed empty discovery
        let s1_bad = verify_source_discovery(
            &json!({
                "discovered_sources": [],
                "seed_outcomes": [{
                    "seed_url": "https://sansad.in/rs/questions/2024",
                    "status": "unreachable_or_error",
                    "notes": "Timed out fetching the seed page from my network."
                }]
            }),
            &ctx,
        );
        assert!(
            !s1_bad.accepted,
            "unreachable seed must be rejected (should release instead)"
        );
    }

    #[test]
    fn audit_f06_x1_depth_fail_closed_and_allowed_finding_field_types() {
        let reading = json!({
            "reading_task_id": "r-1",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/rep.pdf",
            "extraction": {
                "page": 1,
                "rows": [{
                    "page": 1,
                    "entity_name": "Rural Road Agency",
                    "label": "Road Scheme",
                    "be": 100.0,
                    "actual": 60.0,
                    "unit": "crore",
                    "verbatim_quote": "Rural Road Agency BE 100.00 Actual 60.00 crore"
                }]
            }
        });

        // Depth-17 nested array inside source_locator (previously skipped at depth > 16!)
        let mut nested_17 = json!("Corrupt minister stole crores");
        for _ in 0..17 {
            nested_17 = json!([nested_17]);
        }
        let deep_sub = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Rural Road Agency unspent variance observation",
                "summary": "Budget estimate was Rs 100 crore and actual expenditure was Rs 60 crore for Rural Road Agency.",
                "severity": "medium",
                "entity_name": "Rural Road Agency",
                "source_locator": nested_17,
                "monetary_exposure_inr": 400_000_000.0,
                "anomaly_metrics": {"unspent_crore": 40.0},
                "benign_explanations": [
                    "Delayed tendering deferred road works into the next fiscal cycle.",
                    "Pending utilisation certificates deferred tranche release."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-1",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Rural Road Agency BE 100.00 Actual 60.00 crore"
                }]
            }]
        });
        let res_deep =
            verify_cross_check_submission(&deep_sub, std::slice::from_ref(&reading), &json!({}));
        assert!(
            !res_deep.accepted,
            "depth-17 non-scalar source_locator with forbidden term must fail"
        );
        assert_eq!(res_deep.checks["neutrality_privacy"], json!("fail"));
        assert_eq!(res_deep.checks["schema_fields"], json!("fail"));

        // Depth > 32 inside outer metrics fails closed even with benign leaf
        let mut nested_35 = json!("benign leaf");
        for _ in 0..35 {
            nested_35 = json!([nested_35]);
        }
        let deep_cleared = json!({
            "outcome": "cleared",
            "metrics": {
                "summary": "All verified Stage 2 readings checked with no anomalies observed.",
                "verified_reading_ids": ["r-1"],
                "extra": nested_35
            }
        });
        let res_dc = verify_cross_check_submission(&deep_cleared, &[reading], &json!({}));
        assert!(
            !res_dc.accepted,
            "depth > 32 in cleared metrics must fail closed"
        );
        assert_eq!(res_dc.checks["neutrality_privacy"], json!("fail"));
    }

    #[test]
    fn audit_f07_x1_metrics_skip_keys_non_suffix_strings_and_dual_unit_local_scales() {
        let reading = json!({
            "reading_task_id": "r-1",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/rep.pdf",
            "extraction": {
                "page": 1,
                "rows": [{
                    "page": 1,
                    "entity_name": "State Power Board",
                    "label": "Shortfall",
                    "amount_printed": 5.0,
                    "unit": "crore",
                    "verbatim_quote": "State Power Board recorded 5.0 crore shortfall"
                }]
            }
        });
        let mk_sub = |metrics: Value| {
            json!({
                "outcome": "finding",
                "findings": [{
                    "title": "State Power Board shortfall audit observation",
                    "summary": "State Power Board recorded Rs 5 crore shortfall in the published official report.",
                    "severity": "medium",
                    "entity_name": "State Power Board",
                    "monetary_exposure_inr": 50_000_000.0,
                    "anomaly_metrics": metrics,
                    "benign_explanations": [
                        "Timing mismatch in inter-departmental accounting settlement.",
                        "Tariff revision arrears awaiting regulatory reconciliation."
                    ],
                    "evidence_quotes": [{
                        "reading_task_id": "r-1",
                        "document_sha256": SHA_A,
                        "page": 1,
                        "verbatim_quote": "State Power Board recorded 5.0 crore shortfall"
                    }]
                }]
            })
        };

        // (a) X1_METRIC_SKIP_KEYS ("page": 1) must NOT satisfy has_finite_num, AND fabricated_loss must be grounded
        let bypass = mk_sub(json!({
            "page": 1,
            "fabricated_loss": "Rs 99,999 crore (unverified)"
        }));
        let res_b =
            verify_cross_check_submission(&bypass, std::slice::from_ref(&reading), &json!({}));
        assert!(
            !res_b.accepted,
            "skip-key page + ungrounded fabricated_loss must fail"
        );
        assert_eq!(res_b.checks["metrics_present"], json!("fail"));

        // (b) Even alongside a valid finite number, non-suffix string metric with currency/unit/% must fail if ungrounded
        let ungrounded_str = mk_sub(json!({
            "amount_crore": 5.0,
            "headline_figure": "Rs 99,999 crore (estimated)"
        }));
        assert!(
            !verify_cross_check_submission(
                &ungrounded_str,
                std::slice::from_ref(&reading),
                &json!({})
            )
            .accepted
        );

        // (c) Truthful dual-unit string "Rs 5 crore (500 lakh)" under _crore key MUST PASS!
        let dual_ok = mk_sub(json!({
            "amount_crore": 5.0,
            "loss_crore": "Rs 5 crore (500 lakh)"
        }));
        let res_dual_ok =
            verify_cross_check_submission(&dual_ok, std::slice::from_ref(&reading), &json!({}));
        assert!(
            res_dual_ok.accepted,
            "truthful dual-unit 'Rs 5 crore (500 lakh)' under loss_crore must pass: {:?}",
            res_dual_ok.errors
        );

        // (d) False dual-unit string "5 crore (not 5 lakh)" under _amount key MUST FAIL!
        let dual_bad = mk_sub(json!({
            "amount_crore": 5.0,
            "loss_amount": "5 crore (not 5 lakh)"
        }));
        assert!(
            !verify_cross_check_submission(&dual_bad, &[reading], &json!({})).accepted,
            "ungrounded '5 lakh' in dual-unit string must be rejected"
        );
    }

    #[test]
    fn audit_f09_f10_bare_tld_github_mutable_and_seed_outcomes_validation() {
        // Cross-cutting HIGH: bare TLDs, public suffixes, and IPs rejected in allowed_domains
        let bad_ctx = json!({
            "allowed_domains": ["com", "in", "org", "co.in", "gov.in", "cloudfront.net", "localhost", "169.254.169.254", "chennaimetrorail.org"]
        });
        let extracted = extract_allowed_domains(&bad_ctx);
        assert_eq!(extracted.len(), 1);
        assert!(extracted.contains("chennaimetrorail.org"));

        let direct_bad: BTreeSet<String> = ["com", "co.in", "169.254.169.254", "localhost"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(check_official_public_record_url("https://evil.com/doc.pdf", &direct_bad).is_err());
        assert!(
            check_official_public_record_url("https://evil.co.in/doc.pdf", &direct_bad).is_err()
        );

        // Finding #10: Mutable GitHub endpoints rejected even on allowlisted repo
        let gh_allowed = extract_allowed_domains(&json!({
            "sources": [{"url": "https://github.com/orgA/repoA"}]
        }));
        for mutable_url in [
            "https://github.com/orgA/repoA/archive/refs/heads/main.zip",
            "https://github.com/orgA/repoA/releases/latest/download/data.csv",
            "https://github.com/orgA/repoA/releases/download/v1.0/data.csv",
            "https://github.com/orgA/repoA/blob/main/data.csv",
            "https://github.com/orgA/repoA/raw/main/data.csv",
        ] {
            assert!(
                check_official_public_record_url(mutable_url, &gh_allowed).is_err(),
                "mutable GitHub URL must be rejected: {mutable_url}"
            );
        }
        // Pinned 40-char commit SHA /blob/<sha>/... and /raw/<sha>/... accepted
        assert!(check_official_public_record_url(
            &format!("https://github.com/orgA/repoA/raw/{COMMIT_40}/data.csv"),
            &gh_allowed
        )
        .is_ok());

        // Finding #9a: Empty discovery with missing seed_urls or defamatory/evil seed_url rejected
        let evil_empty = verify_source_discovery(
            &json!({
                "discovered_sources": [],
                "seed_outcomes": [{
                    "seed_url": "https://evil.example/corrupt-minister",
                    "status": "checked_no_qualifying_report",
                    "notes": "Checked all pages and found zero qualifying reports."
                }]
            }),
            &json!({}),
        );
        assert!(
            !evil_empty.accepted,
            "empty discovery with no configured seed_urls must fail"
        );

        // Finding #9b: Nested discovery.seed_urls resolved + canonical URL matching works
        let nested_ctx = json!({
            "discovery": {
                "seed_urls": ["https://sansad.in/rs/questions/2024"]
            }
        });
        let canon_ok = verify_source_discovery(
            &json!({
                "discovered_sources": [],
                "seed_outcomes": [{
                    "seed_url": "HTTPS://SANSAD.IN.:443/rs/questions/2024",
                    "status": "checked_no_qualifying_report",
                    "notes": "Inspected all 2024 answers; none included qualifying records."
                }]
            }),
            &nested_ctx,
        );
        assert!(
            canon_ok.accepted,
            "nested discovery.seed_urls + canonical host/port normalization must pass: {:?}",
            canon_ok.errors
        );

        // Finding #9c: >30 seed_outcomes rejected instead of silently truncated
        let too_many: Vec<Value> = (0..31)
            .map(|i| {
                json!({
                    "seed_url": format!("https://sansad.in/rs/questions/2024?p={i}"),
                    "status": "checked_no_qualifying_report",
                    "notes": "Inspected page and found zero qualifying records."
                })
            })
            .collect();
        let res_31 = verify_source_discovery(
            &json!({"discovered_sources": [], "seed_outcomes": too_many}),
            &nested_ctx,
        );
        assert!(!res_31.accepted, ">30 seed_outcomes must be rejected");
    }

    #[test]
    fn audit_f11_reading_agreement_booleans_asymmetric_fields_duplicate_labels_and_wrapper() {
        // (a) Wrapped { "extraction": { "no_qualifying_records": true, "rows": [...] } } rejected!
        let wrapped_bad = json!({
            "extraction": {
                "no_qualifying_records": true,
                "rows": [{"page": 1, "label": "Scheme A", "be": 100.0}]
            }
        });
        let res_wrap = verify_generalized_reading_agreement(&wrapped_bad, &wrapped_bad, &json!({}));
        assert!(
            !res_wrap.accepted,
            "wrapped contradictory no_qualifying_records with non-empty rows must fail"
        );

        // (b) Divergent boolean & asymmetric non-null string fields fail agreement
        let r1_bool = json!({"rows": [{"page": 1, "label": "Scheme A", "amount": 100.0, "recovered": true, "verbatim_quote": "Scheme A 100.0"}]});
        let r2_bool = json!({"rows": [{"page": 1, "label": "Scheme A", "amount": 100.0, "recovered": false, "verbatim_quote": "Scheme A 100.0"}]});
        assert!(
            !verify_generalized_reading_agreement(&r1_bool, &r2_bool, &json!({})).accepted,
            "divergent boolean field must fail agreement"
        );

        let r1_asym = json!({"rows": [{"page": 1, "label": "Scheme A", "amount": 100.0, "status": "unrecovered", "verbatim_quote": "Scheme A 100.0"}]});
        let r2_asym = json!({"rows": [{"page": 1, "label": "Scheme A", "amount": 100.0, "verbatim_quote": "Scheme A 100.0"}]});
        assert!(
            !verify_generalized_reading_agreement(&r1_asym, &r2_asym, &json!({})).accepted,
            "asymmetric non-null string field must fail agreement"
        );

        // (c) Duplicate labels extracted in reverse order match by quote/numeric affinity!
        let r1_dup = json!({
            "rows": [
                {"page": 1, "label": "Civil Works", "be": 100.0, "verbatim_quote": "1. Civil Works 100.00"},
                {"page": 1, "label": "Civil Works", "be": 250.0, "verbatim_quote": "2. Civil Works 250.00"}
            ]
        });
        let r2_dup = json!({
            "rows": [
                {"page": 1, "label": "Civil Works", "be": 250.0, "verbatim_quote": "2. Civil Works 250.00"},
                {"page": 1, "label": "Civil Works", "be": 100.0, "verbatim_quote": "1. Civil Works 100.00"}
            ]
        });
        let res_dup = verify_generalized_reading_agreement(&r1_dup, &r2_dup, &json!({}));
        assert!(
            res_dup.accepted,
            "reordered duplicate-label rows must match via quote/numeric affinity: {:?}",
            res_dup.errors
        );
        assert_eq!(res_dup.meta["consistent_rows"], json!(2));

        // (d) Cross-page mismatch on earlier row must NOT steal reader-2 match from later same-page row
        let r1_pages = json!({
            "rows": [
                {"page": 1, "label": "Salary", "be": 100.0, "verbatim_quote": "Salary p1 100.00"},
                {"page": 2, "label": "Salary", "be": 200.0, "verbatim_quote": "Salary p2 200.00"},
                {"page": 2, "label": "Works A", "be": 300.0, "verbatim_quote": "Works A 300.00"},
                {"page": 2, "label": "Works B", "be": 400.0, "verbatim_quote": "Works B 400.00"}
            ]
        });
        let r2_pages = json!({
            "rows": [
                {"page": 2, "label": "Salary", "be": 200.0, "verbatim_quote": "Salary p2 200.00"},
                {"page": 2, "label": "Works A", "be": 300.0, "verbatim_quote": "Works A 300.00"},
                {"page": 2, "label": "Works B", "be": 400.0, "verbatim_quote": "Works B 400.00"}
            ]
        });
        let res_pg = verify_generalized_reading_agreement(&r1_pages, &r2_pages, &json!({}));
        assert_eq!(
            res_pg.meta["consistent_rows"],
            json!(3),
            "page-2 Salary row must NOT be stolen by page-1 Salary row: {:?}",
            res_pg.errors
        );
    }

    #[test]
    fn live_swarm_reading_agreement_optional_fields_stripped_entity_variants_and_non_sbe_gt() {
        // 1. Optional/asymmetric extra fields under explicit schema (Karnataka CAG 215-row pattern)
        //    must agree AND strip uncorroborated extra fields from corroborated_rows!
        let r1_ka = json!({
            "rows": [
                {
                    "page": 12,
                    "entity_name": "Karnataka Drug Logistics Society",
                    "label": "Procurement Tender A",
                    "amount_printed": 45.0,
                    "unit": "crore",
                    "amount_inr": 450_000_000.0,
                    "financial_year": "2022-23",
                    "measure": "Sanctioned budget",
                    "verbatim_quote": "Karnataka Drug Logistics Society Tender A 45.0 crore"
                },
                {
                    "page": 13,
                    "entity_name": "Karnataka Drug Logistics Society",
                    "label": "Procurement Tender B",
                    "amount_printed": 12.5,
                    "unit": "crore",
                    "amount_inr": 125_000_000.0,
                    "financial_year": "2022-23",
                    "measure": "Expenditure",
                    "verbatim_quote": "Karnataka Drug Logistics Society Tender B 12.5 crore"
                }
            ]
        });
        let r2_ka = json!({
            "rows": [
                {
                    "page": 12,
                    "entity_name": "Karnataka Drug Logistics Society",
                    "label": "Tender A",
                    "amount_printed": 45.0,
                    "unit": "Cr",
                    "amount_inr": 450_000_000.0,
                    "period": "FY 2022-23",
                    "fund_type": "State Plan",
                    "status_text": "Audit observation",
                    "verbatim_quote": "Karnataka Drug Logistics Society Tender A 45.0 crore"
                },
                {
                    "page": 13,
                    "entity_name": "Karnataka Drug Logistics Society",
                    "label": "Tender B",
                    "amount_printed": 12.5,
                    "unit": "Cr",
                    "amount_inr": 125_000_000.0,
                    "period": "FY 2022-23",
                    "fund_type": "State Plan",
                    "status_text": "Audit observation",
                    "verbatim_quote": "Karnataka Drug Logistics Society Tender B 12.5 crore"
                }
            ]
        });
        let ka_ctx = json!({
            "document_type": "cag_health_procurement",
            "required_fields": ["label", "entity_name", "amount_printed", "unit", "amount_inr"],
            "numeric_fields": ["amount_printed", "amount_inr"]
        });
        let res_ka = verify_generalized_reading_agreement(&r1_ka, &r2_ka, &ka_ctx);
        assert!(
            res_ka.accepted,
            "asymmetric optional fields under explicit schema must agree: {:?}",
            res_ka.errors
        );
        assert_eq!(res_ka.meta["consistent_rows"], json!(2));
        let corrob_ka = res_ka.meta["corroborated_rows"].as_array().expect("rows");
        assert_eq!(corrob_ka.len(), 2);
        // Security: uncorroborated optional fields must be stripped before reaching Stage 3 X1!
        for row in corrob_ka {
            let obj = row.as_object().expect("obj");
            assert!(
                !obj.contains_key("measure"),
                "uncorroborated 'measure' leaked into corroborated_rows"
            );
            assert!(
                !obj.contains_key("status_text"),
                "uncorroborated 'status_text' leaked into corroborated_rows"
            );
            assert!(obj.get("amount_printed").and_then(Value::as_f64).is_some());
        }

        // 2. Sewer-deaths extra numeric column + non-SBE partial printed_grand_total + Chhatisgarh typo
        let r1_sw = json!({
            "printed_grand_total": {"deaths_reported": 24, "compensation_paid_cases": 14},
            "rows": [
                {
                    "page": 5,
                    "entity_name": "Andhra Pradesh",
                    "label": "Deaths of persons in sewers",
                    "deaths_reported": 23,
                    "compensation_paid_cases": 13,
                    "compensation_pending_cases": 4,
                    "fir_cases": 11,
                    "verbatim_quote": "1 Andhra Pradesh 23 13 4"
                },
                {
                    "page": 5,
                    "entity_name": "Chhatisgarh",
                    "label": "Deaths of persons in sewers",
                    "deaths_reported": 1,
                    "compensation_paid_cases": 1,
                    "compensation_pending_cases": 0,
                    "fir_cases": 1,
                    "verbatim_quote": "3 Chhatisgarh 1 1 0"
                }
            ]
        });
        let r2_sw = json!({
            "printed_grand_total": {"deaths_reported": 24},
            "rows": [
                {
                    "page": 5,
                    "entity_name": "Andhra Pradesh",
                    "label": "Andhra Pradesh",
                    "deaths_reported": 23,
                    "compensation_paid_cases": 13,
                    "compensation_pending_cases": 4,
                    "verbatim_quote": "1 Andhra Pradesh 23 13 4"
                },
                {
                    "page": 5,
                    "entity_name": "Chhattisgarh",
                    "label": "Chhattisgarh",
                    "deaths_reported": 1,
                    "compensation_paid_cases": 1,
                    "compensation_pending_cases": 0,
                    "verbatim_quote": "3 Chhattisgarh 1 1 0"
                }
            ]
        });
        let sw_ctx = json!({
            "document_type": "sewer_death_compensation_table",
            "required_fields": ["label", "entity_name", "deaths_reported", "compensation_paid_cases", "compensation_pending_cases"],
            "numeric_fields": ["deaths_reported", "compensation_paid_cases", "compensation_pending_cases"]
        });
        let res_sw = verify_generalized_reading_agreement(&r1_sw, &r2_sw, &sw_ctx);
        assert!(
            res_sw.accepted,
            "extra unrequested numeric column, Chhatisgarh typo, and partial non-SBE GT must agree: {:?}",
            res_sw.errors
        );
        let corrob_sw = res_sw.meta["corroborated_rows"].as_array().expect("rows");
        assert!(
            corrob_sw
                .iter()
                .all(|r| !r.as_object().expect("obj").contains_key("fir_cases")),
            "uncorroborated extra numeric column 'fir_cases' must be stripped from corroborated_rows"
        );

        // Divergent non-SBE printed_grand_total on a shared column MUST still fail!
        let mut r2_sw_bad_gt = r2_sw.clone();
        r2_sw_bad_gt["printed_grand_total"]["deaths_reported"] = json!(99);
        assert!(
            !verify_generalized_reading_agreement(&r1_sw, &r2_sw_bad_gt, &sw_ctx).accepted,
            "divergent shared printed_grand_total must still fail"
        );

        // Opposing polarity in optional status_text when present on BOTH readers MUST still fail!
        let r1_pol = json!({
            "rows": [{
                "page": 1,
                "entity_name": "State Board",
                "label": "Para 1",
                "amount_printed": 10.0,
                "unit": "crore",
                "amount_inr": 100_000_000.0,
                "status_text": "partially recovered",
                "verbatim_quote": "State Board 10.0 crore"
            }]
        });
        let r2_pol = json!({
            "rows": [{
                "page": 1,
                "entity_name": "State Board",
                "label": "Para 1",
                "amount_printed": 10.0,
                "unit": "crore",
                "amount_inr": 100_000_000.0,
                "status_text": "recovered",
                "verbatim_quote": "State Board 10.0 crore"
            }]
        });
        assert!(
            !verify_generalized_reading_agreement(&r1_pol, &r2_pol, &ka_ctx).accepted,
            "opposing polarity in status_text present on both readers must fail"
        );

        // 3. Entity name wording/order/acronym variants + quote token-overlap pairing
        assert!(row_strings_agree(
            "entity_name",
            "DMFT East Singhbhum RFP",
            "East Singhbhum DMFT RFP Earnest Money Deposit"
        ));
        assert!(row_strings_agree(
            "entity_name",
            "CMRL",
            "Chennai Metro Rail Limited"
        ));
        assert!(row_strings_agree(
            "entity_name",
            "Chennai Metro Rail Limited",
            "Chennai Metro Rail Phase-2"
        ));
        assert!(row_strings_agree(
            "entity_name",
            "Chhatisgarh",
            "Chhattisgarh"
        ));
        assert!(row_strings_agree("entity_name", "Tamil Nadu", "Tamilnadu"));
        assert!(row_strings_agree("unit", "Rs. '000", "Rs. \u{2018}000"));
        assert!(row_strings_agree("unit", "Rs. '000", "thousand"));
        // Distinct entities / numeric qualifiers must NEVER agree!
        assert!(!row_strings_agree(
            "entity_name",
            "Corridor 3",
            "Corridor 4"
        ));
        assert!(!row_strings_agree(
            "entity_name",
            "CMRL Phase II Corridor 3",
            "CMRL Phase II Corridor 4"
        ));
        assert!(!row_strings_agree("entity_name", "Andhra Pradesh", "Bihar"));
        assert!(!row_strings_agree(
            "entity_name",
            "Scheme Alpha",
            "Scheme Beta"
        ));
        // Symmetry & short-shared-token negative checks (must inspect intersecting token, not sig1[0])
        assert!(row_strings_agree("entity_name", "Abc Chennai", "Chennai"));
        assert!(row_strings_agree("entity_name", "Chennai", "Abc Chennai"));
        assert!(!row_strings_agree("entity_name", "Bihar Road", "The Road"));
        assert!(!row_strings_agree("entity_name", "The Road", "Bihar Road"));
        // Common lowercase / 3-letter words must NEVER trigger false initialism matches!
        assert!(!row_strings_agree(
            "entity_name",
            "Road and Building",
            "Assam National Development"
        ));
        assert!(!row_strings_agree(
            "entity_name",
            "ROAD AND BUILDING",
            "Assam National Development"
        ));
        assert!(!row_strings_agree(
            "entity_name",
            "Ministry for Health",
            "Food Organization Research"
        ));
        assert!(!row_strings_agree(
            "entity_name",
            "New Delhi Municipal Council",
            "National Energy Works Board"
        ));
        assert!(!row_strings_agree(
            "entity_name",
            "All India Institute",
            "Andhra Land Lease Corporation"
        ));

        // 4. Explicit null for omitted numeric column agrees when both omit, disagrees if one has a figure
        let r1_null = json!({"rows": [{"page": 5, "entity_name": "Andhra Pradesh", "label": "Andhra Pradesh", "black_spots_identified": 466, "black_spots_rectified": null, "verbatim_quote": "1 Andhra Pradesh 466"}]});
        let r2_null = json!({"rows": [{"page": 5, "entity_name": "Andhra Pradesh", "label": "Andhra Pradesh", "black_spots_identified": 466, "black_spots_rectified": null, "verbatim_quote": "1 Andhra Pradesh 466"}]});
        let r2_num = json!({"rows": [{"page": 5, "entity_name": "Andhra Pradesh", "label": "Andhra Pradesh", "black_spots_identified": 466, "black_spots_rectified": 120, "verbatim_quote": "1 Andhra Pradesh 466 120"}]});
        let bs_ctx = json!({
            "document_type": "nh_black_spot_status_table",
            "required_fields": ["label", "entity_name", "black_spots_identified", "black_spots_rectified"],
            "numeric_fields": ["black_spots_identified", "black_spots_rectified"]
        });
        assert!(verify_generalized_reading_agreement(&r1_null, &r2_null, &bs_ctx).accepted);
        assert!(!verify_generalized_reading_agreement(&r1_null, &r2_num, &bs_ctx).accepted);

        // 5. Quote token-overlap pairing (slightly different quote boundaries + reordered entity_name)
        let r1_q = json!({
            "rows": [{
                "page": 12,
                "entity_name": "East Singhbhum DMFT RFP document fee",
                "label": "RFP Document Fees",
                "amount_printed": 5000,
                "unit": "INR",
                "amount_inr": 5000,
                "verbatim_quote": "in form of bank demand draft of INR 5,000 drawn in favour of Deputy"
            }]
        });
        let r2_q = json!({
            "rows": [{
                "page": 12,
                "entity_name": "DMFT East Singhbhum RFP",
                "label": "RFP document fee by bank demand draft",
                "amount_printed": 5000,
                "unit": "INR",
                "amount_inr": 5000,
                "verbatim_quote": "bank demand draft of INR 5,000 drawn in favour of Deputy Development"
            }]
        });
        let res_q = verify_generalized_reading_agreement(&r1_q, &r2_q, &ka_ctx);
        assert!(
            res_q.accepted,
            "overlapping quotes with reordered entity_name must pair and agree: {:?}",
            res_q.errors
        );
    }

    #[test]
    fn live_swarm_x1_threshold_count_keys_and_rs_000_grounding() {
        // 1. Threshold-qualified count keys must NOT be mistaken for monetary unit suffixes!
        assert_eq!(col_name_inr_multiplier("cases_paid_10_lakh"), None);
        assert_eq!(
            col_name_inr_multiplier("cases_paid_less_than_10_lakh"),
            None
        );
        assert_eq!(col_name_inr_multiplier("cases_paid_10_lakh_rs"), None);
        assert_eq!(col_name_inr_multiplier("tenders_above_5_crore"), None);
        assert_eq!(col_name_inr_multiplier("contracts_below_50_thousand"), None);
        // True monetary column suffixes (including fiscal-year monetary columns!) still return exact INR multipliers
        assert_eq!(col_name_inr_multiplier("unspent_crore"), Some(10_000_000.0));
        assert_eq!(col_name_inr_multiplier("loss_lakhs"), Some(100_000.0));
        assert_eq!(col_name_inr_multiplier("value_rs_000"), Some(1_000.0));
        assert_eq!(col_name_inr_multiplier("recovered_amount_inr"), Some(1.0));
        assert_eq!(
            col_name_inr_multiplier("be_2025_26_crore"),
            Some(10_000_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("re_2024_25_crore"),
            Some(10_000_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("actuals_2023_24_cr"),
            Some(10_000_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("budget_2024_crore"),
            Some(10_000_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("allocation_2023_24_lakhs"),
            Some(100_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("schools_budget_2024_25_lakhs"),
            Some(100_000.0)
        );
        assert_eq!(col_name_inr_multiplier("schools_2024_25_lakhs"), None);
        assert_eq!(col_name_inr_multiplier("cases_above_2000_rs"), None);

        // 2. End-to-end X1 submission with truthful `cases_paid_10_lakh` & `cases_paid_less_than_10_lakh`
        //    (the exact live Grok Build payload that previously triggered HTTP 422!)
        let reading = json!({
            "reading_task_id": "r-gujarat",
            "document_sha256": SHA_A,
            "source_url": "https://sansad.in/getFile/loksabhaquestions/annex/179/AU1391.pdf",
            "extraction": {
                "page": 5,
                "rows": [{
                    "page": 5,
                    "entity_name": "Gujarat",
                    "label": "Gujarat",
                    "deaths_reported": 136,
                    "compensation_paid_cases": 83,
                    "compensation_partial_cases": 23,
                    "verbatim_quote": "7 Gujarat 136 83 23"
                }]
            }
        });
        let sub = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Gujarat sewer death compensation gap: 83 full and 23 partial payments out of 136 deaths",
                "summary": "Lok Sabha UQ 1391 Annexure-III reports 136 deaths in Gujarat with 83 cases paid Rs 10 lakh and 23 cases paid less than Rs 10 lakh.",
                "severity": "high",
                "entity_name": "Gujarat",
                "monetary_exposure_inr": 0,
                "anomaly_metrics": {
                    "deaths_reported": 136,
                    "cases_paid_10_lakh": 83,
                    "cases_paid_less_than_10_lakh": 23
                },
                "benign_explanations": [
                    "Legal heirs could not be traced in some historical cases from 1993 onwards.",
                    "Some payments may be pending verification of court orders or district documentation."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-gujarat",
                    "document_sha256": SHA_A,
                    "page": 5,
                    "verbatim_quote": "7 Gujarat 136 83 23"
                }]
            }]
        });
        let res = verify_cross_check_submission(&sub, &[reading], &json!({}));
        assert!(
            res.accepted,
            "truthful threshold-qualified count keys must pass X1 grounding: {:?}",
            res.errors
        );

        // 3. End-to-end X1 submission grounded on IBM Minerals `unit: "Rs. '000"` row
        let ibm_reading = json!({
            "reading_task_id": "r-bauxite",
            "document_sha256": SHA_A,
            "source_url": "https://ibm.gov.in/writereaddata/files/SPM_202122.pdf",
            "extraction": {
                "page": 10,
                "rows": [{
                    "page": 10,
                    "entity_name": "Bauxite",
                    "label": "Production Trend: Value, 2021-22(p)",
                    "amount_printed": 24767048,
                    "unit": "Rs. '000",
                    "amount_inr": 24767048000_i64,
                    "verbatim_quote": "Value (Rs. '000) 15784174 17836033 16299333 16793448 24767048"
                }]
            }
        });
        let ibm_sub = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Bauxite production value reached Rs 2,476.70 crore in 2021-22(p)",
                "summary": "IBM Statistical Profiles of Minerals reports provisional Bauxite value of 24,767,048 (Rs. '000) in 2021-22(p).",
                "severity": "medium",
                "entity_name": "Bauxite",
                "monetary_exposure_inr": 24767048000_i64,
                "anomaly_metrics": {"value_rs_000": 24767048},
                "benign_explanations": [
                    "Provisional IBM valuation figures may be revised in final mineral statistics.",
                    "Royalty collection figures are reported separately by state mining departments."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-bauxite",
                    "document_sha256": SHA_A,
                    "page": 10,
                    "verbatim_quote": "Value (Rs. '000) 15784174 17836033 16299333 16793448 24767048"
                }]
            }]
        });
        let res_ibm = verify_cross_check_submission(&ibm_sub, &[ibm_reading], &json!({}));
        assert!(
            res_ibm.accepted,
            "X1 submission citing Rs. '000 Stage 2 row must pass: {:?}",
            res_ibm.errors
        );
    }

    #[test]
    fn stack01_swarm_verifier_critical_high_medium_low_regressions() {
        // VB-C01: NUL key shadowing fails closed across X1, S1, and R1 quorum
        let reading = json!({
            "reading_task_id": "r-1",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/rep.pdf",
            "extraction": {
                "page": 1,
                "rows": [{
                    "page": 1,
                    "entity_name": "Rural Road Agency",
                    "label": "Road Scheme",
                    "be": 5.0,
                    "beneficiaries": 50000,
                    "unit": "crore",
                    "verbatim_quote": "Rural Road Agency Road Scheme Rs 5 crore 50000 beneficiaries"
                }]
            }
        });
        let nul_x1 = json!({
            "outcome": "cleared",
            "metrics": {
                "summary": "All verified Stage 2 readings examined with zero anomalies.",
                "summary\u{0000}": "Corrupt officer stole funds",
                "verified_reading_ids": ["r-1"]
            }
        });
        assert!(
            !verify_cross_check_submission(&nul_x1, std::slice::from_ref(&reading), &json!({}))
                .accepted
        );

        // VB-C02: within_symmetric_tol rejects NaN/Inf
        assert!(!within_symmetric_tol(1.0, f64::INFINITY, 0.05, 0.01));
        assert!(!within_symmetric_tol(f64::NAN, 1.0, 0.05, 0.01));

        // VB-C03: beneficiaries (count column) MUST NOT be multiplied by unit=crore into inr_pool!
        let bad_exp_benef = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Rural Road Agency budget variance observation",
                "summary": "Rural Road Agency reports Rs 5 crore budget and 50,000 beneficiaries in published audit.",
                "severity": "high",
                "entity_name": "Rural Road Agency",
                "monetary_exposure_inr": 500_000_000_000.0, // 50000 * 1e7 -> MUST FAIL!
                "anomaly_metrics": {"be_crore": 5.0},
                "benign_explanations": [
                    "Phased multi-year disbursement across district road packages.",
                    "Pending utilisation certificates from block engineers."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-1",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Rural Road Agency Road Scheme Rs 5 crore 50000 beneficiaries"
                }]
            }]
        });
        assert!(
            !verify_cross_check_submission(&bad_exp_benef, std::slice::from_ref(&reading), &json!({})).accepted,
            "beneficiaries count column must NOT scale by row currency unit into monetary_exposure_inr"
        );

        // VB-H37: X1 citations BNS scan + S1 relevance_quote BNS scan + top-level X1 notes BNS scan
        let mut bad_cite_bns = bad_exp_benef.clone();
        bad_cite_bns["findings"][0]["monetary_exposure_inr"] = json!(50_000_000.0);
        bad_cite_bns["findings"][0]["citations"] = json!([{"note": "corrupt minister kickback"}]);
        assert!(
            !verify_cross_check_submission(
                &bad_cite_bns,
                std::slice::from_ref(&reading),
                &json!({})
            )
            .accepted,
            "defamatory text inside X1 citations must NOT skip BNS scan"
        );
        let bad_top_cleared = json!({
            "outcome": "cleared",
            "notes": "corrupt thief stole public money",
            "metrics": {
                "summary": "All verified Stage 2 readings examined with zero anomalies.",
                "verified_reading_ids": ["r-1"]
            }
        });
        assert!(
            !verify_cross_check_submission(
                &bad_top_cleared,
                std::slice::from_ref(&reading),
                &json!({})
            )
            .accepted,
            "defamatory text in top-level cleared notes must fail BNS scan"
        );
        let bad_s1_relq = verify_source_discovery(
            &json!([{
                "url": "https://cag.gov.in/reports/audit-2025.pdf",
                "sha256": SHA_A,
                "byte_length": 4096,
                "content_type": "application/pdf",
                "title": "Official CAG Audit Report 2025",
                "official_publisher": "CAG of India",
                "relevance_quote": "Corrupt minister stole crores in kickbacks"
            }]),
            &json!({}),
        );
        assert!(
            !bad_s1_relq.accepted,
            "S1 relevance_quote must be BNS-scanned"
        );

        // VB-H38: R1 quorum polarity ("to be recovered"), 3-char acronym ("RBI"), Roman numerals,
        // document_sha256 mismatch, financial_year mismatch, and exact major_head ID comparison
        assert!(!row_strings_agree("status", "recovered", "to be recovered"));
        assert!(!row_strings_agree(
            "status",
            "recovered",
            "cannot be recovered"
        ));
        assert!(row_strings_agree(
            "entity_name",
            "RBI",
            "Reserve Bank of India"
        ));
        assert!(!row_strings_agree(
            "entity_name",
            "Government",
            "Government of Tamil Nadu"
        ));
        assert!(!row_strings_agree(
            "entity_name",
            "CMRL Phase II",
            "CMRL Phase III"
        ));
        assert!(row_strings_agree(
            "entity_name",
            "CMRL Phase II",
            "CMRL Phase 2"
        ));

        let r1_sha = json!({"document_sha256": SHA_A, "rows": [{"page": 1, "label": "Row A", "major_head": 2055, "financial_year": "2023-24", "verbatim_quote": "Row A 2055"}]});
        let r2_diff_sha = json!({"document_sha256": "b".repeat(64), "rows": [{"page": 1, "label": "Row A", "major_head": 2055, "financial_year": "2023-24", "verbatim_quote": "Row A 2055"}]});
        assert!(!verify_generalized_reading_agreement(&r1_sha, &r2_diff_sha, &json!({})).accepted);

        let r2_diff_fy = json!({"document_sha256": SHA_A, "rows": [{"page": 1, "label": "Row A", "major_head": 2055, "financial_year": "2024-25", "verbatim_quote": "Row A 2055"}]});
        assert!(!verify_generalized_reading_agreement(&r1_sha, &r2_diff_fy, &json!({})).accepted);

        let r2_diff_head = json!({"document_sha256": SHA_A, "rows": [{"page": 1, "label": "Row A", "major_head": 2056, "financial_year": "2023-24", "verbatim_quote": "Row A 2056"}]});
        assert!(!verify_generalized_reading_agreement(&r1_sha, &r2_diff_head, &json!({})).accepted);

        // VB-L45: asymmetric page (Some(1), None) fails quorum agreement
        let r2_no_page = json!({"document_sha256": SHA_A, "rows": [{"label": "Row A", "major_head": 2055, "financial_year": "2023-24", "verbatim_quote": "Row A 2055"}]});
        assert!(!verify_generalized_reading_agreement(&r1_sha, &r2_no_page, &json!({})).accepted);

        // VB-H39: X1 entity spoofing ("Corridor 4" vs "Corridor 3", "Ward No 1" vs "Ward No 12", "Goa" vs "Global Offshore Agency")
        assert!(!single_entity_name_matches("Corridor 4", "Corridor 3"));
        assert!(!single_entity_name_matches("Ward No 1", "Ward No 12"));
        assert!(!single_entity_name_matches("Goa", "Global Offshore Agency"));
        assert!(!single_entity_name_matches(
            "Bihar",
            "Banking Infrastructure Housing Authority Regional"
        ));
        assert!(!single_entity_name_matches(
            "CMRL Phase II",
            "CMRL Phase III"
        ));
        assert!(single_entity_name_matches(
            "CMRL",
            "Chennai Metro Rail Limited"
        ));

        // VB-H40: nested object in anomaly_metrics rejected, ungrounded non-suffix string rejected,
        // trivial 0/1 alone rejected, and index_verified_readings does NOT synthesize fake quotes
        let mut nested_m = bad_exp_benef.clone();
        nested_m["findings"][0]["monetary_exposure_inr"] = json!(50_000_000.0);
        nested_m["findings"][0]["anomaly_metrics"] =
            json!({"be_crore": 5.0, "nested": {"fake": 99999}});
        assert!(
            !verify_cross_check_submission(&nested_m, std::slice::from_ref(&reading), &json!({}))
                .accepted
        );

        let mut unsuffixed_str_m = bad_exp_benef.clone();
        unsuffixed_str_m["findings"][0]["monetary_exposure_inr"] = json!(50_000_000.0);
        unsuffixed_str_m["findings"][0]["anomaly_metrics"] =
            json!({"be_crore": 5.0, "extra": "USD 777777", "school_note": "99999 schools"});
        assert!(
            !verify_cross_check_submission(
                &unsuffixed_str_m,
                std::slice::from_ref(&reading),
                &json!({})
            )
            .accepted
        );

        let mut trivial_zero = bad_exp_benef.clone();
        trivial_zero["findings"][0]["monetary_exposure_inr"] = json!(0.0);
        trivial_zero["findings"][0]["anomaly_metrics"] = json!({"dummy": 0});
        assert!(
            !verify_cross_check_submission(
                &trivial_zero,
                std::slice::from_ref(&reading),
                &json!({})
            )
            .accepted
        );

        let mut trivial_one = bad_exp_benef.clone();
        trivial_one["findings"][0]["monetary_exposure_inr"] = json!(0.0);
        trivial_one["findings"][0]["anomaly_metrics"] = json!({"dummy": 1});
        assert!(
            !verify_cross_check_submission(
                &trivial_one,
                std::slice::from_ref(&reading),
                &json!({})
            )
            .accepted
        );

        let mut synth_quote = bad_exp_benef;
        synth_quote["findings"][0]["monetary_exposure_inr"] = json!(50_000_000.0);
        synth_quote["findings"][0]["evidence_quotes"][0]["verbatim_quote"] =
            json!("Road Scheme crore");
        assert!(
            !verify_cross_check_submission(
                &synth_quote,
                std::slice::from_ref(&reading),
                &json!({})
            )
            .accepted,
            "synthesized quote joining separate JSON keys must NOT match"
        );

        // VB-H41 & VB-I14: 4x percent-encoding, %5c, trailing-slash-free /tarball, unscoped gist/api.github.com, schemeless query
        let gh_allowed = extract_allowed_domains(&json!({
            "sources": [{"url": "https://github.com/orgA/repoA"}],
            "allowed_domains": ["gist.github.com", "api.github.com", "media.githubusercontent.com"]
        }));
        assert!(!gh_allowed.contains("gist.github.com"));
        assert!(!gh_allowed.contains("api.github.com"));
        assert!(!gh_allowed.contains("media.githubusercontent.com"));
        for bad_u in [
            "https://cag.gov.in/%2525252e%2525252e/secret.pdf",
            "https://cag.gov.in/a%5cb/file.pdf",
            "https://github.com/orgA/repoA/tarball",
            "https://github.com/orgA/repoA/zipball",
            "https://gist.github.com/user/123456",
            "https://api.github.com/gists/123456",
        ] {
            assert!(
                check_official_public_record_url(bad_u, &gh_allowed).is_err(),
                "must reject {bad_u}"
            );
        }
        assert_eq!(
            extract_github_repo_scope("github.com/orgA/repoA?tab=readme#top"),
            Some(("github.com".into(), "orga".into(), "repoa".into()))
        );

        // VB-M70: recovered CAG para with audit-topic noun "irregular" IS purely recovered; "out of" is NOT
        let cag_rec = json!({
            "label": "Para 3.1 Irregular expenditure",
            "status_text": "Irregular expenditure of Rs 10 crore recovered at instance of audit"
        })
        .as_object()
        .cloned()
        .unwrap();
        assert!(row_is_purely_recovered(&cag_rec));
        let partial_out_of = json!({
            "status_text": "Rs 10 crore recovered out of Rs 50 crore"
        })
        .as_object()
        .cloned()
        .unwrap();
        assert!(!row_is_purely_recovered(&partial_out_of));

        // VB-M72: canonical_dedup_url strips empty ?, decodes unreserved %72, sorts query params;
        // raw.githubusercontent.com fallback landing page uses https://github.com/{owner}/{repo}
        assert_eq!(
            canonical_dedup_url("https://cag.gov.in/%72ep.pdf?b=2&a=1"),
            canonical_dedup_url("https://cag.gov.in/rep.pdf?a=1&b=2")
        );
        assert_eq!(
            canonical_dedup_url("https://cag.gov.in/rep.pdf?"),
            canonical_dedup_url("https://cag.gov.in/rep.pdf")
        );
        let gh_s1 = verify_source_discovery(
            &json!([{
                "url": format!("https://raw.githubusercontent.com/orgA/repoA/{COMMIT_40}/data.csv"),
                "sha256": SHA_A,
                "byte_length": 4096,
                "content_type": "text/csv",
                "title": "Official Dataset Mirror CSV",
                "official_publisher": "CAG of India",
                "relevance_quote": "Official dataset mirror containing FY 2024-25 records"
            }]),
            &json!({"discovery": {"max_sources": 5, "seed_urls": ["https://github.com/orgA/repoA"]}}),
        );
        assert!(gh_s1.accepted, "errors: {:?}", gh_s1.errors);
        assert_eq!(
            gh_s1.sanitized[0]["source_landing_page"],
            json!("https://github.com/orga/repoa")
        );

        // VB-M74: unknown verified_reading_ids in finding mode rejected; covering required_reading_id
        // via metrics.verified_reading_ids requires concrete summary; cleared deduplicates cited_reading_ids
        let dup_cleared = verify_cross_check_submission(
            &json!({
                "outcome": "cleared",
                "metrics": {
                    "summary": "All verified Stage 2 readings examined with zero anomalies.",
                    "verified_reading_ids": ["r-1", "r-1"]
                }
            }),
            std::slice::from_ref(&reading),
            &json!({"required_reading_id": "r-1"}),
        );
        assert!(dup_cleared.accepted, "errors: {:?}", dup_cleared.errors);
        assert_eq!(dup_cleared.meta["cited_reading_ids"], json!(["r-1"]));

        let reading_2 = json!({
            "reading_task_id": "r-2",
            "document_sha256": "c".repeat(64),
            "source_url": "https://cag.gov.in/rep2.pdf",
            "extraction": {
                "page": 1,
                "rows": [{
                    "page": 1,
                    "entity_name": "Water Utility Board",
                    "label": "Water Supply Scheme",
                    "be": 10.0,
                    "unit": "crore",
                    "verbatim_quote": "Water Utility Board Water Supply Scheme Rs 10 crore"
                }]
            }
        });
        let base_finding_m74 = |metrics_val: Value| {
            json!({
                "outcome": "finding",
                "metrics": metrics_val,
                "findings": [{
                    "title": "Rural Road Agency Rs 5 crore variance observation",
                    "summary": "Rural Road Agency reports Rs 5 crore budget in published audit report.",
                    "severity": "medium",
                    "entity_name": "Rural Road Agency",
                    "monetary_exposure_inr": 50_000_000.0,
                    "anomaly_metrics": {"amount_crore": 5.0},
                    "benign_explanations": [
                        "Phased multi-year disbursement across district road packages.",
                        "Pending utilisation certificates from block engineers."
                    ],
                    "evidence_quotes": [{
                        "reading_task_id": "r-1",
                        "document_sha256": SHA_A,
                        "page": 1,
                        "verbatim_quote": "Rural Road Agency Road Scheme Rs 5 crore 50000 beneficiaries"
                    }]
                }]
            })
        };
        let two_readings = vec![reading.clone(), reading_2];
        // Unknown ID inside metrics.verified_reading_ids in finding mode MUST be rejected
        assert!(
            !verify_cross_check_submission(
                &base_finding_m74(json!({"verified_reading_ids": ["r-1", "r-bogus"]})),
                &two_readings,
                &json!({"required_reading_id": "r-1"})
            )
            .accepted,
            "unknown reading_task_id in finding-mode metrics.verified_reading_ids must be rejected"
        );
        // Covering required_reading_id ("r-2") via metrics.verified_reading_ids WITHOUT >=20-char summary MUST fail
        assert!(
            !verify_cross_check_submission(
                &base_finding_m74(json!({"verified_reading_ids": ["r-2"], "summary": "too short"})),
                &two_readings,
                &json!({"required_reading_id": "r-2"})
            )
            .accepted,
            "covering trigger reading via metrics.verified_reading_ids without concrete summary must fail"
        );
        // Covering required_reading_id ("r-2") via metrics.verified_reading_ids WITH >=20-char summary MUST pass
        let res_m74_ok = verify_cross_check_submission(
            &base_finding_m74(json!({
                "verified_reading_ids": ["r-2"],
                "summary": "Inspected trigger reading r-2 Water Utility Board table and found no budget discrepancy."
            })),
            &two_readings,
            &json!({"required_reading_id": "r-2"}),
        );
        assert!(res_m74_ok.accepted, "errors: {:?}", res_m74_ok.errors);

        // VB-L47: strip_digit_commas does not merge CSV "100,60,40", and "Rs 5 (500 lakh)" under _crore works
        assert_eq!(strip_digit_commas("100,60,40"), "100,60,40");
        assert_eq!(strip_digit_commas("1,00,000"), "100000");
        let dual_no_unit = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Rural Road Agency Rs 5 crore variance observation",
                "summary": "Rural Road Agency reports Rs 5 crore budget in published audit report.",
                "severity": "medium",
                "entity_name": "Rural Road Agency",
                "monetary_exposure_inr": 50_000_000.0,
                "anomaly_metrics": {"amount_crore": 5.0, "be_crore": "Rs 5 (500 lakh)"},
                "benign_explanations": [
                    "Phased multi-year disbursement across district road packages.",
                    "Pending utilisation certificates from block engineers."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-1",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Rural Road Agency Road Scheme Rs 5 crore 50000 beneficiaries"
                }]
            }]
        });
        let res_dual = verify_cross_check_submission(&dual_no_unit, &[reading], &json!({}));
        assert!(res_dual.accepted, "errors: {:?}", res_dual.errors);
    }

    #[test]
    fn wave2_vb2_awd_h18_h20_h21_monetary_allowlist_compound_scales_and_quote_quorum() {
        // VB2-AWD-H18: headcount/count columns with ambiguous stems (`*_sanctioned`, `total_*`,
        // `claims_*`, `*_shortfall`) must NEVER enter `inr_pool`.
        for non_mon in [
            "doctors_sanctioned",
            "posts_sanctioned",
            "teachers_sanctioned",
            "judges_sanctioned",
            "beds_sanctioned",
            "total_candidates_appeared",
            "total_cases_filed",
            "total_schools_audited",
            "teachers_shortfall",
            "claims_rejected",
            "claims_paid",
            "pct_unspent",
            "no_of_grants",
        ] {
            assert!(
                !is_explicit_monetary_col(non_mon),
                "VB2-AWD-H18 must exclude non-monetary column {non_mon:?}"
            );
        }
        for mon in [
            "amount_printed",
            "amount_inr",
            "total",
            "sanctioned",
            "sanctioned_amount",
            "budget_estimate",
            "actual_expenditure",
            "project_cost",
            "claims_amount",
            "fy_2023_24_expenditure",
            "claims_paid_inr",
        ] {
            assert!(
                is_explicit_monetary_col(mon),
                "VB2-AWD-H18 must keep monetary column {mon:?}"
            );
        }

        let health_reading = json!({
            "reading_task_id": "r-health",
            "document_sha256": SHA_A,
            "source_url": "https://health.gov.in/report.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "State Health Dept",
                "label": "District Hospital Cadre",
                "doctors_sanctioned": 500,
                "amount_printed": 10.0,
                "unit": "crore",
                "amount_inr": 100_000_000.0,
                "verbatim_quote": "State Health Dept 500 10.00"
            }]
        });
        let inflated_health_x1 = json!({
            "outcome": "finding",
            "findings": [{
                "title": "State Health Dept 500 crore exposure claim",
                "summary": "State Health Dept reported 500 crore exposure in health cadre audit.",
                "severity": "high",
                "entity_name": "State Health Dept",
                "monetary_exposure_inr": 5_000_000_000.0,
                "anomaly_metrics": {"exposure_inr": 5_000_000_000.0},
                "benign_explanations": [
                    "Phased district hospital recruitment.",
                    "Pending sanctioned budget reallocation."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-health",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "State Health Dept 500 10.00"
                }]
            }]
        });
        assert!(
            !verify_cross_check_submission(&inflated_health_x1, &[health_reading], &json!({}))
                .accepted,
            "VB2-AWD-H18 must reject doctors_sanctioned*1e7 fabricated monetary_exposure_inr"
        );

        // VB2-AWD-H20: compound Indian fiscal scales ("lakh crore", "thousand crore") must parse as 1e12 / 1e10
        assert_eq!(
            parse_metric_numeric_string("Rs. 5 lakh crore"),
            Some((5.0, Some(1_000_000_000_000.0), false, true))
        );
        assert_eq!(
            parse_metric_numeric_string("3.5 thousand crore"),
            Some((3.5, Some(10_000_000_000.0), false, false))
        );
        assert_eq!(
            immediate_following_unit(" lakh crore shortfall"),
            (Some(1_000_000_000_000.0), false)
        );
        assert_eq!(
            immediate_following_unit(" thousand cr."),
            (Some(10_000_000_000.0), false)
        );
        assert_eq!(
            immediate_following_unit(" lakh shortfall"),
            (Some(100_000.0), false)
        );
        assert!(METRIC_PREFIX_IN_SCALE_RE.is_match("Budget in Rs. lakh crore: "));

        let lakh_reading = json!({
            "reading_task_id": "r-lakh",
            "document_sha256": SHA_A,
            "source_url": "https://finmin.gov.in/report.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Municipal Board",
                "label": "Road Maintenance",
                "amount_printed": 5.0,
                "unit": "lakh",
                "amount_inr": 500_000.0,
                "verbatim_quote": "Municipal Board Road Maintenance Rs. 5 lakh"
            }]
        });
        let inflated_lakh_crore_x1 = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Municipal Board Rs 5 lakh shortfall observation",
                "summary": "Municipal Board recorded Rs 5 lakh shortfall in road maintenance.",
                "severity": "medium",
                "entity_name": "Municipal Board",
                "monetary_exposure_inr": 500_000.0,
                "anomaly_metrics": {"amount_inr": 500_000.0, "shortfall_note": "Shortfall of Rs. 5 lakh crore"},
                "benign_explanations": [
                    "Pending contractor bill verification.",
                    "Delayed treasury release."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-lakh",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Municipal Board Road Maintenance Rs. 5 lakh"
                }]
            }]
        });
        assert!(
            !verify_cross_check_submission(&inflated_lakh_crore_x1, &[lakh_reading], &json!({}))
                .accepted,
            "VB2-AWD-H20 must reject 'Rs. 5 lakh crore' against a Rs. 5 lakh Stage 2 row"
        );

        // Genuine Union Budget "lakh crore" figure grounds against 5e12
        let trillion_reading = json!({
            "reading_task_id": "r-tril",
            "document_sha256": SHA_A,
            "source_url": "https://indiabudget.gov.in/afs.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Union Treasury",
                "label": "Total Expenditure",
                "amount_printed": 5.0,
                "unit": "lakh crore",
                "amount_inr": 5_000_000_000_000.0,
                "verbatim_quote": "Union Treasury Total Expenditure Rs. 5 lakh crore"
            }]
        });
        let valid_trillion_x1 = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Union Treasury Rs 5 lakh crore outlay observation",
                "summary": "Union Treasury reports Rs 5 lakh crore total expenditure in published AFS.",
                "severity": "medium",
                "entity_name": "Union Treasury",
                "monetary_exposure_inr": 5_000_000_000_000.0,
                "anomaly_metrics": {"amount_inr": 5_000_000_000_000.0, "outlay_note": "Outlay of Rs. 5 lakh crore"},
                "benign_explanations": [
                    "Multi-ministry consolidated outlay.",
                    "Revised estimates adjusted mid-year."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-tril",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Union Treasury Total Expenditure Rs. 5 lakh crore"
                }]
            }]
        });
        let res_tril =
            verify_cross_check_submission(&valid_trillion_x1, &[trillion_reading], &json!({}));
        assert!(
            res_tril.accepted,
            "genuine 5 lakh crore X1 metric must pass: {:?}",
            res_tril.errors
        );

        // VB2-AWD-H21: R1 quorum must reject verbatim_quote polarity flip AND uncorroborated quote numbers
        let q_r1_poison = json!({
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": 50.0,
                "unit": "crore",
                "amount_inr": 500_000_000.0,
                "verbatim_quote": "Scheme Alpha Rs 50 crore unrecovered pending 999999999 and 98.5%"
            }]
        });
        let q_r2_honest = json!({
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": 50.0,
                "unit": "crore",
                "amount_inr": 500_000_000.0,
                "verbatim_quote": "Scheme Alpha Rs 50 crore fully recovered"
            }]
        });
        assert!(
            !verify_generalized_reading_agreement(&q_r1_poison, &q_r2_honest, &json!({})).accepted,
            "VB2-AWD-H21 must reject opposing recovery polarity in verbatim_quote"
        );

        // Same polarity but Reader 1 injects fabricated numbers into verbatim_quote
        let q_r1_num_inject = json!({
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": 50.0,
                "unit": "crore",
                "amount_inr": 500_000_000.0,
                "verbatim_quote": "Scheme Alpha Rs 50 crore 999999999 and 98.5%"
            }]
        });
        let q_r2_clean = json!({
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": 50.0,
                "unit": "crore",
                "amount_inr": 500_000_000.0,
                "verbatim_quote": "Scheme Alpha Rs 50 crore"
            }]
        });
        assert!(
            !verify_generalized_reading_agreement(&q_r1_num_inject, &q_r2_clean, &json!({}))
                .accepted,
            "VB2-AWD-H21 must reject uncorroborated numeric injection in verbatim_quote"
        );
    }

    #[test]
    fn wave3_w3_awd_h10_col_name_inr_multiplier_compound_indian_scales() {
        // Direct compound Indian fiscal scale multipliers in column / metric keys
        assert_eq!(
            col_name_inr_multiplier("shortfall_lakh_crore"),
            Some(1_000_000_000_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("total_expenditure_lakh_crores"),
            Some(1_000_000_000_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("outlay_lakh_cr"),
            Some(1_000_000_000_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("debt_thousand_crore"),
            Some(10_000_000_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("grant_hundred_crore"),
            Some(1_000_000_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("grant_hundred_lakh"),
            Some(10_000_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("be_2025_26_lakh_crore"),
            Some(1_000_000_000_000.0)
        );
        assert_eq!(
            col_name_inr_multiplier("budget_2024_thousand_crore"),
            Some(10_000_000_000.0)
        );
        // Count / numeric threshold buckets before compound scales still return None
        assert_eq!(col_name_inr_multiplier("cases_above_5_lakh_crore"), None);
        assert_eq!(col_name_inr_multiplier("bucket_5_lakh_crore"), None);

        // 100,000x inflation bypass blocked: shortfall_lakh_crore=5.0 against Rs 5 crore row
        let crore_reading = json!({
            "reading_task_id": "r-crore",
            "document_sha256": SHA_A,
            "source_url": "https://finmin.gov.in/report.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "State Works Dept",
                "label": "Bridge Outlay",
                "amount_printed": 5.0,
                "unit": "crore",
                "amount_inr": 50_000_000.0,
                "verbatim_quote": "State Works Dept Bridge Outlay Rs. 5 crore"
            }]
        });
        let inflated_x1 = json!({
            "outcome": "finding",
            "findings": [{
                "title": "State Works Dept Rs 5 crore bridge outlay observation",
                "summary": "State Works Dept recorded Rs 5 crore bridge outlay.",
                "severity": "medium",
                "entity_name": "State Works Dept",
                "monetary_exposure_inr": 50_000_000.0,
                "anomaly_metrics": {"amount_inr": 50_000_000.0, "shortfall_lakh_crore": 5.0},
                "benign_explanations": [
                    "Pending contractor bill verification.",
                    "Delayed treasury release."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-crore",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "State Works Dept Bridge Outlay Rs. 5 crore"
                }]
            }]
        });
        assert!(
            !verify_cross_check_submission(&inflated_x1, &[crore_reading], &json!({})).accepted,
            "W3-AWD-H10 must reject shortfall_lakh_crore=5.0 against Rs 5 crore Stage 2 row"
        );

        // Genuine Union Budget Stage 2 column `outlay_lakh_crore: 5.0` grounds 5e12 INR properly
        let trillion_reading = json!({
            "reading_task_id": "r-tril-col",
            "document_sha256": SHA_A,
            "source_url": "https://indiabudget.gov.in/afs.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Union Treasury",
                "label": "Total Expenditure",
                "outlay_lakh_crore": 5.0,
                "amount_inr": 5_000_000_000_000.0,
                "verbatim_quote": "Union Treasury Total Expenditure Rs. 5 lakh crore"
            }]
        });
        let valid_trillion_x1 = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Union Treasury Rs 5 lakh crore outlay observation",
                "summary": "Union Treasury reports Rs 5 lakh crore total expenditure in published AFS.",
                "severity": "medium",
                "entity_name": "Union Treasury",
                "monetary_exposure_inr": 5_000_000_000_000.0,
                "anomaly_metrics": {"amount_inr": 5_000_000_000_000.0, "total_expenditure_lakh_crore": 5.0},
                "benign_explanations": [
                    "Multi-ministry consolidated outlay.",
                    "Revised estimates adjusted mid-year."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-tril-col",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Union Treasury Total Expenditure Rs. 5 lakh crore"
                }]
            }]
        });
        let res_tril =
            verify_cross_check_submission(&valid_trillion_x1, &[trillion_reading], &json!({}));
        assert!(
            res_tril.accepted,
            "W3-AWD-H10 genuine total_expenditure_lakh_crore=5.0 must pass: {:?}",
            res_tril.errors
        );
    }

    #[test]
    fn default_page_null_fallthrough_and_multipage_guard_pr270() {
        // 1. Explicit `page: null` must fall through to `evidence_page` and 1-element `pages`.
        let r_null_ev = json!({
            "reading_task_id": "r-null-ev",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/rep.pdf",
            "extraction": {
                "page": null,
                "evidence_page": 4,
                "rows": [{
                    "page": null,
                    "entity_name": "Water Board",
                    "label": "Shortfall",
                    "amount_printed": 5.0,
                    "unit": "crore",
                    "verbatim_quote": "Water Board Shortfall Rs 5 crore"
                }]
            }
        });
        let indexed_ev = index_verified_readings(&[r_null_ev]);
        assert!(indexed_ev["r-null-ev"].rows_by_page.contains_key(&4));
        assert!(!indexed_ev["r-null-ev"].rows_by_page.contains_key(&1));

        // 2. Multi-page `pages: [2, 5]` without row-level `page` must NOT default rows to page 1 or 2.
        let r_multi = json!({
            "reading_task_id": "r-multi",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/rep.pdf",
            "extraction": {
                "page": null,
                "evidence_page": null,
                "pages": [2, 5],
                "rows": [
                    {"label": "Ambiguous Row", "verbatim_quote": "Ambiguous Row Rs 5 crore"},
                    {"page": 5, "label": "Explicit Page Row", "verbatim_quote": "Explicit Page Row Rs 7 crore"}
                ]
            }
        });
        let indexed_multi = index_verified_readings(&[r_multi]);
        assert!(!indexed_multi["r-multi"].rows_by_page.contains_key(&1));
        assert!(!indexed_multi["r-multi"].rows_by_page.contains_key(&2));
        assert_eq!(indexed_multi["r-multi"].rows_by_page[&5].len(), 1);

        // 3. `row_page_opt` is order-independent on multi-page `pages: [2, 5]` vs `[5, 2]`.
        let sub_a =
            json!({"page": null, "pages": [2, 5], "rows": [{"label": "District A", "count": 11}]});
        let sub_b =
            json!({"page": null, "pages": [5, 2], "rows": [{"label": "District A", "count": 11}]});
        assert!(verify_generalized_reading_agreement(&sub_a, &sub_b, &json!({})).accepted);
    }

    #[test]
    fn punctuation_quote_does_not_wipe_valid_quote_and_unpaired_dedup_keys_pr271() {
        // 1. Punctuation-only `verbatim_quote: "---"` must NOT overwrite a valid quote on agreement.
        let r1 = json!({
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "status": "Active",
                "verbatim_quote": "Scheme Alpha active district status"
            }]
        });
        let r2 = json!({
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "status": "Active",
                "verbatim_quote": "---"
            }]
        });
        let agree = verify_generalized_reading_agreement(&r1, &r2, &json!({}));
        assert!(agree.accepted, "errors: {:?}", agree.errors);
        assert_eq!(
            agree.sanitized["corroborated_rows"][0]["verbatim_quote"],
            json!("Scheme Alpha active district status")
        );

        // 2. Distinct same-label rows within one unpaired reading must NOT collapse,
        //    and SHA-less readings from different URLs must NOT collide on `""`.
        let one_reading_two_rows = json!({
            "reading_task_id": "r-same-lbl",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/rep.pdf",
            "extraction": {
                "rows": [
                    {"page": 1, "entity_name": "State Power Board", "label": "Shortfall", "year": "2023-24", "amount_printed": 5, "unit": "crore"},
                    {"page": 1, "entity_name": "State Power Board", "label": "Shortfall", "year": "2024-25", "amount_printed": 7, "unit": "crore"}
                ]
            }
        });
        let sum_report = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Combined two-year shortfall for State Power Board",
                "summary": "The published report records Rs 5 crore and Rs 7 crore shortfalls totaling Rs 12 crore.",
                "severity": "medium",
                "entity_name": "State Power Board",
                "monetary_exposure_inr": 120_000_000,
                "anomaly_metrics": {"amount_crore": 12},
                "benign_explanations": [
                    "Timing differences across fiscal years.",
                    "Pending reconciliation with state accounts."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-same-lbl",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Shortfall"
                }]
            }]
        });
        let res_two_rows =
            verify_cross_check_submission(&sum_report, &[one_reading_two_rows], &json!({}));
        assert!(
            res_two_rows.accepted,
            "distinct same-label rows in one reading must sum to 12 crore: {:?}",
            res_two_rows.errors
        );

        // SHA-less documents from different URLs or tasks must NOT collide on empty SHA `""`.
        assert_ne!(
            cross_check_doc_key("", "https://cag.gov.in/report-2023.pdf", "r-nolink-1"),
            cross_check_doc_key("", "https://cag.gov.in/report-2024.pdf", "r-nolink-2"),
            "distinct SHA-less URLs must not collide on empty SHA"
        );
        assert_eq!(
            cross_check_doc_key("", "https://CAG.GOV.IN/report-2023.pdf", "r-nolink-1"),
            cross_check_doc_key("", "https://cag.gov.in/report-2023.pdf", "r-nolink-2"),
            "same SHA-less canonical URL across two readers must still dedup"
        );
        assert_ne!(
            cross_check_doc_key("", "", "r-nolink-1"),
            cross_check_doc_key("", "", "r-nolink-2"),
            "SHA-less and URL-less tasks must not collide on empty string"
        );
    }

    #[test]
    fn discovery_raw_github_only_seed_accepts_canonical_repo_landing_variants_pr301() {
        let raw_seed = format!("https://raw.githubusercontent.com/orgA/repoA/{COMMIT_40}/data.csv");
        let ctx = json!({"discovery": {"max_sources": 5, "seed_urls": [raw_seed]}});
        for landing in [
            "https://github.com/orgA/repoA",
            "https://github.com/orga/repoa/",
            "https://GITHUB.COM/OrgA/RepoA/",
            "https://www.github.com/orgA/repoA",
        ] {
            let res = verify_source_discovery(
                &json!([{
                    "url": format!("https://raw.githubusercontent.com/orgA/repoA/{COMMIT_40}/data.csv"),
                    "sha256": SHA_A,
                    "byte_length": 4096,
                    "content_type": "text/csv",
                    "title": "Official Dataset Mirror CSV",
                    "official_publisher": "CAG of India",
                    "relevance_quote": "Official dataset mirror containing FY 2024-25 records",
                    "source_landing_page": landing
                }]),
                &ctx,
            );
            assert!(
                res.accepted,
                "raw.githubusercontent.com-only seed must accept canonical landing {landing}: {:?}",
                res.errors
            );
            assert_eq!(
                res.sanitized[0]["source_landing_page"],
                json!("https://github.com/orga/repoa")
            );
        }

        // Non-root or different-repo GitHub landing URLs must still be rejected on raw-only allowlist.
        for bad_landing in [
            "https://github.com/orgA/repoA/issues",
            "https://github.com/orgA/otherRepo",
            "https://github.com/orgA/repoA/foo/..",
        ] {
            let res = verify_source_discovery(
                &json!([{
                    "url": format!("https://raw.githubusercontent.com/orgA/repoA/{COMMIT_40}/data.csv"),
                    "sha256": SHA_A,
                    "byte_length": 4096,
                    "content_type": "text/csv",
                    "title": "Official Dataset Mirror CSV",
                    "official_publisher": "CAG of India",
                    "relevance_quote": "Official dataset mirror containing FY 2024-25 records",
                    "source_landing_page": bad_landing
                }]),
                &ctx,
            );
            assert!(
                !res.accepted,
                "out-of-scope landing {bad_landing} must still be rejected on raw-only seed"
            );
        }
    }

    #[test]
    fn ver04_reading_agreement_ignores_untrusted_reader_column_sums() {
        // 1. Quorum bypass attempt: Reader 1 sums to 1060, Reader 2 drops row 4 (sum 60, 3/4 rows),
        //    and both submit fabricated matching `column_sums: {"amount": 100.0}` alongside GT.
        let r1 = json!({
            "printed_grand_total": {"amount": 100.0},
            "column_sums": {"amount": 100.0},
            "rows": [
                {"page": 1, "label": "Row Alpha", "amount": 10.0, "verbatim_quote": "Row Alpha 10"},
                {"page": 1, "label": "Row Beta", "amount": 20.0, "verbatim_quote": "Row Beta 20"},
                {"page": 1, "label": "Row Gamma", "amount": 30.0, "verbatim_quote": "Row Gamma 30"},
                {"page": 1, "label": "Row Delta", "amount": 1000.0, "verbatim_quote": "Row Delta 1000"}
            ]
        });
        let r2 = json!({
            "printed_grand_total": {"amount": 100.0},
            "column_sums": {"amount": 100.0},
            "rows": [
                {"page": 1, "label": "Row Alpha", "amount": 10.0, "verbatim_quote": "Row Alpha 10"},
                {"page": 1, "label": "Row Beta", "amount": 20.0, "verbatim_quote": "Row Beta 20"},
                {"page": 1, "label": "Row Gamma", "amount": 30.0, "verbatim_quote": "Row Gamma 30"}
            ]
        });
        let res_bypass = verify_generalized_reading_agreement(
            &r1,
            &r2,
            &json!({"document_type": "audit_table", "expected_grand_total": {"amount": 100.0}}),
        );
        assert!(
            !res_bypass.accepted,
            "VER-04: untrusted r1/r2 column_sums must not mask a 1060 vs 60 derived sum divergence"
        );

        // 2. Quorum DoS attempt: identical row extractions where only Reader 1 emits an arbitrary
        //    `column_sums` field must STILL agree using derived sums.
        let r1_dos = json!({
            "column_sums": {"amount": 999_999.0},
            "rows": [
                {"page": 1, "label": "Row Alpha", "amount": 10.0, "verbatim_quote": "Row Alpha 10"},
                {"page": 1, "label": "Row Beta", "amount": 20.0, "verbatim_quote": "Row Beta 20"}
            ]
        });
        let r2_dos = json!({
            "rows": [
                {"page": 1, "label": "Row Alpha", "amount": 10.0, "verbatim_quote": "Row Alpha 10"},
                {"page": 1, "label": "Row Beta", "amount": 20.0, "verbatim_quote": "Row Beta 20"}
            ]
        });
        let res_dos = verify_generalized_reading_agreement(
            &r1_dos,
            &r2_dos,
            &json!({"document_type": "audit_table"}),
        );
        assert!(
            res_dos.accepted,
            "VER-04: stray r1.column_sums must not sabotage identical row extractions: {:?}",
            res_dos.errors
        );
    }

    #[test]
    fn ver05_monetary_isolation_non_monetary_projects_scaled_counts_and_unitless_mk_mult() {
        // 1. All 5 production projects' non-monetary columns must be excluded from monetary pools.
        for non_mon in [
            "total_electors",
            "general_electors_total",
            "nri_electors_total",
            "service_electors_total",
            "total_population",
            "required_or_sanctioned",
            "shortfall_or_pending",
            "sanctioned_or_total",
            "actual_or_on_roll",
            "sanctioned_or_planned",
            "total_assessed",
            "available_or_working",
            "in_position_or_regular",
            "vacant_or_temporary",
            "persondays_actual",
            "mandays_sanctioned",
        ] {
            assert!(
                !is_explicit_monetary_col(non_mon),
                "VER-05 must exclude production non-monetary column {non_mon:?}"
            );
        }

        // 2. Pure magnitude suffixes on non-monetary columns must NOT enter INR pools.
        for scaled_non_mon in [
            "quantity_thousand",
            "tonnes_lakh",
            "count_crore",
            "beneficiaries_lakh",
            "beneficiaries_crore",
            "voters_crore",
            "students_lakhs",
            "schools_2024_25_lakhs",
            "electors_lakh",
            "population_million",
            "persondays_lakh",
            "production_thousand",
            "output_lakh",
            "passengers_crore",
            "coal_lakh",
            "ore_thousand",
            "total_cases_lakh",
            "pending_cases_lakh",
            "planned_houses_lakh",
            "total_works_lakh",
            "total_projects_lakh",
            "doctors_shortfall_thousand",
        ] {
            assert_eq!(
                col_name_inr_multiplier(scaled_non_mon),
                None,
                "VER-05 col_name_inr_multiplier must reject {scaled_non_mon:?}"
            );
            assert!(
                !is_explicit_monetary_col(scaled_non_mon),
                "VER-05 is_explicit_monetary_col must reject {scaled_non_mon:?}"
            );
        }
        // Explicit currency, strong monetary, and financial-stem columns with scope/status
        // modifiers still resolve to their exact INR multipliers (`VER-05`/`VER-06`).
        for (mon_col, expected_mult) in [
            ("schools_budget_2024_25_lakhs", 100_000.0),
            ("project_cost_crore", 10_000_000.0),
            ("value_rs_000", 1_000.0),
            ("contract_value_crore", 10_000_000.0),
            ("tender_value_lakh", 100_000.0),
            ("scheme_allocation_crore", 10_000_000.0),
            ("audit_loss_crore", 10_000_000.0),
            ("pending_dues_crore", 10_000_000.0),
            ("available_balance_crore", 10_000_000.0),
            ("project_shortfall_crore", 10_000_000.0),
            ("pending_shortfall_lakh_crore", 1_000_000_000_000.0),
        ] {
            assert_eq!(
                col_name_inr_multiplier(mon_col),
                Some(expected_mult),
                "VER-05/VER-06 col_name_inr_multiplier must accept {mon_col:?}"
            );
            assert!(
                is_explicit_monetary_col(mon_col),
                "VER-05/VER-06 is_explicit_monetary_col must accept {mon_col:?}"
            );
        }

        // 3. ECI voter row must NOT ground monetary_exposure_inr or scaled anomaly_metrics.
        let eci_reading = json!({
            "reading_task_id": "r-eci",
            "document_sha256": SHA_A,
            "source_url": "https://eci.gov.in/report.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "North Goa",
                "label": "Mandrem Segment",
                "total_electors": 250_000,
                "verbatim_quote": "North Goa Mandrem Segment 250000"
            }]
        });
        let eci_exploit = json!({
            "outcome": "finding",
            "findings": [{
                "title": "North Goa electorate variation observation",
                "summary": "North Goa published record shows 250000 total electors.",
                "severity": "medium",
                "entity_name": "North Goa",
                "monetary_exposure_inr": 250_000,
                "anomaly_metrics": {"total_electors": 250_000},
                "benign_explanations": [
                    "Demographic migration between urban and coastal constituencies.",
                    "Delimitation freeze under Article 82 pending census."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-eci",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "North Goa Mandrem Segment 250000"
                }]
            }]
        });
        assert!(
            !verify_cross_check_submission(
                &eci_exploit,
                std::slice::from_ref(&eci_reading),
                &json!({})
            )
            .accepted,
            "VER-05 must reject monetary_exposure_inr grounded on total_electors"
        );

        let mut eci_scaled_exploit = eci_exploit;
        eci_scaled_exploit["findings"][0]["monetary_exposure_inr"] = json!(0);
        for scaled_metric_key in [
            "shortfall_lakh_crore",
            "pending_shortfall_lakh_crore",
            "cases_shortfall_lakh_crore",
        ] {
            let mut attempt = eci_scaled_exploit.clone();
            attempt["findings"][0]["anomaly_metrics"] = json!({scaled_metric_key: 250_000.0});
            assert!(
                !verify_cross_check_submission(
                    &attempt,
                    std::slice::from_ref(&eci_reading),
                    &json!({})
                )
                .accepted,
                "VER-05 must reject {scaled_metric_key:?} grounded on unitless ECI row"
            );
        }

        // 4. Unitless monetary row must NOT accept 10^12x inflation via `budget_lakh_crore`.
        let unitless_budget = json!({
            "reading_task_id": "r-unitless",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/report.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Goa PWD",
                "label": "Bridge Maintenance",
                "budget": 5000,
                "verbatim_quote": "Goa PWD Bridge Maintenance 5000"
            }]
        });
        let inflated_unitless = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Goa PWD bridge maintenance budget observation",
                "summary": "Goa PWD published table lists budget figure 5000 for Bridge Maintenance.",
                "severity": "medium",
                "entity_name": "Goa PWD",
                "monetary_exposure_inr": 0,
                "anomaly_metrics": {"budget_lakh_crore": 5000.0},
                "benign_explanations": [
                    "Minor routine maintenance allocation for bridge joints.",
                    "Reappropriation pending state finance clearance."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-unitless",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Goa PWD Bridge Maintenance 5000"
                }]
            }]
        });
        assert!(
            !verify_cross_check_submission(
                &inflated_unitless,
                std::slice::from_ref(&unitless_budget),
                &json!({})
            )
            .accepted,
            "VER-05 must reject budget_lakh_crore on a unitless budget row"
        );

        let mut exact_rupee_unitless = inflated_unitless;
        exact_rupee_unitless["findings"][0]["anomaly_metrics"] = json!({"budget_inr": 5000.0});
        let res_exact_unitless =
            verify_cross_check_submission(&exact_rupee_unitless, &[unitless_budget], &json!({}));
        assert!(
            res_exact_unitless.accepted,
            "VER-05 mk_mult==1.0 (budget_inr) on unitless monetary row remains valid: {:?}",
            res_exact_unitless.errors
        );

        // 5. Mineral tonnage `quantity_thousand` must NOT ground `monetary_exposure_inr`.
        let mineral_reading = json!({
            "reading_task_id": "r-min",
            "document_sha256": SHA_A,
            "source_url": "https://ibm.gov.in/yearbook.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Odisha Bauxite",
                "label": "Bauxite Output",
                "quantity_thousand": 22786,
                "verbatim_quote": "Odisha Bauxite Output 22786"
            }]
        });
        let mineral_exploit = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Odisha Bauxite output variance observation",
                "summary": "Odisha Bauxite output reported as 22786 thousand tonnes.",
                "severity": "medium",
                "entity_name": "Odisha Bauxite",
                "monetary_exposure_inr": 22_786_000.0,
                "anomaly_metrics": {"quantity_thousand": 22786},
                "benign_explanations": [
                    "Seasonal monsoon mining suspension across eastern mines.",
                    "Captive refinery inventory build-up during quarter."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-min",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Odisha Bauxite Output 22786"
                }]
            }]
        });
        assert!(
            !verify_cross_check_submission(&mineral_exploit, &[mineral_reading], &json!({}))
                .accepted,
            "VER-05 must reject monetary_exposure_inr derived from quantity_thousand tonnage"
        );

        // 6. Standard financial columns with scope/status modifiers (`contract_value_crore`)
        //    must still populate `inr_pool` and ground legitimate X1 findings (`VER-05`/`VER-06`).
        let contract_reading = json!({
            "reading_task_id": "r-contract",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/works.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Karnataka Highways Corp",
                "label": "Package IV Widening",
                "contract_value_crore": 5.0,
                "verbatim_quote": "Karnataka Highways Corp Package IV Widening 5.0 crore"
            }]
        });
        let contract_valid = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Karnataka Highways Corp Rs 5 crore contract variation",
                "summary": "Karnataka Highways Corp reported Rs 5 crore contract value for Package IV Widening.",
                "severity": "medium",
                "entity_name": "Karnataka Highways Corp",
                "monetary_exposure_inr": 50_000_000.0,
                "anomaly_metrics": {"contract_value_crore": 5.0},
                "benign_explanations": [
                    "Utility shifting and right-of-way compensation adjustments.",
                    "Price escalation clause linked to wholesale bitumen index."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-contract",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Karnataka Highways Corp Package IV Widening 5.0 crore"
                }]
            }]
        });
        let res_contract =
            verify_cross_check_submission(&contract_valid, &[contract_reading], &json!({}));
        assert!(
            res_contract.accepted,
            "VER-05/VER-06 contract_value_crore must populate inr_pool: {:?}",
            res_contract.errors
        );
    }

    #[test]
    fn ver06_reading_agreement_rejects_conflicting_unit_on_non_amount_printed_schema() {
        let ctx = json!({
            "document_type": "audit_report",
            "required_fields": ["label", "entity_name", "be", "actual"],
            "numeric_fields": ["be", "actual"]
        });
        let r1 = json!({
            "rows": [{
                "page": 1,
                "entity_name": "Kerala Board",
                "label": "Road Scheme",
                "be": 50.0,
                "actual": 20.0,
                "unit": "crore",
                "verbatim_quote": "Kerala Board Road Scheme 50.0 20.0"
            }]
        });
        let r2_lakh = json!({
            "rows": [{
                "page": 1,
                "entity_name": "Kerala Board",
                "label": "Road Scheme",
                "be": 50.0,
                "actual": 20.0,
                "unit": "lakh",
                "verbatim_quote": "Kerala Board Road Scheme 50.0 20.0"
            }]
        });
        assert!(
            !verify_generalized_reading_agreement(&r1, &r2_lakh, &ctx).accepted,
            "VER-06 must reject crore vs lakh unit disagreement on be/actual schema"
        );

        let mut r2_rupees = r2_lakh.clone();
        r2_rupees["rows"][0]["unit"] = json!("rupees");
        assert!(
            !verify_generalized_reading_agreement(&r1, &r2_rupees, &ctx).accepted,
            "VER-06 must reject crore vs rupees unit disagreement on be/actual schema"
        );

        let r2_missing_unit = json!({
            "rows": [{
                "page": 1,
                "entity_name": "Kerala Board",
                "label": "Road Scheme",
                "be": 50.0,
                "actual": 20.0,
                "verbatim_quote": "Kerala Board Road Scheme 50.0 20.0"
            }]
        });
        assert!(
            !verify_generalized_reading_agreement(&r1, &r2_missing_unit, &ctx).accepted,
            "VER-06 must reject one-sided missing unit on a monetary schema"
        );

        let mut r2_same = r2_lakh;
        r2_same["rows"][0]["unit"] = json!("Cr");
        let res_ok = verify_generalized_reading_agreement(&r1, &r2_same, &ctx);
        assert!(
            res_ok.accepted,
            "VER-06 matching crore/Cr unit must pass: {:?}",
            res_ok.errors
        );
    }

    #[test]
    fn ver07_entity_matching_rejects_single_letter_qualifiers_and_generic_cross_entity_bridges() {
        // 1. Single-letter qualifiers must never collide via Levenshtein-1.
        for (a, b) in [
            ("Scheme A", "Scheme B"),
            ("Package A", "Package B"),
            ("District A", "District B"),
            ("Division A", "Division B"),
            ("Sector A", "Sector B"),
            ("Block A", "Block B"),
            ("Corridor A", "Corridor B"),
            ("District A", "District"),
        ] {
            assert!(
                !single_entity_name_matches(a, b),
                "VER-07 must reject conflicting single-letter qualifier: {a:?} vs {b:?}"
            );
        }

        // 2. Generic institutional tokens must not match unrelated city/agency names.
        for (generic, specific) in [
            ("Municipal", "Chennai Municipal Water Board"),
            ("Municipal", "Jaipur Municipal Power Utility"),
            ("Municipal Water", "Chennai Municipal Water Board"),
            ("District", "Jaipur District Hospital"),
            ("Public Works", "Assam Public Works Department"),
            ("Health Department", "Kerala Health Department"),
            (
                "Assam Public Works Department",
                "Public Works Department (Roads)",
            ),
        ] {
            assert!(
                !single_entity_name_matches(generic, specific),
                "VER-07 must reject generic entity bridge: {generic:?} vs {specific:?}"
            );
        }

        // Legitimate proper-noun and sector ministry/department variants still pass.
        assert!(single_entity_name_matches("Chhatisgarh", "Chhattisgarh"));
        assert!(single_entity_name_matches("Tamil Nadu", "Tamilnadu"));
        assert!(single_entity_name_matches(
            "Chennai",
            "Chennai Municipal Water Board"
        ));
        assert!(single_entity_name_matches(
            "State Health Dept",
            "State Health Department"
        ));
        for (a, b) in [
            (
                "Ministry of Health",
                "Ministry of Health and Family Welfare",
            ),
            ("Department of Education", "Department of School Education"),
            ("National Health Mission", "National Rural Health Mission"),
            ("Public Works Department", "Public Works Department (Roads)"),
        ] {
            assert!(
                single_entity_name_matches(a, b),
                "VER-07 must allow legitimate ministry/department variant: {a:?} vs {b:?}"
            );
            assert!(
                single_entity_name_matches(b, a),
                "VER-07 must allow symmetric ministry/department variant: {b:?} vs {a:?}"
            );
        }

        // 3. End-to-end X1 cross-entity exposure inflation via generic "Municipal" must fail.
        let r1 = json!({
            "reading_task_id": "r-chennai",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/tn.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Chennai Municipal Water Board",
                "label": "Water Supply Package",
                "amount_printed": 50.0,
                "unit": "crore",
                "amount_inr": 500_000_000.0,
                "verbatim_quote": "Chennai Municipal Water Board Water Supply Package 50.0 crore"
            }]
        });
        let r2 = json!({
            "reading_task_id": "r-jaipur",
            "document_sha256": "c".repeat(64),
            "source_url": "https://cag.gov.in/rj.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Jaipur Municipal Power Utility",
                "label": "Power Feeder Package",
                "amount_printed": 70.0,
                "unit": "crore",
                "amount_inr": 700_000_000.0,
                "verbatim_quote": "Jaipur Municipal Power Utility Power Feeder Package 70.0 crore"
            }]
        });
        let bridge_exploit = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Municipal Rs 120 crore cross-utility variance",
                "summary": "Municipal audit tables record Rs 50 crore and Rs 70 crore totalling Rs 120 crore.",
                "severity": "high",
                "entity_name": "Municipal",
                "monetary_exposure_inr": 1_200_000_000.0,
                "anomaly_metrics": {"amount_crore": 120.0},
                "benign_explanations": [
                    "Separate municipal capital works across urban bodies.",
                    "Phased reimbursement under urban development schemes."
                ],
                "evidence_quotes": [
                    {
                        "reading_task_id": "r-chennai",
                        "document_sha256": SHA_A,
                        "page": 1,
                        "verbatim_quote": "Chennai Municipal Water Board Water Supply Package 50.0 crore"
                    },
                    {
                        "reading_task_id": "r-jaipur",
                        "document_sha256": "c".repeat(64),
                        "page": 1,
                        "verbatim_quote": "Jaipur Municipal Power Utility Power Feeder Package 70.0 crore"
                    }
                ]
            }]
        });
        assert!(
            !verify_cross_check_submission(&bridge_exploit, &[r1, r2], &json!({})).accepted,
            "VER-07 must reject cross-city exposure aggregation via generic 'Municipal'"
        );
    }

    #[test]
    fn ver10_large_table_same_page_matching_never_evicted_by_other_pages() {
        // 1. 200-row multi-page table (10 rows/page across 20 pages) where Reader 1 uses
        //    "Procurement Tender {i}" and Reader 2 uses "Tender {i}", sharing common tokens
        //    across pages that previously evicted same-page candidates in global top-64.
        let mut r1_rows = Vec::with_capacity(200);
        let mut r2_rows = Vec::with_capacity(200);
        for i in 0..200usize {
            let page = (i / 10) + 1;
            let amt = 10.0 + (i as f64);
            r1_rows.push(json!({
                "page": page,
                "entity_name": "Karnataka Drug Logistics Society",
                "label": format!("Procurement Tender Item {:03}", i),
                "amount_printed": amt,
                "unit": "crore",
                "verbatim_quote": format!("Karnataka Drug Logistics Society Tender Item {:03} {:.1} crore", i, amt)
            }));
            r2_rows.push(json!({
                "page": page,
                "entity_name": "Karnataka Drug Logistics Society",
                "label": format!("Tender Item {:03}", i),
                "amount_printed": amt,
                "unit": "crore",
                "verbatim_quote": format!("Karnataka Drug Logistics Society Tender Item {:03} {:.1} crore", i, amt)
            }));
        }
        let ctx = json!({
            "document_type": "cag_procurement",
            "required_fields": ["label", "entity_name", "amount_printed", "unit"],
            "numeric_fields": ["amount_printed"]
        });
        let res_multi = verify_generalized_reading_agreement(
            &json!({"rows": r1_rows}),
            &json!({"rows": r2_rows}),
            &ctx,
        );
        assert!(
            res_multi.accepted,
            "VER-10 200-row multi-page table must achieve 100% same-page quorum: {:?}",
            res_multi.errors
        );
        assert_eq!(res_multi.meta["consistent_rows"], json!(200));

        // 2. Single-page 150-row table where >128 rows share agency tokens and a row has a
        //    1-char spelling variant ("Chhatisgarh" vs "Chhattisgarh").
        let mut s1_rows = Vec::with_capacity(150);
        let mut s2_rows = Vec::with_capacity(150);
        for i in 0..149usize {
            let count = 100 + i;
            s1_rows.push(json!({
                "page": 1,
                "entity_name": format!("State Agency Unit {:03}", i),
                "label": format!("State Agency Unit {:03}", i),
                "cases": count,
                "verbatim_quote": format!("State Agency Unit {:03} {count}", i)
            }));
            s2_rows.push(json!({
                "page": 1,
                "entity_name": format!("State Agency Unit {:03}", i),
                "label": format!("State Agency Unit {:03}", i),
                "cases": count,
                "verbatim_quote": format!("State Agency Unit {:03} {count}", i)
            }));
        }
        s1_rows.push(json!({
            "page": 1,
            "entity_name": "Chhatisgarh",
            "label": "Chhatisgarh",
            "cases": 777,
            "verbatim_quote": "Chhatisgarh 777"
        }));
        s2_rows.push(json!({
            "page": 1,
            "entity_name": "Chhattisgarh",
            "label": "Chhattisgarh",
            "cases": 777,
            "verbatim_quote": "Chhattisgarh 777"
        }));
        let res_single = verify_generalized_reading_agreement(
            &json!({"rows": s1_rows}),
            &json!({"rows": s2_rows}),
            &json!({"document_type": "state_summary", "required_fields": ["label", "entity_name", "cases"], "numeric_fields": ["cases"]}),
        );
        assert!(
            res_single.accepted,
            "VER-10 150-row single-page table with Chhatisgarh/Chhattisgarh variant must pass: {:?}",
            res_single.errors
        );
        assert_eq!(res_single.meta["consistent_rows"], json!(150));
    }

    #[test]
    fn ver11_x1_devanagari_thousand_scales_and_comma_grouping_validation() {
        // 1. Comma grouping validation rejects malformed tuples.
        assert_eq!(strict_exposure_value(&json!("100,60,40")), None);
        assert_eq!(parse_metric_numeric_string("100,60,40"), None);
        assert_eq!(strict_exposure_value(&json!("1,00,000")), Some(100_000.0));
        assert_eq!(
            parse_metric_numeric_string("RS. 50 crore"),
            Some((50.0, Some(10_000_000.0), false, true))
        );
        assert_eq!(
            parse_metric_numeric_string("5 सौ करोड़"),
            Some((5.0, Some(1_000_000_000.0), false, false))
        );
        assert_eq!(immediate_following_unit(" '000"), (Some(1_000.0), false));
        assert_eq!(
            immediate_following_unit(" करोड़"),
            (Some(10_000_000.0), false)
        );
        assert_eq!(
            immediate_following_unit(" सौ करोड़"),
            (Some(1_000_000_000.0), false)
        );
        assert_eq!(
            immediate_following_unit(" लाख करोड़"),
            (Some(1_000_000_000_000.0), false)
        );

        // 2. 1,000x / 10^7x bypass against a ₹50 rupee row MUST be rejected.
        let rupee_reading = json!({
            "reading_task_id": "r-rupee",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/fee.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Goa Transport",
                "label": "Permit Fee",
                "amount_printed": 50.0,
                "unit": "rupees",
                "amount_inr": 50.0,
                "verbatim_quote": "Goa Transport Permit Fee Rs. 50"
            }]
        });
        for bad_note in ["Loss of Rs. 50 '000", "Loss of Rs. 50 करोड़"] {
            let sub = json!({
                "outcome": "finding",
                "findings": [{
                    "title": "Goa Transport permit fee observation",
                    "summary": "Goa Transport record shows Rs. 50 permit fee.",
                    "severity": "low",
                    "entity_name": "Goa Transport",
                    "monetary_exposure_inr": 50.0,
                    "anomaly_metrics": {"amount_inr": 50.0, "loss_note": bad_note},
                    "benign_explanations": [
                        "Standard statutory permit fee revision pending notification.",
                        "Rounding difference in monthly transport register."
                    ],
                    "evidence_quotes": [{
                        "reading_task_id": "r-rupee",
                        "document_sha256": SHA_A,
                        "page": 1,
                        "verbatim_quote": "Goa Transport Permit Fee Rs. 50"
                    }]
                }]
            });
            assert!(
                !verify_cross_check_submission(
                    &sub,
                    std::slice::from_ref(&rupee_reading),
                    &json!({})
                )
                .accepted,
                "VER-11 must reject {bad_note:?} against a Rs. 50 rupee row"
            );
        }

        // 3. Legitimate Rs. '000 and Hindi करोड़ notes against properly scaled rows MUST pass.
        let k_reading = json!({
            "reading_task_id": "r-k",
            "document_sha256": SHA_A,
            "source_url": "https://ibm.gov.in/minerals.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Odisha Minerals",
                "label": "Ore Value",
                "amount_printed": 50.0,
                "unit": "Rs. '000",
                "amount_inr": 50_000.0,
                "verbatim_quote": "Odisha Minerals Ore Value 50"
            }]
        });
        let valid_k = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Odisha Minerals ore value observation",
                "summary": "Odisha Minerals reports ore value of Rs. 50 '000 in published yearbook.",
                "severity": "medium",
                "entity_name": "Odisha Minerals",
                "monetary_exposure_inr": 50_000.0,
                "anomaly_metrics": {"amount_inr": 50_000.0, "value_note": "Value of Rs. 50 '000"},
                "benign_explanations": [
                    "Grade-wise pithead price fluctuation during reporting year.",
                    "Provisional valuation prior to final royalty assessment."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-k",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Odisha Minerals Ore Value 50"
                }]
            }]
        });
        let res_k = verify_cross_check_submission(&valid_k, &[k_reading], &json!({}));
        assert!(
            res_k.accepted,
            "VER-11 legitimate Rs. 50 '000 note must pass: {:?}",
            res_k.errors
        );

        let hi_reading = json!({
            "reading_task_id": "r-hi",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/hindi.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Rajasthan Irrigation",
                "label": "Canal Outlay",
                "amount_printed": 50.0,
                "unit": "करोड़",
                "amount_inr": 500_000_000.0,
                "verbatim_quote": "Rajasthan Irrigation Canal Outlay 50 करोड़"
            }]
        });
        let valid_hi = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Rajasthan Irrigation canal outlay observation",
                "summary": "Rajasthan Irrigation published report lists Rs. 50 crore canal outlay.",
                "severity": "medium",
                "entity_name": "Rajasthan Irrigation",
                "monetary_exposure_inr": 500_000_000.0,
                "anomaly_metrics": {"amount_inr": 500_000_000.0, "outlay_note": "Outlay of Rs. 50 करोड़"},
                "benign_explanations": [
                    "Phased multi-year irrigation canal lining disbursements.",
                    "Land acquisition clearances awaited in command area."
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-hi",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Rajasthan Irrigation Canal Outlay 50 करोड़"
                }]
            }]
        });
        let res_hi = verify_cross_check_submission(&valid_hi, &[hi_reading], &json!({}));
        assert!(
            res_hi.accepted,
            "VER-11 legitimate Hindi Rs. 50 करोड़ note must pass: {:?}",
            res_hi.errors
        );
    }

    #[test]
    fn ver14_benign_explanations_preserves_indic_scripts() {
        let reading = json!({
            "reading_task_id": "r-hi-benign",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/report.pdf",
            "rows": [{
                "page": 1,
                "entity_name": "Bhopal Transit",
                "label": "Bus Outlay",
                "amount_printed": 10.0,
                "unit": "crore",
                "amount_inr": 100_000_000.0,
                "verbatim_quote": "Bhopal Transit Bus Outlay Rs. 10 crore"
            }]
        });
        let distinct_hi = json!({
            "outcome": "finding",
            "findings": [{
                "title": "Bhopal Transit Rs 10 crore outlay observation",
                "summary": "Bhopal Transit published record shows Rs 10 crore outlay.",
                "severity": "medium",
                "entity_name": "Bhopal Transit",
                "monetary_exposure_inr": 100_000_000.0,
                "anomaly_metrics": {"amount_crore": 10.0},
                "benign_explanations": [
                    "वित्तीय वर्ष 2024 में चरणबद्ध भुगतान की प्रक्रिया जारी है।",
                    "वर्ष 2024 के लिए उपयोगिता प्रमाणपत्र सत्यापन हेतु लंबित हैं।"
                ],
                "evidence_quotes": [{
                    "reading_task_id": "r-hi-benign",
                    "document_sha256": SHA_A,
                    "page": 1,
                    "verbatim_quote": "Bhopal Transit Bus Outlay Rs. 10 crore"
                }]
            }]
        });
        let res_ok =
            verify_cross_check_submission(&distinct_hi, std::slice::from_ref(&reading), &json!({}));
        assert!(
            res_ok.accepted,
            "VER-14 distinct Hindi benign_explanations sharing year '2024' must pass: {:?}",
            res_ok.errors
        );

        let mut dup_hi = distinct_hi;
        dup_hi["findings"][0]["benign_explanations"] = json!([
            "वित्तीय वर्ष 2024 में चरणबद्ध भुगतान की प्रक्रिया जारी है।",
            "वित्तीय वर्ष 2024 में चरणबद्ध भुगतान की प्रक्रिया जारी है!"
        ]);
        let res_dup = verify_cross_check_submission(&dup_hi, &[reading], &json!({}));
        assert!(
            !res_dup.accepted,
            "VER-14 duplicate Hindi benign_explanations must still be rejected"
        );
        assert_eq!(
            res_dup.checks.get("benign_explanations"),
            Some(&json!("fail"))
        );
    }

    #[test]
    fn ver15_verbatim_quote_asymmetric_omission_and_scale_percent_parity() {
        // 1. One-sided omitted verbatim_quote strips uncorroborated quote instead of rejecting row.
        let r1_no_quote = json!({
            "rows": [{
                "page": 1,
                "label": "District Alpha",
                "cases": 12
            }]
        });
        let r2_with_quote = json!({
            "rows": [{
                "page": 1,
                "label": "District Alpha",
                "cases": 12,
                "verbatim_quote": "District Alpha recorded 12 pending cases"
            }]
        });
        let res_omit =
            verify_generalized_reading_agreement(&r1_no_quote, &r2_with_quote, &json!({}));
        assert!(
            res_omit.accepted,
            "VER-15 one-sided omitted verbatim_quote should strip quote cleanly: {:?}",
            res_omit.errors
        );
        assert!(
            res_omit.sanitized["corroborated_rows"][0]
                .as_object()
                .expect("row obj")
                .get("verbatim_quote")
                .is_none(),
            "VER-15 uncorroborated one-sided verbatim_quote must be stripped from corroborated_rows"
        );

        // 2. Divergent currency scales in verbatim_quote ("50 crore" vs "50 lakh") must fail.
        let r1_cr = json!({
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount": 50.0,
                "verbatim_quote": "Scheme Alpha 50 crore"
            }]
        });
        let r2_lakh = json!({
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount": 50.0,
                "verbatim_quote": "Scheme Alpha 50 lakh"
            }]
        });
        assert!(
            !verify_generalized_reading_agreement(&r1_cr, &r2_lakh, &json!({})).accepted,
            "VER-15 must reject 50 crore vs 50 lakh scale divergence in verbatim_quote"
        );

        // 3. Percent vs non-percent divergence in verbatim_quote ("50" vs "50%") must fail.
        let r1_plain = json!({
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "value": 50.0,
                "verbatim_quote": "Scheme Alpha 50"
            }]
        });
        let r2_pct = json!({
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "value": 50.0,
                "verbatim_quote": "Scheme Alpha 50%"
            }]
        });
        assert!(
            !verify_generalized_reading_agreement(&r1_plain, &r2_pct, &json!({})).accepted,
            "VER-15 must reject plain '50' vs percent '50%' divergence in verbatim_quote"
        );
    }
}
