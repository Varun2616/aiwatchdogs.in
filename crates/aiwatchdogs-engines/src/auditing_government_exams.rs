//! P9: Auditing Government Exams — deterministic audit engine for Indian public examination conduct.
//!
//! Reads checksummed official Union and State/UT public examination documents (single-document or
//! paired schedule + outcome/disruption notices covering the 3-year audit window from 2023-11-28
//! to 2026-11-28), verifies SHA-256 digests, enforces strict word-boundary normalized verbatim
//! documentary token checks inside >= 40 characters of extracted text (failing closed as
//! `unevaluable` on any missing/unverified bytes, selector miss, digest mismatch, or missing
//! token), and cross-checks declared disruption labels against verified outcome evidence text:
//! - Reclassifies `delayed`/`postponed`/`rescheduled` with `students_took_exam_before_cancellation=false`
//!   to `cancelled_before_conduct` + `P9-LABEL-EVIDENCE-CONFLICT` when verified evidence explicitly
//!   states withdrawal/cancellation without postponement/rescheduling language.
//! - Fails closed as `unevaluable` (`disruption_label_evidence_conflict`) when `flawless_conduct`
//!   conflicts with explicit disruption/cancellation evidence.
//! - Strips negated disruption phrases (`not/no/without/never cancelled/...`) before conflict checks.

use std::collections::HashSet;
use std::sync::LazyLock;

use aiwatchdogs_core::models::{AuditLead, Citation, Severity};
use aiwatchdogs_core::numbers::to_int_opt;
use aiwatchdogs_core::safety::{
    sanitize_external_neutrality_text, scrub_pii, validate_safe_http_url_opts,
};
use chrono::{Datelike, NaiveDate};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_reason, first_non_blank_value, record_is_secondary,
    slice_scrubbed_char_window, truncate_scrubbed_then_neutralize,
};
use crate::{Context, EngineError, EngineOutput, Record};

pub const AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG: &str = "auditing-government-exams";
pub const AUDITING_GOVERNMENT_EXAMS_METHODOLOGY: &str = "P9";

pub const MIN_READABLE_DOC_CHARS: usize = 40;
pub const MIN_EVIDENCE_TOKENS: usize = 2;
pub const MAX_EVIDENCE_TOKENS: usize = 10;
pub const MAX_DELAY_DAYS: i64 = 1500;
pub const MAX_CANDIDATES_COUNT: i64 = 100_000_000;
pub const CRITICAL_CANDIDATE_COHORT: i64 = 500_000;
pub const HIGH_CANDIDATE_COHORT: i64 = 50_000;
pub const LARGE_CANDIDATE_RULE_COHORT: i64 = 100_000;
pub const PROLONGED_DELAY_DAYS: i64 = 90;
pub const HIGH_DELAY_DAYS: i64 = 60;

const VALID_JURISDICTION_LEVELS: &[&str] = &["union", "state", "ut"];

const VALID_DISRUPTION_TYPES: &[&str] = &[
    "cancelled_after_conduct",
    "postponed",
    "rescheduled",
    "delayed",
    "cancelled_before_conduct",
    "partial_reexam_or_glitch",
    "flawless_conduct",
];

const DISRUPTION_NO_SAT_BEFORE_CANCEL: &[&str] = &[
    "flawless_conduct",
    "cancelled_before_conduct",
    "postponed",
    "rescheduled",
    "delayed",
];

const VALID_AUTHORITY_TYPES: &[&str] = &[
    "central_testing_agency",
    "union_psc_or_recruitment",
    "railway_banking_psu",
    "defence_medical_technical",
    "state_psc",
    "state_police_or_subordinate",
    "state_teacher_or_entrance",
    "ut_recruitment_or_board",
];

const VALID_EXAM_CATEGORIES: &[&str] = &[
    "civil_services_and_psc",
    "police_and_defence",
    "teaching_and_faculty",
    "medical_and_health",
    "engineering_and_higher_ed",
    "banking_railways_ssc",
    "clerical_and_subordinate",
    "board_and_other_public",
];

const VALID_REASON_CATEGORIES: &[&str] = &[
    "paper_integrity_compromise",
    "administrative_or_logistical",
    "technical_or_cbt_glitch",
    "election_or_calendar_clash",
    "weather_or_disaster",
    "judicial_or_policy_review",
    "none_flawless",
];

const VALID_SECONDARY_ROLES: &[&str] = &[
    "",
    "outcome_document",
    "schedule_document",
    "corroborating_record",
];

const PAGE_RECORD_META_KEYS: &[&str] = &[
    "page",
    "raw_text",
    "text",
    "document",
    "secondary_sha256",
    "secondary_format",
    "secondary_url",
    "source_ref",
    "source_url",
    "source_row_index",
    "source_format",
    "jurisdiction",
    "archive_member",
    "sha256",
    "observed_sha256",
];

const SKIP_FLATTEN_KEYS: &[&str] = &[
    "document",
    "secondary_sha256",
    "secondary_format",
    "secondary_url",
    "source_ref",
    "source_url",
    "source_row_index",
    "source_format",
    "jurisdiction",
    "archive_member",
    "sha256",
    "observed_sha256",
];

const BENIGN_EXPLANATIONS: &[&str] = &[
    "Preventive cancellation, postponement, or re-examination may reflect lawful integrity safeguards under the Public Examinations (Prevention of Unfair Means) Act, 2024 or applicable State examination rules to protect candidate fairness upon receipt of unverified security alerts or preliminary inquiries.",
    "Schedule revisions, deferrals, or delays may arise from lawful administrative contingencies including General or State Assembly Election Model Code of Conduct overlaps, severe weather or disaster advisories, law-and-order deployment constraints, or calendar clashes with other national and state examinations.",
    "Technical disruptions, shift-level re-tests, or evaluation delays may result from third-party computer-based testing (CBT) server or biometric verification faults, or pending High Court, Supreme Court, or tribunal interim orders requiring policy, roster, or eligibility review.",
];

static ISO_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").expect("valid static regex"));
static CTRL_CHARS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f]+").expect("valid static regex"));
static MULTI_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("valid static regex"));
static NON_ALNUM_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9\s]+").expect("valid static regex"));
static DASH_VARIANTS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{2010}-\u{2015}\u{2212}]").expect("valid static regex"));
static QUOTE_SINGLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\u{2018}\u{2019}\u{201a}\u{201b}]").expect("valid static regex")
});
static QUOTE_DOUBLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\u{201c}\u{201d}\u{201e}\u{201f}]").expect("valid static regex")
});

// A calendar month or year has no fixed number of days. Only the
// schedule-to-event dates can establish an exact day count for those spans.
static DELAY_DURATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b([0-9]+(?:,+[0-9]+)*)\s*-?\s*(days?|weeks?)\b").expect("valid duration")
});
static DELAY_BEFORE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix)\b(?:
        (?:postponed|deferred|re-?scheduled|delayed|shifted|pushed\s+back|overdue|late)
            (?:\s+(?:by|for))? |
        (?:postponement|deferment|delay|rescheduling)(?:\s+(?:of|was|is|by|for))? |
        (?:held|conducted)\s+after
    )\s*:?\s*(?:a\s+(?:period|gap)\s+of\s+)?$",
    )
    .expect("valid delay prefix")
});
static DELAY_AFTER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?ix)^\s*(?:of\s+)?(?:delay|postponement|deferment|overdue|late|later\s+than\s+(?:scheduled|planned|announced))\b")
        .expect("valid delay suffix")
});
static NON_DELAY_BEFORE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?ix)(?:\b(?:no|not|never|neither|nor|without|may|might|could|would|should|if|proposed|
        possible|requests?|requested|seeking|sought|denied|rejected|rumou?rs?|approximately|about|around|
        up\s+to|less\s+than|more\s+than|at\s+most|between|registration|applications?|fees?|payment)\b[^,;.!?\n]{0,75}|
        \d\s*(?:to|[-/,:+])\s*)$").expect("valid unsupported delay prefix")
});
static NON_DELAY_AFTER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?ix)^\s*(?:
        (?:to|and|or|[-/+])\s*\d |
        [^,;.!?\n]{0,50}\b(?:denied|rejected|unfounded|incorrect|false|ruled\s+out|not\s+(?:approved|granted|accepted|confirmed))\b
    )").expect("valid unsupported delay suffix")
});

static NON_DELAY_BOILERPLATE_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:age(?:\s+limit|\s+relaxation)?|minimum\s+age|maximum\s+age|experience|work\s+experience|validity(?:\s+period)?|valid\s+(?:for|upto|up\s+to)|objections?|representations?|admit\s+cards?|hall\s+tickets?|within|prior\s+to|before\s+the\s+(?:exam|examination|test)|notice\s+period|application\s+(?:window|period)|duration\s+of\s+(?:the\s+)?(?:exam|examination|test|paper|course|training|probation|debarment|imprisonment)|imprisonment|sentence|punishment|service|tenure|relaxation|cooling[\s-]?off|minimum|maximum|at\s+least|not\s+less\s+than|not\s+more\s+than|e-?dossier|re-?evaluation)\b[^.;:\n]{0,40})$",
    )
    .expect("valid static regex")
});

static NON_DELAY_BOILERPLATE_SUFFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^[^.;:\n]{0,36}\b(?:of\s+age|old|age\s+limit|experience|validity|prior\s+to|before\s+the\s+(?:exam|examination|test)|from\s+the\s+date\s+of\s+(?:publication|issue|advertisement|notification)|to\s+(?:file|submit|raise|upload)\s+(?:objections?|representations?|documents?|e-?dossier)|imprisonment|jail|probation|training|service|tenure)\b",
    )
    .expect("valid static regex")
});

static NEGATED_DISRUPTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:(?:will|shall|would|can|could|may|might|should|is|are|was|were|has|have|had)\s+)?(?:not|no|without|never)\s+(?:be\s+|been\s+|being\s+)?(?:cancelled|canceled|withdrawn|postponed|deferred|rescheduled|delayed|disrupted)(?:\s+(?:or|nor)\s+(?:be\s+|been\s+|being\s+)?(?:cancelled|canceled|withdrawn|postponed|deferred|rescheduled|delayed|disrupted))*\b|\bneither\s+(?:be\s+|been\s+|being\s+)?(?:cancelled|canceled|withdrawn|postponed|deferred|rescheduled|delayed|disrupted)\s+nor\s+(?:be\s+|been\s+|being\s+)?(?:cancelled|canceled|withdrawn|postponed|deferred|rescheduled|delayed|disrupted)\b)",
    )
    .expect("valid static regex")
});

static EXPLICIT_CANCEL_OR_WITHDRAW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:stands?\s+(?:withdrawn|cancelled|canceled)|hereby\s+(?:withdrawn|cancelled|canceled)|(?:is|was|been|be)\s+(?:withdrawn|cancelled|canceled)(?:\s+(?:with\s+immediate\s+effect|ab\s+initio|forthwith|prior|before|and\s+conducted\s+afresh))?|(?:recruitment|advertisement|notification|examination|exam|vacancy|vacancies|selection\s+process)\s+(?:is\s+|was\s+|has\s+been\s+|stands?\s+|hereby\s+)?(?:withdrawn|cancelled|canceled)|withdrawn\s+(?:with\s+immediate\s+effect|ab\s+initio|forthwith|prior|before)|(?:cancelled|canceled)\s+(?:before\s+conduct|prior\s+to\s+conduct|ab\s+initio))\b",
    )
    .expect("valid static regex")
});

static EXPLICIT_POSTPONE_DELAY_RESCHEDULE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:postponed|postponement|deferred|deferment|rescheduled|re-scheduled|rescheduling|revised\s+(?:date|schedule)|new\s+(?:exam|examination)?\s*date|delayed|delay\s+in\s+(?:conduct|result|examination))\b",
    )
    .expect("valid static regex")
});

static EXPLICIT_ANY_DISRUPTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:stands?\s+(?:withdrawn|cancelled|canceled)|hereby\s+(?:withdrawn|cancelled|canceled)|examination\s+(?:is|was|be|stands?)\s+(?:cancelled|canceled|withdrawn|postponed|deferred|rescheduled)|exam\s+(?:is|was|be|stands?)\s+(?:cancelled|canceled|withdrawn|postponed|deferred|rescheduled)|re-examination|re-exam|postponed|rescheduled|cancelled\s+and\s+conducted\s+afresh)\b",
    )
    .expect("valid static regex")
});

static LIST_ITEM_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\d{1,3}[.)]|\([a-z0-9]{1,3}\)|[a-z]\)|(?:sl\.?\s*no\.?|item\s+no\.?|item)\s*\d{1,3}\b|[•▪●\-]\s)")
        .expect("valid static regex")
});

static PAREN_CONTENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\(\[]([^\(\)\[\]]{2,60})[\)\]]").expect("valid static regex"));

static EXAM_NOUN_ANCHOR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:examinations?|exams?|recruitment|notification|advertisement|tests?|selection\s+process|vacanc(?:y|ies))\b",
    )
    .expect("valid static regex")
});
static EXAM_DISRUPTION_VERB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:stands?\s+(?:withdrawn|cancelled|canceled|postponed|deferred|rescheduled)|(?:is|was|has\s+been|be|hereby)\s+(?:hereby\s+)?(?:withdrawn|cancelled|canceled|postponed|deferred|rescheduled))\b",
    )
    .expect("valid static regex")
});

static PURE_DATE_OR_NUM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[\d\s.,/\-:]+$").expect("valid static regex"));
static P9_REF_ORDINAL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(\d{1,2})(?:st|nd|rd|th)\b").expect("valid static regex"));
static P9_REF_ISO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(\d{4})-(\d{2})-(\d{2})\b").expect("valid static regex"));
static P9_REF_DMY_NUM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(\d{1,2})[./-](\d{1,2})[./-](\d{4})\b").expect("valid static regex")
});
static P9_REF_D_MON_Y_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(\d{1,2})(?:st|nd|rd|th)?\s+(?:of\s+)?(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?,?\s+(\d{4})\b")
        .expect("valid static regex")
});
static P9_REF_MON_D_Y_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b")
        .expect("valid static regex")
});
static P9_NOTICE_DATED_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:notice|press\s+release|corrigendum|addendum|notification|circular|office\s+order|record)\s+dated\b")
        .expect("valid static regex")
});
// A number in the vicinity of the word "candidate" may just be a fee, room
// count, year, percentage or roll number. Match a count label or a headcount
// phrase directly on either side of the printed number.
const CANDIDATE_NOUN: &str = r"(?:candidates?|applicants?|students?|examinees?|aspirants?|test[\s-]?takers?|registrations?|participants?|attendees?)";
static CANDIDATE_LABEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?ix)\b(?:{CANDIDATE_NOUN}|attendance|enrol+ment|registered|appeared|enrolled|shortlisted|qualified)
        (?:\s+(?:who\s+)?(?:appeared|sat|registered|qualified))?
        (?:\s+(?:in|for)\s+[^.;:!?\n]{{1,80}}?(?:\s+(?:was|were|is|are)|\s*[:=])
         |(?:\s+(?:was|were|is|are|stood\s+at|totalled|totaled|count|total))?\s*(?:[:=]|\s-\s)?)
        \s*(?:(?:approx\.?|approximately|about)\s+)?$"
    )).expect("valid candidate label")
});
static CANDIDATE_PHRASE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?ix)^\s*(?:\((?:[a-z\s-]+|[0-9,\s+]+)\)\s*)?
        (?:(?:unique|registered|affected|appeared|enrolled|shortlisted|qualified|recommended|rescheduled|class\s+[ivx0-9]+)\s+)*
        (?:{CANDIDATE_NOUN}|registered|appeared|appearing|enrolled|sat\s+for|shortlisted|qualified)\b"
    )).expect("valid candidate phrase")
});
static NON_CANDIDATE_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:rs\.?|inr|rupees?|fees?|fine|penalty|section|sec\.?|act|advt\.?\s*no\.?|notification\s+no\.?|order\s+no\.?|f\.?\s*no\.?|notice\s+no\.?|more\s+than|less\s+than|up\s+to|at\s+(?:least|most)|over|under|between)|[₹/+−]|\d\s*(?:[-–—:]|\bto))\s*$",
    )
    .expect("valid NON_CANDIDATE_PREFIX_RE")
});
static NON_CANDIDATE_SUFFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix)^\s*(?:[%₹/+−]|(?:[-–—]|to\b)\s*\d|(?:per\s*cent|percent(age)?|(?:exam(?:ination)?\s+)?cent(?:re|er)s?|
        posts?|vacanc(?:y|ies)|seats?|cities|districts?|shifts?|slots?|papers?|questions?|marks?|minutes?|hours?|days?|months?|years?|rupees|inr|fees?|submissions?|feedback|roll\s+numbers?|identifiers?|ids?|tickets?|cards?|complaints?)\b)",
    )
    .expect("valid NON_CANDIDATE_SUFFIX_RE")
});
static TIME_SPAN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{1,2}:\d{2}(?::\d{2})?\b").expect("valid static regex"));
static CANDIDATE_NUM_SCALE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b([0-9]+(?:,+[0-9]+)*(?:\.[0-9]+)?)(?:\s*(crores?|crs?|lakhs?|lacs?|millions?|mn|thousands?|k))?\b",
    )
    .expect("valid static regex")
});

const GENERIC_EXAM_STOPWORDS: &[&str] = &[
    "the",
    "this",
    "that",
    "these",
    "those",
    "such",
    "said",
    "above",
    "aforesaid",
    "aforementioned",
    "following",
    "below",
    "mentioned",
    "herein",
    "thereof",
    "same",
    "it",
    "its",
    "their",
    "our",
    "all",
    "any",
    "each",
    "other",
    "another",
    "separately",
    "meanwhile",
    "further",
    "furthermore",
    "however",
    "accordingly",
    "therefore",
    "consequently",
    "hereby",
    "notified",
    "informed",
    "clarified",
    "ordered",
    "decided",
    "announced",
    "declared",
    "published",
    "issued",
    "dated",
    "date",
    "dates",
    "notice",
    "public",
    "official",
    "press",
    "release",
    "corrigendum",
    "addendum",
    "circular",
    "order",
    "memo",
    "memorandum",
    "letter",
    "office",
    "subject",
    "regarding",
    "ref",
    "reference",
    "advt",
    "advertisement",
    "notification",
    "no",
    "number",
    "sl",
    "sr",
    "item",
    "exam",
    "exams",
    "examination",
    "examinations",
    "test",
    "tests",
    "testing",
    "recruitment",
    "selection",
    "process",
    "post",
    "posts",
    "vacancy",
    "vacancies",
    "schedule",
    "scheduled",
    "reschedule",
    "rescheduled",
    "postpone",
    "postponed",
    "cancel",
    "cancelled",
    "canceled",
    "withdraw",
    "withdrawn",
    "delay",
    "delayed",
    "conduct",
    "conducted",
    "conducting",
    "fresh",
    "afresh",
    "revised",
    "original",
    "proposed",
    "upcoming",
    "present",
    "current",
    "new",
    "old",
    "written",
    "online",
    "offline",
    "computer",
    "based",
    "cbt",
    "omr",
    "hybrid",
    "mode",
    "shift",
    "shifts",
    "paper",
    "cycle",
    "stage",
    "phase",
    "session",
    "batch",
    "year",
    "annual",
    "direct",
    "open",
    "common",
    "combined",
    "competitive",
    "limited",
    "departmental",
    "entrance",
    "grade",
    "level",
    "group",
    "category",
    "class",
    "cadre",
    "service",
    "services",
    "board",
    "commission",
    "authority",
    "agency",
    "department",
    "ministry",
    "government",
    "govt",
    "administration",
    "national",
    "union",
    "central",
    "state",
    "ut",
    "india",
    "indian",
    "and",
    "for",
    "with",
    "from",
    "under",
    "into",
    "onto",
    "over",
    "after",
    "before",
    "prior",
    "during",
    "through",
    "across",
    "about",
    "against",
    "between",
    "within",
    "without",
    "among",
    "upon",
    "per",
    "via",
    "has",
    "have",
    "had",
    "been",
    "was",
    "were",
    "are",
    "is",
    "be",
    "will",
    "shall",
    "may",
    "can",
    "would",
    "should",
    "could",
    "not",
    "never",
    "now",
    "also",
    "only",
    "very",
    "more",
    "most",
    "some",
    "many",
    "both",
    "either",
    "neither",
    "while",
    "whereas",
    "although",
    "though",
    "since",
    "because",
    "until",
    "till",
    "unless",
    "when",
    "where",
    "which",
    "who",
    "whom",
    "whose",
    "january",
    "february",
    "march",
    "april",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
    "jan",
    "feb",
    "mar",
    "apr",
    "jun",
    "jul",
    "aug",
    "sep",
    "sept",
    "oct",
    "nov",
    "dec",
    "result",
    "results",
    "merit",
    "list",
    "answer",
    "key",
    "keys",
    "admit",
    "card",
    "centre",
    "centres",
    "center",
    "centers",
    "city",
    "cities",
    "candidates",
    "candidate",
    "students",
    "student",
    "administrative",
    "reasons",
    "reason",
    "immediate",
    "effect",
    "forthwith",
    "smoothly",
    "successfully",
    "flawlessly",
    "regular",
    "basis",
    "entire",
    "whole",
    "full",
    "held",
    "due",
    "unavoidable",
    "circumstances",
    "integrity",
    "sanctity",
    "compromised",
    "leak",
    "leaked",
    "technical",
    "glitch",
    "glitches",
    "unfair",
    "means",
    "total",
    "appeared",
    "registered",
    "enrolled",
    "shortlisted",
    "qualified",
    "of",
    "in",
    "to",
    "on",
    "at",
    "by",
    "as",
    "or",
    "an",
    "a",
];

fn is_generic_exam_word(w: &str) -> bool {
    let trimmed = w.trim_matches(|c: char| !c.is_alphanumeric());
    if trimmed.is_empty()
        || !trimmed.chars().any(|c| c.is_alphabetic())
        || trimmed.chars().count() < 2
    {
        return true;
    }
    GENERIC_EXAM_STOPWORDS.contains(&trimmed)
}

fn tokenize_norm_words(norm: &str) -> Vec<String> {
    norm.split(|c: char| !(c.is_alphanumeric() || c == '-'))
        .map(|s| s.trim_matches('-').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn split_into_clauses(raw_text: &str) -> Vec<String> {
    const NO_SPLIT_ABBREVS: &[&str] = &[
        "no", "sr", "sl", "dr", "mr", "mrs", "ms", "dt", "ref", "advt", "govt", "dept", "sec",
        "para", "art", "ltd", "pvt", "rs", "etc", "viz", "vs", "st", "mt", "s.o", "o.a", "w.e.f",
    ];
    let mut clauses = Vec::new();
    for raw_line in raw_text.lines() {
        let line = MULTI_SPACE_RE
            .replace_all(raw_line.trim(), " ")
            .into_owned();
        if line.is_empty() {
            continue;
        }
        // First split flattened mid-line numbered items like "... cancelled 2. UPSC ESE ..."
        let bytes = line.as_bytes();
        let mut line_parts: Vec<&str> = Vec::new();
        let mut start = 0usize;
        let mut i = 1usize;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() && bytes[i - 1] == b' ' && i > start + 8 {
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_digit() && j - i < 2 {
                    j += 1;
                }
                if j + 2 < bytes.len()
                    && (bytes[j] == b'.' || bytes[j] == b')')
                    && bytes[j + 1] == b' '
                    && (bytes[j + 2].is_ascii_uppercase() || bytes[j + 2] == b'(')
                {
                    let seg = line[start..i].trim();
                    if !seg.is_empty() {
                        line_parts.push(seg);
                    }
                    start = i;
                    i = j + 2;
                    continue;
                }
            }
            i += 1;
        }
        let tail = line[start..].trim();
        if !tail.is_empty() {
            line_parts.push(tail);
        }

        // Next split each part into sentences and major clause separators.
        for part in line_parts {
            let pbytes = part.as_bytes();
            let mut s_start = 0usize;
            let mut idx = 0usize;
            while idx < pbytes.len() {
                let ch = pbytes[idx];
                if (ch == b'.' || ch == b'!' || ch == b'?')
                    && idx + 1 < pbytes.len()
                    && pbytes[idx + 1] == b' '
                {
                    let before = &part[s_start..idx];
                    let last_tok = before
                        .split_whitespace()
                        .next_back()
                        .unwrap_or("")
                        .trim_matches(|c: char| !c.is_alphanumeric() && c != '.');
                    let last_low = last_tok.to_ascii_lowercase();
                    let is_list_num = last_tok.len() <= 2
                        && !last_tok.is_empty()
                        && last_tok.chars().all(|c| c.is_ascii_digit())
                        && before.trim() == last_tok;
                    let is_abbrev = last_tok.len() <= 1
                        || is_list_num
                        || NO_SPLIT_ABBREVS.contains(&last_low.as_str())
                        || (last_tok.len() <= 3 && last_tok.contains('.'));
                    if !is_abbrev && before.trim().len() >= 10 {
                        let sent = part[s_start..=idx].trim();
                        if !sent.is_empty() {
                            clauses.push(sent.to_string());
                        }
                        s_start = idx + 2;
                        idx += 2;
                        continue;
                    }
                } else if ch == b';' && idx + 1 < pbytes.len() && pbytes[idx + 1] == b' ' {
                    let left = part[s_start..idx].trim();
                    let right = part[idx + 2..].trim();
                    if left.len() >= 12 && right.len() >= 12 {
                        clauses.push(left.to_string());
                        s_start = idx + 2;
                        idx += 2;
                        continue;
                    }
                }
                idx += 1;
            }
            let rem = part[s_start..].trim();
            if !rem.is_empty() {
                clauses.push(rem.to_string());
            }
        }
    }

    // Split contrast clauses ("While X is cancelled, Y was conducted..." / "..., whereas ...")
    let mut final_clauses = Vec::with_capacity(clauses.len());
    for clause in clauses {
        let lower = clause.to_ascii_lowercase();
        let mut split_done = false;
        for sep in [", whereas ", ", while ", ", however, "] {
            if let Some(pos) = lower.find(sep) {
                let left = clause[..pos].trim();
                let right = clause[pos + sep.len()..].trim();
                if left.len() >= 12 && right.len() >= 12 {
                    final_clauses.push(left.to_string());
                    final_clauses.push(right.to_string());
                    split_done = true;
                    break;
                }
            }
        }
        if !split_done && (lower.starts_with("while ") || lower.starts_with("whereas ")) {
            if let Some(pos) = clause.find(", ") {
                let left = clause[..pos].trim();
                let right = clause[pos + 2..].trim();
                if left.len() >= 15 && right.len() >= 12 {
                    final_clauses.push(left.to_string());
                    final_clauses.push(right.to_string());
                    split_done = true;
                }
            }
        }
        if !split_done {
            final_clauses.push(clause);
        }
    }
    final_clauses
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExamStage {
    Prelim,
    Main,
    Tier1,
    Tier2,
    Paper1,
    Paper2,
}

fn detect_exam_stages(norm: &str) -> Vec<ExamStage> {
    let mut out = Vec::new();
    let has = |tok: &str| match_token_in_norm(tok, norm).is_some();
    if has("preliminary") || has("prelims") || has("prelim") {
        out.push(ExamStage::Prelim);
    }
    if has("main examination") || has("mains") || has("(main)") || has("main exam") {
        out.push(ExamStage::Main);
    }
    if has("tier-i") || has("tier i") || has("tier-1") || has("tier 1") {
        out.push(ExamStage::Tier1);
    }
    if has("tier-ii") || has("tier ii") || has("tier-2") || has("tier 2") {
        out.push(ExamStage::Tier2);
    }
    if has("paper-i") || has("paper i") || has("paper-1") || has("paper 1") {
        out.push(ExamStage::Paper1);
    }
    if has("paper-ii") || has("paper ii") || has("paper-2") || has("paper 2") {
        out.push(ExamStage::Paper2);
    }
    out
}

fn stages_conflict(target_stages: &[ExamStage], clause_stages: &[ExamStage]) -> bool {
    if target_stages.is_empty() || clause_stages.is_empty() {
        return false;
    }
    let pairs = [
        (ExamStage::Prelim, ExamStage::Main),
        (ExamStage::Tier1, ExamStage::Tier2),
        (ExamStage::Paper1, ExamStage::Paper2),
    ];
    for &(a, b) in &pairs {
        if target_stages.contains(&a)
            && !target_stages.contains(&b)
            && clause_stages.contains(&b)
            && !clause_stages.contains(&a)
        {
            return true;
        }
        if target_stages.contains(&b)
            && !target_stages.contains(&a)
            && clause_stages.contains(&a)
            && !clause_stages.contains(&b)
        {
            return true;
        }
    }
    false
}

struct ExamScopeAnchors {
    primary_phrases: Vec<String>,
    distinctive_words: Vec<String>,
    all_target_words: Vec<String>,
    authority_words: Vec<String>,
    distinctive_outcome_tokens: Vec<String>,
    target_stages: Vec<ExamStage>,
}

impl ExamScopeAnchors {
    fn build(
        exam_name: &str,
        exam_slug: &str,
        cycle_or_stage: &str,
        authority: &str,
        outcome_tokens: &[String],
    ) -> Self {
        let norm_exam = norm_search(exam_name);
        let norm_cycle = norm_search(cycle_or_stage);
        let norm_auth = norm_search(authority);

        let mut authority_words: Vec<String> = tokenize_norm_words(&norm_auth)
            .into_iter()
            .filter(|w| !is_generic_exam_word(w))
            .collect();
        authority_words.sort();
        authority_words.dedup();

        let mut primary_phrases: Vec<String> = Vec::new();
        let mut push_phrase = |raw: &str| {
            let p = norm_search(raw);
            if p.len() < 3 || PURE_DATE_OR_NUM_RE.is_match(&p) {
                return;
            }
            let p_words: Vec<String> = tokenize_norm_words(&p)
                .into_iter()
                .filter(|w| !is_generic_exam_word(w))
                .collect();
            if p_words.is_empty() {
                return;
            }
            // Never allow a bare authority acronym/word alone (e.g., "upsc", "ssc", "ibps") as
            // a primary exam phrase — shared authority notices print it on every exam's line.
            if p_words.len() == 1 && authority_words.contains(&p_words[0]) {
                return;
            }
            if !primary_phrases.contains(&p) {
                primary_phrases.push(p);
            }
        };

        if norm_exam != "public examination" {
            push_phrase(exam_name);
            // Core title before em-dash / en-dash / colon / parenthetical
            for sep in ["—", "–", " - ", ":"] {
                if let Some((head, _)) = exam_name.split_once(sep) {
                    push_phrase(head);
                }
            }
            // Parenthetical/bracketed acronyms or short exam names inside exam_name
            for caps in PAREN_CONTENT_RE.captures_iter(exam_name) {
                if let Some(m) = caps.get(1) {
                    let inner = m.as_str().trim();
                    if inner.chars().count() >= 3 && !PURE_DATE_OR_NUM_RE.is_match(inner) {
                        push_phrase(inner);
                    }
                }
            }
            // Hyphenated compound exam identifiers like UGC-NET, NEET-UG, JEE-Main, CSIR-NET
            for tok in tokenize_norm_words(&norm_exam) {
                if tok.contains('-')
                    && tok.chars().count() >= 4
                    && tok.chars().any(|c| c.is_alphabetic())
                    && !is_generic_exam_word(&tok)
                {
                    push_phrase(&tok);
                    push_phrase(&tok.replace('-', " "));
                }
            }
        }
        let slug_phrase = exam_slug.replace('-', " ");
        if slug_phrase.split_whitespace().count() >= 2 {
            push_phrase(&slug_phrase);
        }

        let mut all_exam_words: Vec<String> = Vec::new();
        for tok in tokenize_norm_words(&norm_exam) {
            if !is_generic_exam_word(&tok) {
                all_exam_words.push(tok.clone());
                if tok.contains('-') {
                    for sub in tok.split('-') {
                        if !is_generic_exam_word(sub) {
                            all_exam_words.push(sub.to_string());
                        }
                    }
                }
            }
        }
        all_exam_words.sort();
        all_exam_words.dedup();

        // Remove words that belong solely to the conducting authority if other exam words remain.
        let non_auth_words: Vec<String> = all_exam_words
            .iter()
            .filter(|w| !authority_words.contains(w))
            .cloned()
            .collect();
        let distinctive_words = if non_auth_words.is_empty() {
            all_exam_words.clone()
        } else {
            non_auth_words
        };

        let mut all_target_words = all_exam_words;
        for tok in tokenize_norm_words(&norm_cycle) {
            if !is_generic_exam_word(&tok) && !all_target_words.contains(&tok) {
                all_target_words.push(tok);
            }
        }

        let mut distinctive_outcome_tokens = Vec::new();
        for tok in outcome_tokens {
            let nt = norm_search(tok);
            if nt.len() < 3 || PURE_DATE_OR_NUM_RE.is_match(&nt) {
                continue;
            }
            let non_gen: Vec<String> = tokenize_norm_words(&nt)
                .into_iter()
                .filter(|w| !is_generic_exam_word(w) && !authority_words.contains(w))
                .collect();
            if !non_gen.is_empty() && !distinctive_outcome_tokens.contains(&nt) {
                distinctive_outcome_tokens.push(nt);
            }
        }

        let combined_stage_src = format!("{norm_exam} {norm_cycle}");
        let target_stages = detect_exam_stages(&combined_stage_src);

        Self {
            primary_phrases,
            distinctive_words,
            all_target_words,
            authority_words,
            distinctive_outcome_tokens,
            target_stages,
        }
    }

    fn is_known_or_generic_token(&self, low_tok: &str) -> bool {
        if is_generic_exam_word(low_tok) {
            return true;
        }
        if self.all_target_words.iter().any(|w| w == low_tok)
            || self.authority_words.iter().any(|w| w == low_tok)
        {
            return true;
        }
        low_tok.contains('-')
            && low_tok.split('-').all(|sub| {
                is_generic_exam_word(sub)
                    || self.all_target_words.iter().any(|w| w == sub)
                    || self.authority_words.iter().any(|w| w == sub)
            })
    }

    fn unit_mentions_target(&self, raw_u: &str, norm_u: &str) -> bool {
        let clause_stages = detect_exam_stages(norm_u);
        if stages_conflict(&self.target_stages, &clause_stages) {
            return false;
        }
        if self
            .primary_phrases
            .iter()
            .any(|p| match_token_in_norm(p, norm_u).is_some())
        {
            return true;
        }
        if !self.distinctive_words.is_empty() {
            let hits = self
                .distinctive_words
                .iter()
                .filter(|w| match_token_in_norm(w, norm_u).is_some())
                .count();
            let needed = if self.distinctive_words.len() == 1 {
                1
            } else {
                2
            };
            if hits >= needed {
                return true;
            }
        }
        self.distinctive_outcome_tokens
            .iter()
            .any(|t| match_token_in_norm(t, norm_u).is_some())
            && !self.unit_names_other_exam(raw_u, norm_u)
    }

    fn unit_names_other_exam(&self, raw_u: &str, norm_u: &str) -> bool {
        const NP_BOUNDARY_WORDS: &[&str] = &[
            "the",
            "this",
            "that",
            "these",
            "those",
            "a",
            "an",
            "such",
            "its",
            "their",
            "our",
            "for",
            "of",
            "in",
            "on",
            "at",
            "to",
            "by",
            "from",
            "with",
            "during",
            "after",
            "before",
            "regarding",
            "about",
            "due",
            "under",
            "into",
            "across",
            "among",
            "between",
            "through",
            "against",
            "without",
            "upon",
            "via",
            "was",
            "were",
            "is",
            "are",
            "be",
            "been",
            "has",
            "have",
            "had",
            "appeared",
            "registered",
            "enrolled",
            "shortlisted",
            "qualified",
            "conducted",
            "held",
            "scheduled",
            "cancelled",
            "canceled",
            "postponed",
            "rescheduled",
            "withdrawn",
            "delayed",
            "separately",
            "meanwhile",
            "however",
            "accordingly",
            "therefore",
            "consequently",
            "further",
            "furthermore",
            "additionally",
            "subsequently",
        ];

        let clause_stages = detect_exam_stages(norm_u);
        if stages_conflict(&self.target_stages, &clause_stages) {
            return true;
        }

        // Detect ALL-CAPS notices so capitalized generic prose is not misclassified as proper nouns.
        let (alpha_words, all_upper_words) =
            raw_u
                .split_whitespace()
                .fold((0usize, 0usize), |(a, u), tok| {
                    let cleaned = tok.trim_matches(|c: char| !c.is_alphabetic());
                    if cleaned.chars().count() >= 2 && cleaned.chars().all(|c| c.is_alphabetic()) {
                        let is_upper = cleaned.chars().all(|c| !c.is_lowercase());
                        (a + 1, u + usize::from(is_upper))
                    } else {
                        (a, u)
                    }
                });
        let is_all_caps_unit = alpha_words >= 4 && all_upper_words * 10 >= alpha_words * 7;

        let is_other_exam_token = |raw_tok: &str| -> bool {
            let cleaned = raw_tok.trim_matches(|c: char| !(c.is_alphanumeric() || c == '-'));
            if cleaned.chars().count() < 2 || !cleaned.chars().any(|c| c.is_alphabetic()) {
                return false;
            }
            let low = cleaned.to_ascii_lowercase();
            if self.is_known_or_generic_token(&low) {
                return false;
            }
            if is_all_caps_unit {
                return true;
            }
            // In mixed-case prose, require capitalized proper noun or uppercase acronym (including hyphenated subparts).
            cleaned
                .split('-')
                .any(|sub| sub.chars().next().is_some_and(|c| c.is_uppercase()))
        };

        let scan_modifier_window = |before: &str| -> bool {
            let clause_tail = before.rsplit([':', ';', '.']).next().unwrap_or(before);
            let mut inspected = 0usize;
            for raw_tok in clause_tail.split_whitespace().rev() {
                let cleaned = raw_tok.trim_matches(|c: char| !(c.is_alphanumeric() || c == '-'));
                let low = cleaned.to_ascii_lowercase();
                if NP_BOUNDARY_WORDS.contains(&low.as_str()) {
                    break;
                }
                if is_other_exam_token(raw_tok) {
                    return true;
                }
                inspected += 1;
                if inspected >= 6 {
                    break;
                }
            }
            false
        };

        // 1. Check proper-noun/acronym modifiers directly preceding an exam noun.
        for m in EXAM_NOUN_ANCHOR_RE.find_iter(raw_u) {
            if scan_modifier_window(&raw_u[..m.start()]) {
                return true;
            }
        }

        // 2. Check subject phrases preceding a disruption verb ONLY when no anaphoric exam noun
        //    already appeared in the subject (e.g. "CSIR-NET 2024 is hereby cancelled", while keeping
        //    "The examination held on 18 June 2024 is hereby cancelled").
        for m in EXAM_DISRUPTION_VERB_RE.find_iter(raw_u) {
            let before = &raw_u[..m.start()];
            let clause_tail = before.rsplit([':', ';', '.']).next().unwrap_or(before);
            if EXAM_NOUN_ANCHOR_RE.is_match(clause_tail) {
                continue;
            }
            if scan_modifier_window(clause_tail) {
                return true;
            }
        }

        false
    }
}

fn scope_text_for_exam(
    segments: &[TextSegment],
    page_hint: Option<u32>,
    tokens: &[String],
    exam_name: &str,
    exam_slug: &str,
    cycle_or_stage: &str,
    authority: &str,
) -> String {
    if segments.is_empty() {
        return String::new();
    }

    let norm_tokens: Vec<String> = tokens
        .iter()
        .map(|t| norm_search(t))
        .filter(|t| !t.is_empty())
        .collect();

    // Step 1: Segment/page-level scoping.
    let selected_segments: Vec<&TextSegment> = if segments.len() > 1 {
        let page_only: Vec<&TextSegment> = page_hint
            .map(|pg| {
                segments
                    .iter()
                    .filter(|s| s.page == Some(pg))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let page_covers_all_tokens = !page_only.is_empty() && {
            let page_combined = page_only
                .iter()
                .map(|s| s.norm_text.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            norm_tokens
                .iter()
                .all(|t| match_token_in_norm(t, &page_combined).is_some())
        };
        if page_covers_all_tokens {
            page_only
        } else {
            let hit_segs: Vec<&TextSegment> = segments
                .iter()
                .filter(|s| {
                    norm_tokens
                        .iter()
                        .any(|t| match_token_in_norm(t, &s.norm_text).is_some())
                })
                .collect();
            if hit_segs.is_empty() {
                segments.iter().collect()
            } else {
                hit_segs
            }
        }
    } else {
        segments.iter().collect()
    };

    // Step 2: Within-segment clause/unit scoping so another exam's cancellation in a shared
    // notice never leaks into the target exam's cross-check.
    let anchors = ExamScopeAnchors::build(exam_name, exam_slug, cycle_or_stage, authority, tokens);

    let mut all_units: Vec<String> = Vec::new();
    for seg in &selected_segments {
        all_units.extend(split_into_clauses(&seg.raw_text));
    }
    if all_units.len() <= 1 {
        return selected_segments
            .iter()
            .map(|s| s.raw_text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
    }

    let norms: Vec<String> = all_units.iter().map(|u| norm_search(u)).collect();
    let target_flags: Vec<bool> = all_units
        .iter()
        .zip(norms.iter())
        .map(|(u, n)| anchors.unit_mentions_target(u, n))
        .collect();

    if !target_flags.iter().any(|&f| f) {
        // Notice does not print the exam's distinctive name in any clause; keep the
        // Step-1 page-scoped text so generic single-exam notices are still cross-checked.
        return selected_segments
            .iter()
            .map(|s| s.raw_text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
    }

    let mut scoped: Vec<&str> = Vec::new();
    let mut in_target_scope = false;
    for (i, unit) in all_units.iter().enumerate() {
        if target_flags[i] {
            in_target_scope = true;
            scoped.push(unit.as_str());
        } else {
            let starts_list = LIST_ITEM_PREFIX_RE.is_match(norms[i].trim_start());
            if starts_list || anchors.unit_names_other_exam(unit, &norms[i]) {
                in_target_scope = false;
            } else if in_target_scope {
                scoped.push(unit.as_str());
            }
        }
    }

    if scoped.is_empty() {
        selected_segments
            .iter()
            .map(|s| s.raw_text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        scoped.join("\n")
    }
}

#[derive(Debug, Clone)]
struct TextSegment {
    doc_role: &'static str,
    locator: String,
    page: Option<u32>,
    raw_text: String,
    norm_text: String,
}

#[derive(Debug, Clone)]
struct TokenVerification {
    total_chars: usize,
    all_matched: bool,
    matched_tokens: Vec<String>,
    missing_tokens: Vec<String>,
    best_doc_role: &'static str,
    best_locator: String,
    best_page: Option<u32>,
    excerpt: String,
}

fn audit_window_start() -> Option<NaiveDate> {
    NaiveDate::from_ymd_opt(2023, 11, 28)
}

fn audit_window_end() -> Option<NaiveDate> {
    NaiveDate::from_ymd_opt(2026, 11, 28)
}

fn event_window_start() -> Option<NaiveDate> {
    NaiveDate::from_ymd_opt(2023, 11, 1)
}

fn event_window_end() -> Option<NaiveDate> {
    NaiveDate::from_ymd_opt(2027, 6, 30)
}

fn disruption_type_rule(disruption_type: &str) -> &'static str {
    match disruption_type {
        "cancelled_after_conduct" => "P9-CANCELLED-AFTER-CONDUCT",
        "postponed" => "P9-POSTPONED",
        "rescheduled" => "P9-RESCHEDULED",
        "delayed" => "P9-DELAYED",
        "cancelled_before_conduct" => "P9-CANCELLED-BEFORE-CONDUCT",
        "partial_reexam_or_glitch" => "P9-PARTIAL-REEXAM-OR-GLITCH",
        _ => "",
    }
}

fn disruption_type_label(disruption_type: &str) -> &'static str {
    match disruption_type {
        "cancelled_after_conduct" => "Took Exam, Then Cancelled",
        "postponed" => "Postponed",
        "rescheduled" => "Rescheduled",
        "delayed" => "Delayed",
        "cancelled_before_conduct" => "Cancelled Before Conduct",
        "partial_reexam_or_glitch" => "Technical Glitch / Partial Re-Exam",
        "flawless_conduct" => "Conducted Flawlessly (Cleared)",
        _ => "Examination Conduct Disruption",
    }
}

fn reason_category_label(reason: &str) -> &str {
    match reason {
        "paper_integrity_compromise" => "Paper Integrity / Question Security Safeguard",
        "administrative_or_logistical" => "Administrative or Logistical Reasons",
        "technical_or_cbt_glitch" => "Technical or CBT Server Glitch",
        "election_or_calendar_clash" => "Election Schedule or Calendar Clash",
        "weather_or_disaster" => "Severe Weather or Natural Disaster",
        "judicial_or_policy_review" => "Judicial Order or Policy Review",
        "none_flawless" => "None (Conducted as Scheduled)",
        other => other,
    }
}

fn is_invisible_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

fn nfkc_compat_fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if is_invisible_format_char(ch) {
            continue;
        }
        match ch {
            '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => {
                out.push(' ');
            }
            '\u{FB00}' => out.push_str("ff"),
            '\u{FB01}' => out.push_str("fi"),
            '\u{FB02}' => out.push_str("fl"),
            '\u{FB03}' => out.push_str("ffi"),
            '\u{FB04}' => out.push_str("ffl"),
            '\u{FB05}' | '\u{FB06}' => out.push_str("st"),
            '\u{FF01}'..='\u{FF5E}' => {
                if let Some(ascii) = char::from_u32(ch as u32 - 0xFEE0) {
                    out.push(ascii);
                } else {
                    out.push(ch);
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

fn neutral_text(text: &str) -> String {
    sanitize_external_neutrality_text(text)
}

fn safe_https_url(val: Option<&Value>) -> String {
    let Some(raw) = value_as_nonempty_str(val) else {
        return String::new();
    };
    validate_safe_http_url_opts(&raw, true, false, 2048).unwrap_or_default()
}

#[cfg(test)]
fn truncate_chars_with_ellipsis(text: &str, max_len: usize) -> String {
    truncate_scrubbed_then_neutralize(text, max_len, true)
}

fn truncate_chars(text: &str, max_len: usize) -> String {
    truncate_scrubbed_then_neutralize(text, max_len, false)
}

fn clean_exam_text(val: Option<&Value>, max_len: Option<usize>) -> String {
    let raw = match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Some(other) => other.to_string(),
    };
    clean_exam_str(&raw, max_len)
}

fn clean_exam_str(raw: &str, max_len: Option<usize>) -> String {
    let c1 = CTRL_CHARS_RE.replace_all(raw, " ");
    let c2 = MULTI_SPACE_RE.replace_all(&c1, " ");
    let trimmed = c2.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let processed = match max_len {
        Some(limit) => truncate_scrubbed_then_neutralize(trimmed, limit, true),
        None => neutral_text(&scrub_pii(trimmed)),
    };
    let collapsed = MULTI_SPACE_RE.replace_all(&processed, " ");
    collapsed.trim().to_string()
}

fn canonical_key(name: &str, max_len: usize) -> String {
    let replaced = name.replace('&', " and ");
    let lower = MULTI_SPACE_RE
        .replace_all(&replaced, " ")
        .trim()
        .to_lowercase();
    let alnum = NON_ALNUM_SPACE_RE.replace_all(&lower, " ");
    let collapsed = MULTI_SPACE_RE.replace_all(&alnum, " ");
    let slug = collapsed.trim().replace(' ', "-");
    let clipped: String = slug.chars().take(max_len).collect();
    clipped.trim_matches('-').to_string()
}

fn parse_iso_date(val: Option<&Value>) -> Option<NaiveDate> {
    let raw = match val {
        Some(Value::String(s)) => s.trim(),
        _ => return None,
    };
    if !ISO_DATE_RE.is_match(raw) {
        return None;
    }
    NaiveDate::parse_from_str(raw, "%Y-%m-%d").ok()
}

fn month_name_to_num(raw: &str) -> Option<u32> {
    let low = raw.trim_end_matches('.').to_ascii_lowercase();
    if low.starts_with("jan") {
        Some(1)
    } else if low.starts_with("feb") {
        Some(2)
    } else if low.starts_with("mar") {
        Some(3)
    } else if low.starts_with("apr") {
        Some(4)
    } else if low == "may" {
        Some(5)
    } else if low.starts_with("jun") {
        Some(6)
    } else if low.starts_with("jul") {
        Some(7)
    } else if low.starts_with("aug") {
        Some(8)
    } else if low.starts_with("sep") {
        Some(9)
    } else if low.starts_with("oct") {
        Some(10)
    } else if low.starts_with("nov") {
        Some(11)
    } else if low.starts_with("dec") {
        Some(12)
    } else {
        None
    }
}

fn extract_p9_ref_dates(text: &str) -> Vec<NaiveDate> {
    let cleaned = P9_REF_ORDINAL_RE.replace_all(text, "$1");
    let mut dates = Vec::new();
    for caps in P9_REF_ISO_RE.captures_iter(&cleaned) {
        if let (Some(y), Some(m), Some(d)) = (
            caps.get(1).and_then(|v| v.as_str().parse::<i32>().ok()),
            caps.get(2).and_then(|v| v.as_str().parse::<u32>().ok()),
            caps.get(3).and_then(|v| v.as_str().parse::<u32>().ok()),
        ) {
            if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                dates.push(dt);
            }
        }
    }
    for caps in P9_REF_DMY_NUM_RE.captures_iter(&cleaned) {
        if let (Some(d), Some(m), Some(y)) = (
            caps.get(1).and_then(|v| v.as_str().parse::<u32>().ok()),
            caps.get(2).and_then(|v| v.as_str().parse::<u32>().ok()),
            caps.get(3).and_then(|v| v.as_str().parse::<i32>().ok()),
        ) {
            if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                dates.push(dt);
            }
        }
    }
    for caps in P9_REF_D_MON_Y_RE.captures_iter(&cleaned) {
        if let (Some(d), Some(m), Some(y)) = (
            caps.get(1).and_then(|v| v.as_str().parse::<u32>().ok()),
            caps.get(2).and_then(|v| month_name_to_num(v.as_str())),
            caps.get(3).and_then(|v| v.as_str().parse::<i32>().ok()),
        ) {
            if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                dates.push(dt);
            }
        }
    }
    for caps in P9_REF_MON_D_Y_RE.captures_iter(&cleaned) {
        if let (Some(m), Some(d), Some(y)) = (
            caps.get(1).and_then(|v| month_name_to_num(v.as_str())),
            caps.get(2).and_then(|v| v.as_str().parse::<u32>().ok()),
            caps.get(3).and_then(|v| v.as_str().parse::<i32>().ok()),
        ) {
            if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                dates.push(dt);
            }
        }
    }
    dates
}

// Scale the decimal before converting it to an exact integer. Relative
// rounding can turn 4.99 lakh into a claim of 500,000 and change severity.
fn printed_count(number: &str, unit: Option<&str>) -> Option<i64> {
    let exponent = match unit.unwrap_or("").to_ascii_lowercase().as_str() {
        "crore" | "crores" | "cr" | "crs" => 7,
        "million" | "millions" | "mn" => 6,
        "lakh" | "lakhs" | "lac" | "lacs" => 5,
        "thousand" | "thousands" | "k" => 3,
        "" => 0,
        _ => return None,
    };
    to_int_opt(Some(&Value::String(format!("{number}e{exponent}"))))
}

fn mask_dates_and_times(text: &str) -> String {
    let folded = nfkc_compat_fold(text);
    let normalized = DASH_VARIANTS_RE.replace_all(&folded, "-");
    // Leave a separator when masking a date. Removing it completely could
    // attach an adjacent number to a label on the other side of the date.
    // Mask full month-name dates (including optional ordinal suffixes like
    // "June 18th, 2024" or "18th June, 2024") BEFORE standalone ordinals so
    // replacing "18th" cannot leave the year unmasked as a spurious number.
    let s1 = P9_REF_ISO_RE.replace_all(&normalized, " | ");
    let s2 = P9_REF_DMY_NUM_RE.replace_all(&s1, " | ");
    let s3 = P9_REF_D_MON_Y_RE.replace_all(&s2, " | ");
    let s4 = P9_REF_MON_D_Y_RE.replace_all(&s3, " | ");
    let s5 = P9_REF_ORDINAL_RE.replace_all(&s4, " | ");
    TIME_SPAN_RE.replace_all(&s5, " | ").into_owned()
}

fn verify_delay_days(delay_days: i64, text: &str) -> bool {
    if delay_days <= 0 {
        return false;
    }
    let masked = mask_dates_and_times(text);
    for caps in DELAY_DURATION_RE.captures_iter(&masked) {
        let Some(num_m) = caps.get(1) else { continue };
        let Some(unit_m) = caps.get(2) else { continue };
        let start = num_m.start();
        let end = unit_m.end();
        if masked[..start].ends_with(['.', '/', '-', ',']) {
            continue;
        }
        let Some(n) = printed_count(num_m.as_str(), None) else {
            continue;
        };
        let factor = if unit_m.as_str().starts_with(['w', 'W']) {
            7
        } else {
            1
        };
        if n.checked_mul(factor) != Some(delay_days) {
            continue;
        }
        // Enforce sentence-scoped delay context and reject boilerplate durations
        // (age, experience, admit card validity, objection/within/prior windows).
        let mut ctx_start = start.saturating_sub(140);
        while ctx_start < start && !masked.is_char_boundary(ctx_start) {
            ctx_start += 1;
        }
        if let Some(rel_sep) = masked[ctx_start..start].rfind(['.', ';', '\n']) {
            ctx_start += rel_sep + 1;
        }
        let mut ctx_end = (end + 140).min(masked.len());
        while ctx_end > end && !masked.is_char_boundary(ctx_end) {
            ctx_end -= 1;
        }
        if let Some(rel_sep) = masked[end..ctx_end].find(['.', ';', '\n']) {
            ctx_end = end + rel_sep;
        }
        let local_before = &masked[ctx_start..start];
        let local_after = &masked[end..ctx_end];
        if NON_DELAY_BOILERPLATE_PREFIX_RE.is_match(local_before)
            || NON_DELAY_BOILERPLATE_SUFFIX_RE.is_match(local_after)
        {
            continue;
        }
        if (DELAY_BEFORE_RE.is_match(local_before) || DELAY_AFTER_RE.is_match(local_after))
            && !NON_DELAY_BEFORE_RE.is_match(local_before)
            && !NON_DELAY_AFTER_RE.is_match(local_after)
        {
            return true;
        }
    }
    false
}

fn verify_affected_candidates(count: i64, text: &str) -> bool {
    if count <= 0 {
        return false;
    }
    let masked = mask_dates_and_times(text);
    for caps in CANDIDATE_NUM_SCALE_RE.captures_iter(&masked) {
        if printed_count(&caps[1], caps.get(2).map(|u| u.as_str())) != Some(count) {
            continue;
        }
        let found = caps.get(0).unwrap();
        let before = &masked[..found.start()];
        let after = &masked[found.end()..];
        let prefix = &before[before.ceil_char_boundary(before.len().saturating_sub(160))..];
        let suffix = &after[..after.floor_char_boundary(140)];
        if prefix.ends_with(['.', '-', ','])
            || suffix.starts_with('-')
            || suffix
                .strip_prefix(['.', ':'])
                .is_some_and(|s| s.starts_with(char::is_alphanumeric))
            || NON_CANDIDATE_PREFIX_RE.is_match(prefix)
            || NON_CANDIDATE_SUFFIX_RE.is_match(suffix)
        {
            continue;
        }
        if let Some(phrase) = CANDIDATE_PHRASE_RE.find(suffix) {
            if !NON_CANDIDATE_SUFFIX_RE.is_match(&suffix[phrase.end()..]) {
                return true;
            }
        } else if CANDIDATE_LABEL_RE.is_match(prefix) {
            return true;
        }
    }
    false
}

fn norm_search(text: &str) -> String {
    let nfkc = nfkc_compat_fold(text);
    let d = DASH_VARIANTS_RE.replace_all(&nfkc, "-");
    let qs = QUOTE_SINGLE_RE.replace_all(&d, "'");
    let qd = QUOTE_DOUBLE_RE.replace_all(&qs, "\"");
    let ctrl = CTRL_CHARS_RE.replace_all(&qd, " ");
    let collapsed = MULTI_SPACE_RE.replace_all(&ctrl, " ");
    collapsed.trim().to_lowercase()
}

fn is_valid_evidence_token(norm_tok: &str) -> bool {
    norm_tok.chars().count() >= 3 && norm_tok.chars().filter(|c| c.is_alphanumeric()).count() >= 2
}

/// Find the byte span of `norm_tok` inside `norm_text`, enforcing alphanumeric word boundaries
/// on leading/trailing alphanumeric edges (matching Python `(?<![^\W_])` / `(?![^\W_])`).
fn match_token_in_norm(norm_tok: &str, norm_text: &str) -> Option<(usize, usize)> {
    if norm_tok.is_empty() || norm_text.is_empty() {
        return None;
    }
    let need_prefix = norm_tok.chars().next().is_some_and(|c| c.is_alphanumeric());
    let need_suffix = norm_tok
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric());

    let mut offset = 0usize;
    while offset <= norm_text.len() {
        let haystack = &norm_text[offset..];
        let rel = haystack.find(norm_tok)?;
        let start = offset + rel;
        let end = start + norm_tok.len();

        let prefix_ok = !need_prefix
            || norm_text[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
        let suffix_ok = !need_suffix
            || norm_text[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric());
        if prefix_ok && suffix_ok {
            return Some((start, end));
        }

        // Advance past the first character of this match to search further.
        let step = norm_text[start..]
            .chars()
            .next()
            .map(|c| c.len_utf8())
            .unwrap_or(1);
        offset = start + step;
    }
    None
}

fn indian_fy_from_date(dt: Option<NaiveDate>) -> String {
    let Some(d) = dt else {
        return "Unspecified".to_string();
    };
    let fy_start = if d.month() >= 4 {
        d.year()
    } else {
        d.year() - 1
    };
    format!("FY{}-{:02}", fy_start, (fy_start + 1).rem_euclid(100))
}

fn parse_optional_nonneg_int(val: Option<&Value>, max_val: i64) -> Option<i64> {
    to_int_opt(val).filter(|n| (0..=max_val).contains(n))
}

fn value_as_nonempty_str(val: Option<&Value>) -> Option<String> {
    match val {
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn lookup_path<'a>(rec: &'a Record, key: &str) -> Option<&'a Value> {
    if key.is_empty() {
        return None;
    }
    if let Some(v) = rec.get(key) {
        return Some(v);
    }
    if key.contains('.') {
        let mut parts = key.split('.');
        let first = parts.next()?;
        let mut cur = rec.get(first)?;
        for part in parts {
            match cur {
                Value::Object(map) => {
                    cur = map.get(part)?;
                }
                Value::Array(arr) => {
                    let idx = part.parse::<usize>().ok()?;
                    cur = arr.get(idx)?;
                }
                _ => return None,
            }
        }
        return Some(cur);
    }
    None
}

fn is_page_text_record(rec: &Record) -> bool {
    if !rec.contains_key("page") || (!rec.contains_key("raw_text") && !rec.contains_key("text")) {
        return false;
    }
    rec.keys()
        .all(|k| PAGE_RECORD_META_KEYS.contains(&k.as_str()))
}

fn flatten_value_text(val: &Value, depth: usize) -> String {
    if depth > 12 {
        return String::new();
    }
    match val {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr.iter().take(500) {
                let s = flatten_value_text(item, depth + 1);
                if !s.is_empty() {
                    parts.push(s);
                }
            }
            parts.join(" ")
        }
        Value::Object(map) => flatten_record_text(map, depth),
    }
}

fn flatten_record_text(rec: &Record, depth: usize) -> String {
    if depth > 12 {
        return String::new();
    }
    if depth == 0 && is_page_text_record(rec) {
        if let Some(Value::String(s)) = rec.get("raw_text") {
            if !s.trim().is_empty() {
                return s.clone();
            }
        }
        if let Some(Value::String(s)) = rec.get("text") {
            if !s.trim().is_empty() {
                return s.clone();
            }
        }
    }
    let mut parts = Vec::new();
    for (k, v) in rec {
        if SKIP_FLATTEN_KEYS.contains(&k.as_str())
            || matches!(v, Value::Null)
            || matches!(v, Value::String(s) if s.is_empty())
        {
            continue;
        }
        let val_txt = flatten_value_text(v, depth + 1);
        if !val_txt.is_empty() {
            parts.push(format!("{k}: {val_txt}"));
        }
    }
    parts.join(" | ")
}

fn pool_has_field(pool: &[&Record], field: &str) -> bool {
    for row in pool {
        if is_page_text_record(row) {
            continue;
        }
        if let Some(v) = lookup_path(row, field) {
            if !matches!(v, Value::Null) && !matches!(v, Value::String(s) if s.is_empty()) {
                return true;
            }
        }
    }
    false
}

fn value_to_match_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn apply_record_selector<'a>(
    pool: &[&'a Record],
    match_field: &str,
    match_value: &str,
) -> (Vec<&'a Record>, bool) {
    if match_field.is_empty() || match_value.is_empty() {
        return (pool.to_vec(), false);
    }
    let structured_rows: Vec<&'a Record> = pool
        .iter()
        .copied()
        .filter(|r| !is_page_text_record(r))
        .collect();
    if structured_rows.is_empty() {
        return (Vec::new(), true);
    }
    let expected = norm_search(match_value);
    let mut matched = Vec::new();
    for row in structured_rows {
        let Some(raw_val) = lookup_path(row, match_field) else {
            continue;
        };
        if matches!(raw_val, Value::Null) || matches!(raw_val, Value::String(s) if s.is_empty()) {
            continue;
        }
        if norm_search(&value_to_match_string(raw_val)) == expected {
            matched.push(row);
        }
    }
    if matched.is_empty() {
        (Vec::new(), true)
    } else {
        (matched, false)
    }
}

fn crosscheck_disruption_against_evidence(
    disruption_type: &str,
    students_took_exam_before_cancellation: bool,
    evidence_text: Option<&str>,
) -> (&'static str, bool, Option<String>) {
    let resolved_in: &'static str = match disruption_type {
        "cancelled_after_conduct" => "cancelled_after_conduct",
        "postponed" => "postponed",
        "rescheduled" => "rescheduled",
        "delayed" => "delayed",
        "cancelled_before_conduct" => "cancelled_before_conduct",
        "partial_reexam_or_glitch" => "partial_reexam_or_glitch",
        "flawless_conduct" => "flawless_conduct",
        _ => "",
    };
    let Some(ev) = evidence_text else {
        return (resolved_in, false, None);
    };
    if ev.trim().is_empty() {
        return (resolved_in, false, None);
    }

    let norm = norm_search(ev);
    let cleaned = NEGATED_DISRUPTION_RE.replace_all(&norm, " ");
    let has_cancel_withdraw = EXPLICIT_CANCEL_OR_WITHDRAW_RE.is_match(&cleaned);
    let has_postpone_delay = EXPLICIT_POSTPONE_DELAY_RESCHEDULE_RE.is_match(&cleaned);

    if resolved_in == "flawless_conduct" {
        if has_cancel_withdraw || EXPLICIT_ANY_DISRUPTION_RE.is_match(&cleaned) {
            return (
                "__conflict_flawless__",
                true,
                Some("flawless_conduct_conflicts_with_disruption_evidence".to_string()),
            );
        }
        return (resolved_in, false, None);
    }

    if matches!(resolved_in, "delayed" | "postponed" | "rescheduled")
        && !students_took_exam_before_cancellation
        && has_cancel_withdraw
        && !has_postpone_delay
    {
        return (
            "cancelled_before_conduct",
            true,
            Some(format!(
                "declared_{resolved_in}_reclassified_to_cancelled_before_conduct"
            )),
        );
    }

    (resolved_in, false, None)
}

fn evaluate_exam_disruption_rule(
    disruption_type: &str,
    disruption_reason_category: &str,
    students_took_exam_before_cancellation: bool,
    delay_days: Option<i64>,
    affected_candidates_count: Option<i64>,
    is_anchor_case: bool,
    evidence_text: Option<&str>,
) -> (bool, &'static str, &'static str, Vec<String>, Severity) {
    let (resolved_type, conflict_detected, _) = crosscheck_disruption_against_evidence(
        disruption_type,
        students_took_exam_before_cancellation,
        evidence_text,
    );
    if resolved_type == "__conflict_flawless__" {
        return (
            false,
            "",
            "",
            vec!["P9-LABEL-EVIDENCE-CONFLICT".to_string()],
            Severity::Low,
        );
    }

    if resolved_type == "flawless_conduct" || disruption_reason_category == "none_flawless" {
        return (false, "", "", Vec::new(), Severity::Low);
    }

    let rule_triggered = disruption_type_rule(resolved_type);
    if rule_triggered.is_empty() {
        return (false, "", "", Vec::new(), Severity::Low);
    }

    let signal_category = resolved_type;
    let mut triggered_rules = vec![rule_triggered.to_string()];
    if conflict_detected {
        triggered_rules.push("P9-LABEL-EVIDENCE-CONFLICT".to_string());
    }

    if students_took_exam_before_cancellation {
        triggered_rules.push("P9-POST-CONDUCT-CANCELLATION".to_string());
    }
    if disruption_reason_category == "paper_integrity_compromise" {
        triggered_rules.push("P9-PAPER-INTEGRITY-SAFEGUARD".to_string());
    } else if disruption_reason_category == "technical_or_cbt_glitch" {
        triggered_rules.push("P9-CBT-OR-TECHNICAL-GLITCH".to_string());
    }
    if delay_days.is_some_and(|d| d >= PROLONGED_DELAY_DAYS) {
        triggered_rules.push("P9-PROLONGED-DELAY-GE-90D".to_string());
    }
    if affected_candidates_count.is_some_and(|c| c >= LARGE_CANDIDATE_RULE_COHORT) {
        triggered_rules.push("P9-LARGE-CANDIDATE-COHORT-GE-100K".to_string());
    }
    if is_anchor_case {
        triggered_rules.push("P9-ANCHOR-CASE".to_string());
    }

    let severity = if resolved_type == "cancelled_after_conduct"
        || (is_anchor_case && disruption_reason_category == "paper_integrity_compromise")
        || affected_candidates_count.is_some_and(|c| c >= CRITICAL_CANDIDATE_COHORT)
    {
        Severity::Critical
    } else if matches!(
        resolved_type,
        "cancelled_before_conduct" | "partial_reexam_or_glitch"
    ) || disruption_reason_category == "paper_integrity_compromise"
        || delay_days.is_some_and(|d| d >= HIGH_DELAY_DAYS)
        || affected_candidates_count.is_some_and(|c| c >= HIGH_CANDIDATE_COHORT)
        || is_anchor_case
    {
        Severity::High
    } else {
        Severity::Medium
    };

    (
        true,
        rule_triggered,
        signal_category,
        triggered_rules,
        severity,
    )
}

fn split_primary_and_secondary(records: &[Record]) -> (Vec<&Record>, Vec<&Record>, Option<String>) {
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    let mut sec_sha: Option<String> = None;

    for rec in records {
        if record_is_secondary(rec) {
            secondary.push(rec);
            if sec_sha.is_none() {
                if let Some(s) = rec
                    .get("secondary_sha256")
                    .or_else(|| rec.get("observed_sha256"))
                    .or_else(|| rec.get("sha256"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                {
                    sec_sha = Some(s);
                }
            }
        } else {
            primary.push(rec);
        }
    }

    (primary, secondary, sec_sha)
}

fn positive_u32_strict(val: Option<&Value>) -> Option<u32> {
    match val {
        Some(Value::Number(n)) => n
            .as_i64()
            .filter(|&i| i > 0)
            .and_then(|i| u32::try_from(i).ok()),
        _ => None,
    }
}

fn build_segments(pool: &[&Record], doc_role: &'static str) -> Vec<TextSegment> {
    let mut segments = Vec::new();
    for (idx, rec) in pool.iter().enumerate() {
        let raw_text = flatten_record_text(rec, 0);
        let norm_text = norm_search(&raw_text);
        if norm_text.is_empty() {
            continue;
        }
        let page_num = positive_u32_strict(rec.get("page"));
        let locator = if let Some(pg) = page_num {
            let fmt = rec
                .get("source_format")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if fmt == "html" && pg == 1 {
                "html_body".to_string()
            } else {
                format!("page={pg}")
            }
        } else {
            let row_num = positive_u32_strict(rec.get("source_row_index"))
                .map(|n| n as usize)
                .unwrap_or(idx + 1);
            format!("row={row_num}")
        };
        segments.push(TextSegment {
            doc_role,
            locator,
            page: page_num,
            raw_text,
            norm_text,
        });
    }
    segments
}

fn extract_verbatim_window(raw_text: &str, token: &str, window_chars: usize) -> String {
    let c1 = CTRL_CHARS_RE.replace_all(raw_text, " ");
    let compact_raw = MULTI_SPACE_RE.replace_all(&c1, " ").trim().to_string();
    if compact_raw.is_empty() {
        return String::new();
    }
    // Scrub DPDP PII on the full un-sliced segment before window extraction so left-edge
    // anchors ("S/o", "Bank A/c No.") and right-edge tokens are never bisected.
    let scrubbed_full = scrub_pii(&compact_raw);
    let norm_raw = norm_search(&scrubbed_full);
    let norm_tok = norm_search(token);
    let matched = if norm_tok.is_empty() {
        None
    } else {
        match_token_in_norm(&norm_tok, &norm_raw)
    };
    let total_chars = scrubbed_full.chars().count();
    let Some((pos_byte, _)) = matched else {
        return truncate_scrubbed_then_neutralize(&scrubbed_full, window_chars, true);
    };

    let pos_chars = norm_raw[..pos_byte].chars().count();
    let norm_len = norm_raw.chars().count().max(1);
    let ratio = total_chars as f64 / norm_len as f64;
    let approx_start = (pos_chars as f64 * ratio) as usize;
    let half = window_chars / 2;
    let start = approx_start.saturating_sub(half);
    let end = (start + window_chars).min(total_chars);
    let snippet = slice_scrubbed_char_window(&scrubbed_full, start, end);
    clean_exam_str(&snippet, Some(window_chars + 16))
}

fn verify_evidence_tokens(
    tokens: &[String],
    segments: &[TextSegment],
    preferred_page: Option<u32>,
) -> TokenVerification {
    let total_chars: usize = segments.iter().map(|s| s.norm_text.chars().count()).sum();
    if segments.is_empty() || total_chars < MIN_READABLE_DOC_CHARS {
        return TokenVerification {
            total_chars,
            all_matched: false,
            matched_tokens: Vec::new(),
            missing_tokens: tokens.to_vec(),
            best_doc_role: "",
            best_locator: String::new(),
            best_page: None,
            excerpt: String::new(),
        };
    }

    let combined_norm = segments
        .iter()
        .map(|s| s.norm_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let mut matched_pairs: Vec<(String, String)> = Vec::new();
    let mut matched = Vec::new();
    let mut missing = Vec::new();
    for tok in tokens {
        let ntok = norm_search(tok);
        if is_valid_evidence_token(&ntok) && match_token_in_norm(&ntok, &combined_norm).is_some() {
            matched.push(tok.clone());
            matched_pairs.push((tok.clone(), ntok));
        } else {
            missing.push(tok.clone());
        }
    }

    if matched.is_empty() {
        return TokenVerification {
            total_chars,
            all_matched: false,
            matched_tokens: Vec::new(),
            missing_tokens: missing,
            best_doc_role: "",
            best_locator: String::new(),
            best_page: None,
            excerpt: String::new(),
        };
    }

    let mut best_seg = &segments[0];
    let mut best_hits: isize = -1;
    let mut best_first_tok = matched[0].as_str();
    for seg in segments {
        let mut seg_hit_count: isize = 0;
        let mut first_in_seg: Option<&str> = None;
        for (orig_tok, ntok) in &matched_pairs {
            if match_token_in_norm(ntok, &seg.norm_text).is_some() {
                if first_in_seg.is_none() {
                    first_in_seg = Some(orig_tok.as_str());
                }
                seg_hit_count += 1;
            }
        }
        let bonus = if preferred_page.is_some() && seg.page == preferred_page && seg_hit_count > 0 {
            1
        } else {
            0
        };
        if (seg_hit_count + bonus) > best_hits {
            best_hits = seg_hit_count + bonus;
            best_seg = seg;
            if let Some(ft) = first_in_seg {
                best_first_tok = ft;
            }
        }
    }

    let excerpt = extract_verbatim_window(&best_seg.raw_text, best_first_tok, 340);
    TokenVerification {
        total_chars,
        all_matched: missing.is_empty(),
        matched_tokens: matched,
        missing_tokens: missing,
        best_doc_role: best_seg.doc_role,
        best_locator: best_seg.locator.clone(),
        best_page: best_seg.page,
        excerpt,
    }
}

fn format_commas(n: i64) -> String {
    let neg = n < 0;
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if neg {
        out.push('-');
    }
    let len = digits.len();
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn make_unevaluable(
    mut meta: Map<String, Value>,
    reason: &str,
    summary: String,
    case_key: &str,
) -> EngineOutput {
    let safe_case_key = clean_exam_str(case_key, Some(160));
    let safe_summary = clean_exam_str(&summary, Some(1200));
    meta.insert("verdict".into(), json!("unevaluable"));
    meta.insert("unevaluable_count".into(), json!(1));
    meta.insert("reason".into(), json!(reason));
    if !safe_case_key.is_empty() || meta.contains_key("case_key") {
        meta.insert("case_key".into(), json!(safe_case_key));
    }
    meta.insert("summary".into(), json!(safe_summary));
    meta.insert("omitted_leads".into(), json!(0));
    EngineOutput {
        leads: Vec::new(),
        cleared_count: 0,
        unevaluable_count: 1,
        monetary_audited_inr: 0.0,
        omitted_leads: 0,
        amount_type: "public_examination_conduct".to_string(),
        engine_meta: meta,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_citation(
    role: &str,
    title: &str,
    document: String,
    source_url: String,
    landing_url: String,
    official_publisher: String,
    source_locator: String,
    sha256: Option<String>,
    excerpt: String,
    page: Option<u32>,
) -> Citation {
    let mut extra = Map::new();
    extra.insert("title".into(), json!(title));
    extra.insert("document".into(), json!(document));
    extra.insert("landing_url".into(), json!(landing_url));
    extra.insert("source_landing_page".into(), json!(landing_url));
    extra.insert("official_publisher".into(), json!(official_publisher));
    extra.insert("source_locator".into(), json!(source_locator));

    Citation {
        source_url: if source_url.is_empty() {
            None
        } else {
            Some(source_url)
        },
        source_sha256: sha256.clone(),
        locator: Some(source_locator),
        excerpt: Some(excerpt),
        role: Some(role.to_string()),
        page,
        source: None,
        quote: None,
        sha256,
        extra,
    }
}

fn parse_dedup_evidence_tokens(val: Option<&Value>) -> (Vec<String>, bool, bool) {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut saw_invalid = false;
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return (out, false, false);
    };
    if arr.len() > MAX_EVIDENCE_TOKENS * 4 {
        return (out, true, false);
    }
    for item in arr {
        let Some(tok) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let norm = norm_search(tok);
        if !is_valid_evidence_token(&norm) {
            saw_invalid = true;
            continue;
        }
        if !seen.insert(norm) {
            continue;
        }
        if out.len() >= MAX_EVIDENCE_TOKENS {
            return (out, true, saw_invalid);
        }
        out.push(tok.to_string());
    }
    (out, false, saw_invalid)
}

/// Run deterministic, fail-closed P9 Indian government examination conduct verification.
pub fn run_p9(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    let empty_map = Map::new();
    let spec = ctx
        .get("auditing_government_exams")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);

    let as_of_raw = ctx
        .get("as_of_date")
        .filter(|v| !v.is_null() && !matches!(v, Value::String(s) if s.trim().is_empty()))
        .or_else(|| {
            spec.get("as_of_date")
                .filter(|v| !v.is_null() && !matches!(v, Value::String(s) if s.trim().is_empty()))
        });
    let as_of_dt = as_of_raw
        .and_then(Value::as_str)
        .and_then(aiwatchdogs_core::reporting::parse_reporting_date);
    let as_of_iso = as_of_dt.map(|d| d.format("%Y-%m-%d").to_string());

    let mut meta = Map::new();
    meta.insert("as_of_date".into(), json!(as_of_iso));
    meta.insert("amount_type".into(), json!("public_examination_conduct"));
    meta.insert("unevaluable_count".into(), json!(0));

    let case_key = spec
        .get("case_key")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let safe_case_key = clean_exam_str(&case_key, Some(160));

    // Defense-in-depth fail-closed SHA-256 verification across context and record payloads.
    if let Some(reason) = digest_gate_failure_reason(records, ctx) {
        let label = if safe_case_key.is_empty() {
            "unknown"
        } else {
            &safe_case_key
        };
        let msg = match reason {
            "primary_sha256_mismatch" => {
                format!("P9 unevaluable ({label}): primary document SHA-256 mismatch.")
            }
            "secondary_sha256_mismatch" => {
                format!("P9 unevaluable ({label}): secondary document SHA-256 mismatch.")
            }
            _ => format!("P9 unevaluable ({label}): artifact SHA-256 verification failed."),
        };
        return Ok(make_unevaluable(meta, reason, msg, &safe_case_key));
    }

    if as_of_raw.is_some() && as_of_dt.is_none() {
        let label = if safe_case_key.is_empty() {
            "unknown"
        } else {
            &safe_case_key
        };
        return Ok(make_unevaluable(
            meta,
            "invalid_as_of_date",
            format!("P9 unevaluable ({label}): invalid as_of_date reporting cutoff."),
            &safe_case_key,
        ));
    }

    let expected_sha =
        value_as_nonempty_str(ctx.get("expected_sha256")).map(|s| s.to_ascii_lowercase());
    let observed_sha =
        value_as_nonempty_str(ctx.get("observed_sha256")).map(|s| s.to_ascii_lowercase());

    if records.is_empty() || spec.is_empty() || case_key.is_empty() {
        return Ok(make_unevaluable(
            meta,
            "missing_records_or_spec",
            "P9 unevaluable: missing official document payload or auditing_government_exams specification.".to_string(),
            &case_key,
        ));
    }

    let mut disruption_type = spec
        .get("disruption_type")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let reason_category = spec
        .get("disruption_reason_category")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !VALID_DISRUPTION_TYPES.contains(&disruption_type.as_str())
        || !VALID_REASON_CATEGORIES.contains(&reason_category.as_str())
    {
        return Ok(make_unevaluable(
            meta,
            "invalid_disruption_or_reason",
            format!(
                "P9 unevaluable ({case_key}): unrecognized disruption_type or disruption_reason_category."
            ),
            &case_key,
        ));
    }

    if (disruption_type == "flawless_conduct") != (reason_category == "none_flawless") {
        return Ok(make_unevaluable(
            meta,
            "mismatched_flawless_reason_pair",
            format!(
                "P9 unevaluable ({case_key}): disruption_type='flawless_conduct' and disruption_reason_category='none_flawless' must be paired together."
            ),
            &case_key,
        ));
    }

    let Some(students_sat) = spec
        .get("students_took_exam_before_cancellation")
        .and_then(|v| v.as_bool())
    else {
        return Ok(make_unevaluable(
            meta,
            "invalid_sat_before_cancellation_flag",
            format!(
                "P9 unevaluable ({case_key}): students_took_exam_before_cancellation must be boolean."
            ),
            &case_key,
        ));
    };

    if disruption_type == "cancelled_after_conduct" && !students_sat {
        return Ok(make_unevaluable(
            meta,
            "cancelled_after_conduct_requires_sat_flag",
            format!(
                "P9 unevaluable ({case_key}): cancelled_after_conduct requires students_took_exam_before_cancellation=true."
            ),
            &case_key,
        ));
    }
    if DISRUPTION_NO_SAT_BEFORE_CANCEL.contains(&disruption_type.as_str()) && students_sat {
        return Ok(make_unevaluable(
            meta,
            "unexpected_sat_before_cancellation_flag",
            format!(
                "P9 unevaluable ({case_key}): students_took_exam_before_cancellation must be false for '{disruption_type}'."
            ),
            &case_key,
        ));
    }

    let sched_dt = parse_iso_date(spec.get("scheduled_date"));
    let event_dt = parse_iso_date(spec.get("actual_or_event_date"));
    let (Some(sched_dt), Some(event_dt)) = (sched_dt, event_dt) else {
        return Ok(make_unevaluable(
            meta,
            "invalid_exam_dates",
            format!(
                "P9 unevaluable ({case_key}): valid YYYY-MM-DD scheduled_date and actual_or_event_date are required."
            ),
            &case_key,
        ));
    };

    let (Some(win_start), Some(win_end), Some(ev_start), Some(ev_end)) = (
        audit_window_start(),
        audit_window_end(),
        event_window_start(),
        event_window_end(),
    ) else {
        return Err(EngineError::InvalidContext(
            "invalid P9 window constants".into(),
        ));
    };

    if !(win_start <= sched_dt && sched_dt <= win_end)
        || !(ev_start <= event_dt && event_dt <= ev_end)
    {
        return Ok(make_unevaluable(
            meta,
            "exam_dates_outside_audit_window",
            format!(
                "P9 unevaluable ({case_key}): scheduled_date ({}) or actual_or_event_date ({}) falls outside the P9 audit window.",
                sched_dt.format("%Y-%m-%d"),
                event_dt.format("%Y-%m-%d"),
            ),
            &case_key,
        ));
    }

    if disruption_type == "cancelled_after_conduct" && event_dt < sched_dt {
        return Ok(make_unevaluable(
            meta,
            "cancellation_precedes_scheduled_date",
            format!(
                "P9 unevaluable ({case_key}): actual_or_event_date ({}) precedes scheduled_date ({}) for cancelled_after_conduct.",
                event_dt.format("%Y-%m-%d"),
                sched_dt.format("%Y-%m-%d"),
            ),
            &case_key,
        ));
    }

    let delay_days_raw = spec.get("delay_days");
    let delay_days_present = delay_days_raw
        .is_some_and(|v| !v.is_null() && !matches!(v, Value::String(s) if s.trim().is_empty()));
    let delay_days_early = parse_optional_nonneg_int(delay_days_raw, MAX_DELAY_DAYS);
    if delay_days_present && delay_days_early.is_none() {
        return Ok(make_unevaluable(
            meta,
            "invalid_delay_days",
            format!(
                "P9 unevaluable ({case_key}): delay_days must be a non-negative integer within 0..={MAX_DELAY_DAYS} when provided."
            ),
            &case_key,
        ));
    }
    if disruption_type == "flawless_conduct" && delay_days_early.is_some_and(|d| d != 0) {
        let d = delay_days_early.unwrap_or(0);
        return Ok(make_unevaluable(
            meta,
            "flawless_conduct_nonzero_delay",
            format!(
                "P9 unevaluable ({case_key}): flawless_conduct conflicts with non-zero delay_days ({d})."
            ),
            &case_key,
        ));
    }

    let (schedule_tokens, schedule_tokens_exceeded, schedule_tokens_invalid) =
        parse_dedup_evidence_tokens(spec.get("schedule_evidence_tokens"));
    let (outcome_tokens, outcome_tokens_exceeded, outcome_tokens_invalid) =
        parse_dedup_evidence_tokens(spec.get("outcome_evidence_tokens"));

    if schedule_tokens_exceeded || outcome_tokens_exceeded {
        return Ok(make_unevaluable(
            meta,
            "too_many_evidence_tokens",
            format!(
                "P9 unevaluable ({case_key}): at most {MAX_EVIDENCE_TOKENS} distinct schedule and outcome evidence tokens are allowed."
            ),
            &case_key,
        ));
    }

    if schedule_tokens_invalid || outcome_tokens_invalid {
        return Ok(make_unevaluable(
            meta,
            "invalid_evidence_tokens",
            format!(
                "P9 unevaluable ({case_key}): evidence tokens must contain at least 3 characters and at least 2 alphanumeric characters."
            ),
            &case_key,
        ));
    }

    if schedule_tokens.len() < MIN_EVIDENCE_TOKENS || outcome_tokens.len() < MIN_EVIDENCE_TOKENS {
        return Ok(make_unevaluable(
            meta,
            "insufficient_evidence_tokens",
            format!(
                "P9 unevaluable ({case_key}): at least {MIN_EVIDENCE_TOKENS} distinct schedule and outcome evidence tokens are required."
            ),
            &case_key,
        ));
    }

    let (mut primary_records, mut secondary_records, sec_sha_from_recs) =
        split_primary_and_secondary(records);

    let expected_sec_sha =
        value_as_nonempty_str(ctx.get("secondary_expected_sha256")).map(|s| s.to_ascii_lowercase());
    let mut observed_sec_candidates: Vec<String> = Vec::new();
    for k in [
        "secondary_observed_sha256",
        "observed_secondary_sha256",
        "secondary_sha256",
    ] {
        if let Some(v) = value_as_nonempty_str(ctx.get(k)) {
            observed_sec_candidates.push(v.to_ascii_lowercase());
        }
    }
    for rec in &secondary_records {
        for k in ["secondary_sha256", "observed_sha256", "sha256"] {
            if let Some(v) = value_as_nonempty_str(rec.get(k)) {
                observed_sec_candidates.push(v.to_ascii_lowercase());
            }
        }
    }
    let observed_sec_sha = observed_sec_candidates
        .first()
        .cloned()
        .or(sec_sha_from_recs);

    let selector_val = spec.get("record_selector");
    if let Some(sv) = selector_val {
        if !sv.is_null() && !sv.is_object() {
            return Ok(make_unevaluable(
                meta,
                "invalid_record_selector",
                format!(
                    "P9 unevaluable ({case_key}): record_selector must be an object when provided."
                ),
                &case_key,
            ));
        }
    }
    let selector = selector_val
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);

    let Some(secondary_role) =
        crate::registry::secondary_document_role(spec, VALID_SECONDARY_ROLES)
    else {
        return Ok(make_unevaluable(
            meta,
            "invalid_secondary_role",
            format!("P9 unevaluable ({case_key}): invalid secondary document role."),
            &case_key,
        ));
    };

    let mf_raw = selector.get("match_field");
    let mv_raw = selector.get("match_value");
    let mf_nonempty_raw = matches!(mf_raw, Some(v) if !v.is_null() && v.as_str() != Some(""));
    let mv_nonempty_raw = matches!(mv_raw, Some(v) if !v.is_null() && v.as_str() != Some(""));
    let mf_clean = mf_raw.and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    let mv_clean = mv_raw.and_then(|v| v.as_str()).map(str::trim).unwrap_or("");

    if (mf_nonempty_raw != mv_nonempty_raw)
        || ((mf_nonempty_raw || mv_nonempty_raw) && (mf_clean.is_empty() || mv_clean.is_empty()))
    {
        return Ok(make_unevaluable(
            meta,
            "invalid_record_selector",
            format!(
                "P9 unevaluable ({case_key}): record_selector must provide non-empty match_field and match_value together."
            ),
            &case_key,
        ));
    }

    if !mf_clean.is_empty() && !mv_clean.is_empty() {
        let pri_has_field = pool_has_field(&primary_records, mf_clean);
        let sec_has_field = pool_has_field(&secondary_records, mf_clean);
        let mut matched_any = false;
        if pri_has_field {
            let (filtered_pri, pri_failed) =
                apply_record_selector(&primary_records, mf_clean, mv_clean);
            if pri_failed {
                return Ok(make_unevaluable(
                    meta,
                    "record_selector_no_match",
                    format!(
                        "P9 unevaluable ({case_key}): record_selector matched 0 rows in primary document bytes."
                    ),
                    &case_key,
                ));
            }
            primary_records = filtered_pri;
            matched_any = true;
        }
        if sec_has_field {
            let (filtered_sec, sec_failed) =
                apply_record_selector(&secondary_records, mf_clean, mv_clean);
            if sec_failed {
                return Ok(make_unevaluable(
                    meta,
                    "record_selector_no_match",
                    format!(
                        "P9 unevaluable ({case_key}): record_selector matched 0 rows in secondary document bytes."
                    ),
                    &case_key,
                ));
            }
            secondary_records = filtered_sec;
            matched_any = true;
        }
        if !matched_any {
            return Ok(make_unevaluable(
                meta,
                "record_selector_no_match",
                format!(
                    "P9 unevaluable ({case_key}): record_selector matched 0 rows in verified document bytes."
                ),
                &case_key,
            ));
        }
    }

    let primary_segments = build_segments(&primary_records, "primary");
    let secondary_segments = build_segments(&secondary_records, "secondary");

    let raw_retrieval_url = value_as_nonempty_str(first_non_blank_value(
        ctx,
        &["retrieval_url", "dataset_url"],
    ))
    .unwrap_or_default();
    let raw_secondary_url = value_as_nonempty_str(first_non_blank_value(
        ctx,
        &["secondary_url", "secondary_dataset_url"],
    ))
    .unwrap_or_default();
    let retrieval_url = {
        let u = safe_https_url(ctx.get("retrieval_url"));
        if u.is_empty() {
            safe_https_url(ctx.get("dataset_url"))
        } else {
            u
        }
    };
    let secondary_url = {
        let u = safe_https_url(ctx.get("secondary_url"));
        if u.is_empty() {
            safe_https_url(ctx.get("secondary_dataset_url"))
        } else {
            u
        }
    };
    let has_secondary_digest_or_path = first_non_blank_value(
        ctx,
        &[
            "secondary_expected_sha256",
            "secondary_sha256",
            "secondary_observed_sha256",
            "observed_secondary_sha256",
            "secondary_path",
        ],
    )
    .is_some();
    let has_secondary_config = (!raw_secondary_url.is_empty()
        && raw_secondary_url != raw_retrieval_url)
        || !secondary_role.is_empty()
        || has_secondary_digest_or_path;
    let has_secondary = !secondary_records.is_empty() || has_secondary_config;
    if has_secondary_config && secondary_records.is_empty() {
        return Ok(make_unevaluable(
            meta,
            "secondary_document_unloaded",
            format!(
                "P9 unevaluable ({case_key}): configured secondary document failed to load (0 secondary records)."
            ),
            &case_key,
        ));
    }

    let schedule_page_hint = positive_u32_strict(selector.get("schedule_page"));
    let outcome_page_hint = positive_u32_strict(selector.get("outcome_page"));

    // In corroborating mode cite one document for each claim. The reverse
    // checks below ensure each can independently substantiate both claims.
    let (schedule_segments, outcome_segments): (&[TextSegment], &[TextSegment]) =
        if has_secondary && secondary_role == "schedule_document" {
            (&secondary_segments, &primary_segments)
        } else if has_secondary {
            (&primary_segments, &secondary_segments)
        } else {
            (&primary_segments, &primary_segments)
        };

    let schedule_ver =
        verify_evidence_tokens(&schedule_tokens, schedule_segments, schedule_page_hint);
    let outcome_ver = verify_evidence_tokens(&outcome_tokens, outcome_segments, outcome_page_hint);
    let schedule_uses_secondary = schedule_ver.best_doc_role == "secondary";
    let outcome_uses_secondary = outcome_ver.best_doc_role == "secondary";

    if schedule_ver.total_chars < MIN_READABLE_DOC_CHARS
        || outcome_ver.total_chars < MIN_READABLE_DOC_CHARS
    {
        meta.insert("schedule_chars".into(), json!(schedule_ver.total_chars));
        meta.insert("outcome_chars".into(), json!(outcome_ver.total_chars));
        return Ok(make_unevaluable(
            meta,
            "unreadable_or_empty_document",
            format!(
                "P9 unevaluable ({case_key}): official document lacks machine-readable text (<{MIN_READABLE_DOC_CHARS} chars)."
            ),
            &case_key,
        ));
    }

    if !schedule_ver.all_matched || !outcome_ver.all_matched {
        let safe_missing_schedule: Vec<String> = schedule_ver
            .missing_tokens
            .iter()
            .map(|t| clean_exam_str(t, Some(120)))
            .collect();
        let safe_missing_outcome: Vec<String> = outcome_ver
            .missing_tokens
            .iter()
            .map(|t| clean_exam_str(t, Some(120)))
            .collect();
        meta.insert(
            "missing_schedule_tokens".into(),
            json!(safe_missing_schedule),
        );
        meta.insert("missing_outcome_tokens".into(), json!(safe_missing_outcome));
        return Ok(make_unevaluable(
            meta,
            "evidence_tokens_not_verified",
            format!(
                "P9 unevaluable ({safe_case_key}): downloaded official bytes did not verify all required evidence tokens (missing schedule={}, missing outcome={}).",
                schedule_ver.missing_tokens.len(),
                outcome_ver.missing_tokens.len(),
            ),
            &safe_case_key,
        ));
    }

    if has_secondary && secondary_role == "corroborating_record" {
        let pri_hit = verify_evidence_tokens(&outcome_tokens, &primary_segments, None).all_matched;
        let sec_hit =
            verify_evidence_tokens(&schedule_tokens, &secondary_segments, None).all_matched;
        if !pri_hit || !sec_hit {
            meta.insert("primary_corroborated".into(), json!(pri_hit));
            meta.insert("secondary_corroborated".into(), json!(sec_hit));
            return Ok(make_unevaluable(
                meta,
                "secondary_document_uncorroborated",
                format!(
                    "P9 unevaluable ({case_key}): each corroborating document must contain both sets of required evidence tokens."
                ),
                &case_key,
            ));
        }
    }

    // Extract & neutralize metadata fields.
    let exam_name = {
        let s = clean_exam_text(spec.get("exam_name"), Some(200));
        if s.is_empty() {
            "Public Examination".to_string()
        } else {
            s
        }
    };
    let exam_slug = value_as_nonempty_str(spec.get("exam_slug"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| canonical_key(&exam_name, 80));
    let safe_exam_slug = clean_exam_str(&exam_slug, Some(120));
    let cycle_or_stage = {
        let s = clean_exam_text(spec.get("cycle_or_stage"), Some(160));
        if s.is_empty() {
            "Scheduled Cycle".to_string()
        } else {
            s
        }
    };
    let exam_year = spec
        .get("exam_year")
        .and_then(|v| v.as_i64())
        .filter(|&y| (2023..=2026).contains(&y))
        .unwrap_or_else(|| sched_dt.year() as i64);

    let mut jurisdiction_level = spec
        .get("jurisdiction_level")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "union".to_string());
    if !VALID_JURISDICTION_LEVELS.contains(&jurisdiction_level.as_str()) {
        jurisdiction_level = "union".to_string();
    }
    let state_or_ut = if matches!(jurisdiction_level.as_str(), "state" | "ut") {
        let cleaned = clean_exam_text(spec.get("state_or_ut"), Some(80));
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    } else {
        None
    };

    let mut jurisdiction = {
        let s = clean_exam_text(spec.get("jurisdiction"), Some(120));
        if s.is_empty() {
            clean_exam_text(ctx.get("jurisdiction"), Some(120))
        } else {
            s
        }
    };
    if jurisdiction.is_empty() {
        jurisdiction = match (jurisdiction_level.as_str(), state_or_ut.as_deref()) {
            ("state", Some(st)) => format!("State:{st}"),
            ("ut", Some(ut)) => format!("UT:{ut}"),
            _ => "Union of India".to_string(),
        };
    }

    let authority = {
        let s = clean_exam_text(spec.get("authority"), Some(200));
        let s = if s.is_empty() {
            clean_exam_text(ctx.get("official_publisher"), Some(200))
        } else {
            s
        };
        if s.is_empty() {
            "Examination Authority".to_string()
        } else {
            s
        }
    };
    let authority_key = value_as_nonempty_str(spec.get("authority_key"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| canonical_key(&authority, 80));

    let mut authority_type = spec
        .get("authority_type")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "central_testing_agency".to_string());
    if !VALID_AUTHORITY_TYPES.contains(&authority_type.as_str()) {
        authority_type = "central_testing_agency".to_string();
    }

    let mut exam_category = spec
        .get("exam_category")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "board_and_other_public".to_string());
    if !VALID_EXAM_CATEGORIES.contains(&exam_category.as_str()) {
        exam_category = "board_and_other_public".to_string();
    }

    let scheduled_date_iso = sched_dt.format("%Y-%m-%d").to_string();
    let actual_or_event_date_iso = event_dt.format("%Y-%m-%d").to_string();
    let delay_days = parse_optional_nonneg_int(spec.get("delay_days"), MAX_DELAY_DAYS);
    let conduct_date_raw = spec.get("conduct_date");
    let explicit_conduct_dt = parse_iso_date(conduct_date_raw);
    if conduct_date_raw.is_some_and(|v| !v.is_null() && v.as_str().map(str::trim) != Some(""))
        && explicit_conduct_dt.is_none()
    {
        return Ok(make_unevaluable(
            meta,
            "invalid_exam_dates",
            format!("P9 unevaluable ({case_key}): conduct_date must be a valid YYYY-MM-DD date when provided."),
            &case_key,
        ));
    }
    let has_nonempty_val = |v: Option<&Value>| {
        v.is_some_and(|val| !val.is_null() && val.as_str().map(str::trim) != Some(""))
    };
    let raw_notice_val = spec.get("notice_date");
    let raw_outcome_pub_val = spec.get("outcome_publication_date");
    let parsed_notice_dt = parse_iso_date(raw_notice_val);
    let parsed_outcome_pub_dt = parse_iso_date(raw_outcome_pub_val);
    if (has_nonempty_val(raw_notice_val) && parsed_notice_dt.is_none())
        || (has_nonempty_val(raw_outcome_pub_val) && parsed_outcome_pub_dt.is_none())
    {
        return Ok(make_unevaluable(
            meta,
            "invalid_exam_dates",
            format!("P9 unevaluable ({case_key}): notice_date / outcome_publication_date must be a valid YYYY-MM-DD date when provided."),
            &case_key,
        ));
    }
    let explicit_notice_dt = parsed_notice_dt.or(parsed_outcome_pub_dt);
    let conduct_dt = explicit_conduct_dt.unwrap_or_else(|| {
        if (disruption_type == "flawless_conduct"
            && event_dt != sched_dt
            && delay_days.unwrap_or(0) == 0)
            || disruption_type == "cancelled_after_conduct"
        {
            sched_dt
        } else {
            event_dt
        }
    });
    let outcome_publication_dt = explicit_notice_dt.or_else(|| {
        if disruption_type == "flawless_conduct" && event_dt != conduct_dt {
            Some(event_dt)
        } else {
            None
        }
    });
    let conduct_date_iso = conduct_dt.format("%Y-%m-%d").to_string();
    let outcome_publication_date_iso =
        outcome_publication_dt.map(|d| d.format("%Y-%m-%d").to_string());

    // D-10 temporal guard: reject notices dated after as_of_date (including inferred notice dates
    // when explicit notice_date is omitted, and already-occurred events after as_of_date).
    let effective_as_of = as_of_dt.unwrap_or(win_end);
    let outcome_document_ref_early = clean_exam_text(spec.get("outcome_document_ref"), Some(200));
    let outcome_summary_early = clean_exam_text(spec.get("outcome_summary"), Some(600));
    if let Some(nd) = explicit_notice_dt {
        if nd > effective_as_of {
            meta.insert(
                "notice_date".into(),
                json!(nd.format("%Y-%m-%d").to_string()),
            );
            return Ok(make_unevaluable(
                meta,
                "notice_date_after_as_of_date",
                format!(
                    "P9 unevaluable ({case_key}): notice_date ({}) is after audit as_of_date ({}).",
                    nd.format("%Y-%m-%d"),
                    effective_as_of.format("%Y-%m-%d"),
                ),
                &case_key,
            ));
        }
    } else {
        let mut inferred_notice_dates: Vec<NaiveDate> =
            extract_p9_ref_dates(&outcome_document_ref_early);
        if P9_NOTICE_DATED_TOKEN_RE.is_match(&outcome_summary_early) {
            for m in P9_NOTICE_DATED_TOKEN_RE.find_iter(&outcome_summary_early) {
                let mut end_i = (m.end() + 40).min(outcome_summary_early.len());
                while end_i > m.end() && !outcome_summary_early.is_char_boundary(end_i) {
                    end_i -= 1;
                }
                inferred_notice_dates
                    .extend(extract_p9_ref_dates(&outcome_summary_early[m.end()..end_i]));
            }
        }
        for tok in &outcome_tokens {
            if P9_NOTICE_DATED_TOKEN_RE.is_match(tok) {
                inferred_notice_dates.extend(extract_p9_ref_dates(tok));
            }
        }
        if let Some(future_nd) = inferred_notice_dates
            .into_iter()
            .find(|&d| d > effective_as_of)
        {
            meta.insert(
                "inferred_notice_date".into(),
                json!(future_nd.format("%Y-%m-%d").to_string()),
            );
            return Ok(make_unevaluable(
                meta,
                "notice_date_after_as_of_date",
                format!(
                    "P9 unevaluable ({case_key}): inferred outcome notice date ({}) is after audit as_of_date ({}).",
                    future_nd.format("%Y-%m-%d"),
                    effective_as_of.format("%Y-%m-%d"),
                ),
                &case_key,
            ));
        }
        if matches!(
            disruption_type.as_str(),
            "partial_reexam_or_glitch" | "cancelled_after_conduct" | "cancelled_before_conduct"
        ) && event_dt > effective_as_of
        {
            meta.insert(
                "actual_or_event_date".into(),
                json!(event_dt.format("%Y-%m-%d").to_string()),
            );
            return Ok(make_unevaluable(
                meta,
                "notice_date_after_as_of_date",
                format!(
                    "P9 unevaluable ({case_key}): {disruption_type} actual_or_event_date ({}) is after audit as_of_date ({}) with no prior notice_date.",
                    event_dt.format("%Y-%m-%d"),
                    effective_as_of.format("%Y-%m-%d"),
                ),
                &case_key,
            ));
        }
    }
    if disruption_type == "flawless_conduct" {
        if let Some(nd) = outcome_publication_dt {
            if nd > effective_as_of {
                meta.insert(
                    "outcome_publication_date".into(),
                    json!(nd.format("%Y-%m-%d").to_string()),
                );
                return Ok(make_unevaluable(
                    meta,
                    "notice_date_after_as_of_date",
                    format!(
                        "P9 unevaluable ({case_key}): flawless_conduct cannot clear using post-conduct notice dated {} after audit as_of_date ({}).",
                        nd.format("%Y-%m-%d"),
                        effective_as_of.format("%Y-%m-%d"),
                    ),
                    &case_key,
                ));
            }
        }
        if event_dt > effective_as_of {
            return Ok(make_unevaluable(
                meta,
                "notice_date_after_as_of_date",
                format!(
                    "P9 unevaluable ({case_key}): flawless_conduct actual_or_event_date ({}) is after audit as_of_date ({}).",
                    event_dt.format("%Y-%m-%d"),
                    effective_as_of.format("%Y-%m-%d"),
                ),
                &case_key,
            ));
        }
        if conduct_dt > effective_as_of || sched_dt > effective_as_of {
            return Ok(make_unevaluable(
                meta,
                "conduct_date_after_as_of_date",
                format!(
                    "P9 unevaluable ({case_key}): flawless_conduct scheduled/conduct date ({}) is after audit as_of_date ({}).",
                    conduct_dt.max(sched_dt).format("%Y-%m-%d"),
                    effective_as_of.format("%Y-%m-%d"),
                ),
                &case_key,
            ));
        }
    } else if disruption_type == "cancelled_after_conduct" && conduct_dt > effective_as_of {
        return Ok(make_unevaluable(
            meta,
            "conduct_date_after_as_of_date",
            format!(
                "P9 unevaluable ({case_key}): conduct_date ({}) is after audit as_of_date ({}).",
                conduct_date_iso,
                effective_as_of.format("%Y-%m-%d"),
            ),
            &case_key,
        ));
    }
    let explicit_candidates_count =
        parse_optional_nonneg_int(spec.get("affected_candidates_count"), MAX_CANDIDATES_COUNT);
    let affected_candidates_basis = {
        let s = clean_exam_text(spec.get("affected_candidates_basis"), Some(240));
        if s.is_empty() {
            "Not disclosed in cited official record".to_string()
        } else {
            s
        }
    };
    let schedule_summary = clean_exam_text(spec.get("schedule_summary"), Some(600));
    let schedule_document_ref = clean_exam_text(spec.get("schedule_document_ref"), Some(200));
    let outcome_summary = clean_exam_text(spec.get("outcome_summary"), Some(600));
    let outcome_document_ref = clean_exam_text(spec.get("outcome_document_ref"), Some(200));

    // F043: Reject tasks whose explicit notice_date contradicts explicit dates cited in outcome_document_ref
    // (or explicit "notice/press release dated ..." outcome evidence tokens when outcome_document_ref lacks dates).
    if let Some(nd) = explicit_notice_dt {
        let ref_dates = extract_p9_ref_dates(&outcome_document_ref);
        if !ref_dates.is_empty() && !ref_dates.contains(&nd) {
            meta.insert(
                "notice_date".into(),
                json!(nd.format("%Y-%m-%d").to_string()),
            );
            meta.insert("outcome_document_ref".into(), json!(outcome_document_ref));
            return Ok(make_unevaluable(
                meta,
                "notice_date_ref_mismatch",
                format!(
                    "P9 unevaluable ({case_key}): notice_date ({}) contradicts explicit date(s) cited in outcome_document_ref.",
                    nd.format("%Y-%m-%d")
                ),
                &case_key,
            ));
        }
        if ref_dates.is_empty() {
            let mut dated_tok_dates: Vec<NaiveDate> = Vec::new();
            for tok in &outcome_tokens {
                if P9_NOTICE_DATED_TOKEN_RE.is_match(tok) {
                    dated_tok_dates.extend(extract_p9_ref_dates(tok));
                }
            }
            if !dated_tok_dates.is_empty() && !dated_tok_dates.contains(&nd) {
                meta.insert(
                    "notice_date".into(),
                    json!(nd.format("%Y-%m-%d").to_string()),
                );
                return Ok(make_unevaluable(
                    meta,
                    "notice_date_ref_mismatch",
                    format!(
                        "P9 unevaluable ({case_key}): notice_date ({}) contradicts explicit notice date cited in outcome_evidence_tokens.",
                        nd.format("%Y-%m-%d")
                    ),
                    &case_key,
                ));
            }
        }
    }

    // A shared circular can give a different date, duration and headcount
    // for each examination. Use the same page and clause boundaries as the
    // disruption check, independently for the schedule and the outcome.
    let scoped_text = |segments: &[TextSegment], page, tokens: &[String]| {
        scope_text_for_exam(
            segments,
            page,
            tokens,
            &exam_name,
            &exam_slug,
            &cycle_or_stage,
            &authority,
        )
    };
    let verified_outcome_text = scoped_text(outcome_segments, outcome_page_hint, &outcome_tokens);

    // Verify explicit positive delay_days across ALL non-flawless disruption types:
    // - When event_dt >= sched_dt, require the exact calendar-day difference or
    //   an explicit context-verified delay duration in outcome_segments (never schedule boilerplate).
    // - When event_dt < sched_dt, delay_days cannot be derived from dates and must be verified
    //   in outcome_segments.
    if disruption_type != "flawless_conduct" {
        if let Some(d) = delay_days.filter(|&d| d > 0) {
            let derived_delay = (event_dt - sched_dt).num_days();
            let date_verified = d == derived_delay;
            if !date_verified && !verify_delay_days(d, &verified_outcome_text) {
                meta.insert("claimed_delay_days".into(), json!(d));
                meta.insert("derived_delay_days".into(), json!(derived_delay));
                return Ok(make_unevaluable(
                    meta,
                    "delay_days_date_mismatch",
                    format!(
                        "P9 unevaluable ({safe_case_key}): explicit delay_days ({d}) diverges from (actual_or_event_date - scheduled_date) = {derived_delay} days and is not verified in official outcome document bytes."
                    ),
                    &safe_case_key,
                ));
            }
        }
    }

    // F004: Require documentary numeric match in retrieved document text before using or presenting
    // spec.affected_candidates_count as documentary evidence or severity escalation (do not auto-verify 0).
    let (
        affected_candidates_count,
        affected_candidates_count_verified,
        unverified_affected_candidates_claimed,
    ) = match explicit_candidates_count {
        Some(c) => {
            if c > 0
                && (verify_affected_candidates(c, &verified_outcome_text)
                    || verify_affected_candidates(
                        c,
                        &scoped_text(schedule_segments, schedule_page_hint, &schedule_tokens),
                    ))
            {
                (Some(c), true, None)
            } else {
                (None, false, Some(c))
            }
        }
        None => (None, false, None),
    };
    let statutory_anchor = {
        let s = clean_exam_text(spec.get("statutory_anchor"), Some(200));
        if s.is_empty() {
            "Public Examinations (Prevention of Unfair Means) Act, 2024".to_string()
        } else {
            s
        }
    };
    let is_anchor_case = spec.get("is_anchor_case") == Some(&Value::Bool(true));

    let declared_disruption_type = disruption_type.clone();
    let (resolved_disruption_type, label_conflict, label_conflict_reason) =
        crosscheck_disruption_against_evidence(
            &declared_disruption_type,
            students_sat,
            Some(&verified_outcome_text),
        );
    if resolved_disruption_type == "__conflict_flawless__" {
        meta.insert(
            "declared_disruption_type".into(),
            json!(declared_disruption_type),
        );
        meta.insert("label_conflict_detected".into(), json!(true));
        meta.insert("label_conflict_reason".into(), json!(label_conflict_reason));
        return Ok(make_unevaluable(
            meta,
            "disruption_label_evidence_conflict",
            format!(
                "P9 unevaluable ({case_key}): declared disruption_type='flawless_conduct' conflicts with explicit disruption/cancellation evidence in verified official document bytes."
            ),
            &case_key,
        ));
    }

    // Re-enforce D-10 temporal cutoff guard whenever documentary cross-check reclassifies a
    // delayed/postponed/rescheduled task into a cancellation or partial-reexam category.
    if explicit_notice_dt.is_none()
        && matches!(
            resolved_disruption_type,
            "partial_reexam_or_glitch" | "cancelled_after_conduct" | "cancelled_before_conduct"
        )
        && event_dt > effective_as_of
    {
        meta.insert(
            "actual_or_event_date".into(),
            json!(event_dt.format("%Y-%m-%d").to_string()),
        );
        return Ok(make_unevaluable(
            meta,
            "notice_date_after_as_of_date",
            format!(
                "P9 unevaluable ({safe_case_key}): {resolved_disruption_type} actual_or_event_date ({}) is after audit as_of_date ({}) with no prior notice_date.",
                event_dt.format("%Y-%m-%d"),
                effective_as_of.format("%Y-%m-%d"),
            ),
            &safe_case_key,
        ));
    }
    if resolved_disruption_type == "cancelled_after_conduct" && conduct_dt > effective_as_of {
        return Ok(make_unevaluable(
            meta,
            "conduct_date_after_as_of_date",
            format!(
                "P9 unevaluable ({safe_case_key}): conduct_date ({conduct_date_iso}) is after audit as_of_date ({}).",
                effective_as_of.format("%Y-%m-%d"),
            ),
            &safe_case_key,
        ));
    }

    let (flagged, rule_triggered, signal_category, triggered_rules, severity) =
        evaluate_exam_disruption_rule(
            &declared_disruption_type,
            &reason_category,
            students_sat,
            delay_days,
            affected_candidates_count,
            is_anchor_case,
            Some(&verified_outcome_text),
        );
    if flagged && !signal_category.is_empty() {
        disruption_type = signal_category.to_string();
    }

    let safe_schedule_tokens: Vec<String> = schedule_ver
        .matched_tokens
        .iter()
        .map(|t| clean_exam_str(t, Some(120)))
        .collect();
    let safe_outcome_tokens: Vec<String> = outcome_ver
        .matched_tokens
        .iter()
        .map(|t| clean_exam_str(t, Some(120)))
        .collect();

    if !flagged {
        let cleared_summary = clean_exam_str(
            &match (outcome_publication_dt, outcome_publication_date_iso.as_deref()) {
                (Some(pub_dt), Some(pub_iso)) if pub_dt > conduct_dt => format!(
                    "P9 cleared ({safe_case_key}, flawless_conduct): {exam_name} ({cycle_or_stage}; {jurisdiction}) — scheduled for {scheduled_date_iso} ({schedule_document_ref}) and confirmed conducted on {conduct_date_iso} (post-conduct notice dated {pub_iso}, {outcome_document_ref}): {outcome_summary}"
                ),
                (Some(pub_dt), Some(pub_iso)) if pub_dt < conduct_dt => format!(
                    "P9 cleared ({safe_case_key}, flawless_conduct): {exam_name} ({cycle_or_stage}; {jurisdiction}) — scheduled for {scheduled_date_iso} ({schedule_document_ref}) and confirmed conducted on {conduct_date_iso} (notice dated {pub_iso}, {outcome_document_ref}): {outcome_summary}"
                ),
                _ => format!(
                    "P9 cleared ({safe_case_key}, flawless_conduct): {exam_name} ({cycle_or_stage}; {jurisdiction}) — scheduled for {scheduled_date_iso} ({schedule_document_ref}) and confirmed conducted as scheduled on {conduct_date_iso} ({outcome_document_ref}): {outcome_summary}"
                ),
            },
            Some(1200),
        );
        meta.insert("verdict".into(), json!("cleared_flawless_conduct"));
        meta.insert("case_key".into(), json!(safe_case_key));
        meta.insert("exam_slug".into(), json!(safe_exam_slug));
        meta.insert("disruption_type".into(), json!(disruption_type));
        meta.insert("disruption_reason_category".into(), json!(reason_category));
        meta.insert("scheduled_date".into(), json!(scheduled_date_iso));
        meta.insert("conduct_date".into(), json!(conduct_date_iso));
        meta.insert(
            "outcome_publication_date".into(),
            json!(outcome_publication_date_iso),
        );
        meta.insert(
            "actual_or_event_date".into(),
            json!(actual_or_event_date_iso),
        );
        meta.insert(
            "schedule_tokens_matched".into(),
            json!(safe_schedule_tokens),
        );
        meta.insert("outcome_tokens_matched".into(), json!(safe_outcome_tokens));
        meta.insert("unevaluable_count".into(), json!(0));
        meta.insert("omitted_leads".into(), json!(0));
        meta.insert("summary".into(), json!(cleared_summary));
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 1,
            unevaluable_count: 0,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "public_examination_conduct".to_string(),
            engine_meta: meta,
        });
    }

    let safe_record_url = safe_https_url(selector.get("record_url"));

    let landing_url = [
        safe_record_url,
        safe_https_url(ctx.get("source_landing_page")),
        safe_https_url(ctx.get("source_url")),
        retrieval_url.clone(),
    ]
    .into_iter()
    .find(|u| !u.is_empty())
    .unwrap_or_default();
    let pri_sha_resolved = expected_sha.or(observed_sha);
    let sec_sha_resolved = expected_sec_sha.or(observed_sec_sha);
    let official_publisher = {
        let s = clean_exam_text(ctx.get("official_publisher"), Some(200));
        if s.is_empty() {
            authority.clone()
        } else {
            s
        }
    };

    let (schedule_url, schedule_sha) = if schedule_uses_secondary {
        if !secondary_url.is_empty() {
            (secondary_url.clone(), sec_sha_resolved.clone())
        } else {
            (String::new(), None)
        }
    } else if !retrieval_url.is_empty() {
        (retrieval_url.clone(), pri_sha_resolved.clone())
    } else {
        // Never bind PDF/dataset SHA-256 to an unhashed HTML landing page URL.
        (landing_url.clone(), None)
    };
    let (outcome_url, outcome_sha) = if outcome_uses_secondary {
        if !secondary_url.is_empty() {
            (secondary_url.clone(), sec_sha_resolved.clone())
        } else {
            (String::new(), None)
        }
    } else if !retrieval_url.is_empty() {
        (retrieval_url.clone(), pri_sha_resolved.clone())
    } else {
        (landing_url.clone(), None)
    };

    let section_hint = clean_exam_text(selector.get("section_hint"), Some(120));
    let schedule_locator = if section_hint.is_empty() {
        schedule_ver.best_locator.clone()
    } else {
        format!("{}; {section_hint}", schedule_ver.best_locator)
    };
    let outcome_locator = if section_hint.is_empty() {
        outcome_ver.best_locator.clone()
    } else {
        format!("{}; {section_hint}", outcome_ver.best_locator)
    };
    let source_locator = format!("schedule={schedule_locator} | outcome={outcome_locator}");

    let disruption_label = disruption_type_label(&disruption_type);
    let reason_label = reason_category_label(&reason_category);
    let lead_title = clean_exam_str(
        &format!(
            "Public Examination Conduct Observation ({disruption_label}): {exam_name} — {cycle_or_stage}"
        ),
        Some(195),
    );

    let delay_clause = match delay_days {
        Some(d) if d > 0 => format!(" Documented delay: {} day(s).", format_commas(d)),
        _ => String::new(),
    };
    let sat_clause = if students_sat {
        " Candidates sat/attempted the examination prior to the cancellation order."
    } else {
        ""
    };
    let cand_clause = match affected_candidates_count {
        Some(c) => format!(
            " Documented affected candidates: {} ({affected_candidates_basis}).",
            format_commas(c)
        ),
        None if unverified_affected_candidates_claimed.is_some() => {
            " Affected candidate count: not verified in cited official document.".to_string()
        }
        None => format!(" Affected candidate count: {affected_candidates_basis}."),
    };

    let summary = clean_exam_str(
        &format!(
            "Official documentary record for {exam_name} ({cycle_or_stage}; {jurisdiction}; {authority}): Original schedule ({scheduled_date_iso}, {schedule_document_ref}) stated: {schedule_summary} Subsequent conduct/outcome record ({actual_or_event_date_iso}, {outcome_document_ref}) recorded: {outcome_summary} Classification: {disruption_label}; recorded reason category: {reason_label}.{sat_clause}{delay_clause}{cand_clause} Verified against checksummed official primary records for neutral public-interest review."
        ),
        Some(1500),
    );

    let mut benign_list: Vec<String> = BENIGN_EXPLANATIONS.iter().map(|s| s.to_string()).collect();
    let extra_benign = clean_exam_text(spec.get("benign_explanation_context"), Some(300));
    if !extra_benign.is_empty() {
        benign_list.insert(0, extra_benign);
    }

    let fy_event = indian_fy_from_date(Some(event_dt));
    let fy_start = indian_fy_from_date(Some(sched_dt.min(event_dt)));
    let fy_end = indian_fy_from_date(Some(sched_dt.max(event_dt)));

    let schedule_cit = build_citation(
        "original_schedule",
        "Original Examination Schedule",
        if schedule_document_ref.is_empty() {
            format!("{exam_name} Schedule Notice")
        } else {
            schedule_document_ref.clone()
        },
        schedule_url,
        landing_url.clone(),
        official_publisher.clone(),
        schedule_locator.clone(),
        schedule_sha,
        if schedule_ver.excerpt.is_empty() {
            truncate_chars(&schedule_summary, 340)
        } else {
            schedule_ver.excerpt.clone()
        },
        schedule_ver.best_page,
    );

    let outcome_cit = build_citation(
        "conduct_outcome",
        "Examination Disruption / Outcome Record",
        if outcome_document_ref.is_empty() {
            format!("{exam_name} Outcome Notice")
        } else {
            outcome_document_ref.clone()
        },
        outcome_url,
        landing_url.clone(),
        official_publisher.clone(),
        outcome_locator.clone(),
        outcome_sha,
        if outcome_ver.excerpt.is_empty() {
            truncate_chars(&outcome_summary, 340)
        } else {
            outcome_ver.excerpt.clone()
        },
        outcome_ver.best_page,
    );

    let (bench_url, bench_sha) = if !retrieval_url.is_empty() {
        (retrieval_url.clone(), pri_sha_resolved.clone())
    } else {
        (landing_url.clone(), None)
    };
    let bench_landing = if !landing_url.is_empty() {
        landing_url.clone()
    } else {
        bench_url.clone()
    };
    let benchmark_cit = build_citation(
        "statutory_benchmark",
        "Audit Classification & Statutory Anchor",
        if statutory_anchor.is_empty() {
            format!("{rule_triggered} ({jurisdiction})")
        } else {
            statutory_anchor.clone()
        },
        bench_url,
        bench_landing,
        official_publisher,
        format!("rule={rule_triggered}; disruption={disruption_type}; reason={reason_category}"),
        bench_sha,
        clean_exam_str(
            &format!(
                "{rule_triggered}: Scheduled {scheduled_date_iso} vs Event {actual_or_event_date_iso} ({disruption_label}); verified {} schedule token(s) and {} outcome token(s) via word-boundary match in official bytes.",
                schedule_ver.matched_tokens.len(),
                outcome_ver.matched_tokens.len(),
            ),
            Some(360),
        ),
        None,
    );

    let safe_authority_key = clean_exam_str(&authority_key, Some(120));

    let mut anomaly_metrics = Map::new();
    anomaly_metrics.insert("case_key".into(), json!(safe_case_key));
    anomaly_metrics.insert("verdict".into(), json!("flagged_disruption"));
    anomaly_metrics.insert("signal_category".into(), json!(signal_category));
    anomaly_metrics.insert("triggered_rules".into(), json!(triggered_rules));
    anomaly_metrics.insert("exam_name".into(), json!(exam_name));
    anomaly_metrics.insert("exam_slug".into(), json!(safe_exam_slug));
    anomaly_metrics.insert("cycle_or_stage".into(), json!(cycle_or_stage));
    anomaly_metrics.insert("exam_year".into(), json!(exam_year));
    anomaly_metrics.insert("jurisdiction".into(), json!(jurisdiction));
    anomaly_metrics.insert("jurisdiction_level".into(), json!(jurisdiction_level));
    anomaly_metrics.insert("state_or_ut".into(), json!(state_or_ut));
    anomaly_metrics.insert("authority".into(), json!(authority));
    anomaly_metrics.insert("authority_key".into(), json!(safe_authority_key));
    anomaly_metrics.insert("authority_type".into(), json!(authority_type));
    anomaly_metrics.insert("exam_category".into(), json!(exam_category));
    anomaly_metrics.insert("scheduled_date".into(), json!(scheduled_date_iso));
    anomaly_metrics.insert("conduct_date".into(), json!(conduct_date_iso));
    anomaly_metrics.insert(
        "outcome_publication_date".into(),
        json!(outcome_publication_date_iso),
    );
    anomaly_metrics.insert(
        "actual_or_event_date".into(),
        json!(actual_or_event_date_iso),
    );
    anomaly_metrics.insert("delay_days".into(), json!(delay_days));
    anomaly_metrics.insert("disruption_type".into(), json!(disruption_type));
    anomaly_metrics.insert(
        "declared_disruption_type".into(),
        json!(declared_disruption_type),
    );
    anomaly_metrics.insert("label_conflict_detected".into(), json!(label_conflict));
    anomaly_metrics.insert("label_conflict_reason".into(), json!(label_conflict_reason));
    anomaly_metrics.insert("disruption_reason_category".into(), json!(reason_category));
    anomaly_metrics.insert(
        "students_took_exam_before_cancellation".into(),
        json!(students_sat),
    );
    anomaly_metrics.insert("schedule_summary".into(), json!(schedule_summary));
    anomaly_metrics.insert("schedule_document_ref".into(), json!(schedule_document_ref));
    anomaly_metrics.insert("schedule_excerpt".into(), json!(schedule_ver.excerpt));
    anomaly_metrics.insert("schedule_locator".into(), json!(schedule_locator));
    anomaly_metrics.insert(
        "schedule_tokens_matched".into(),
        json!(safe_schedule_tokens),
    );
    anomaly_metrics.insert("outcome_summary".into(), json!(outcome_summary));
    anomaly_metrics.insert("outcome_document_ref".into(), json!(outcome_document_ref));
    anomaly_metrics.insert("outcome_excerpt".into(), json!(outcome_ver.excerpt));
    anomaly_metrics.insert("outcome_locator".into(), json!(outcome_locator));
    anomaly_metrics.insert("outcome_tokens_matched".into(), json!(safe_outcome_tokens));
    anomaly_metrics.insert(
        "affected_candidates_count".into(),
        json!(affected_candidates_count),
    );
    anomaly_metrics.insert(
        "affected_candidates_count_verified".into(),
        json!(affected_candidates_count_verified),
    );
    if let Some(claimed_cnt) = unverified_affected_candidates_claimed {
        anomaly_metrics.insert(
            "unverified_affected_candidates_claimed".into(),
            json!(claimed_cnt),
        );
    }
    anomaly_metrics.insert(
        "affected_candidates_basis".into(),
        json!(affected_candidates_basis),
    );
    anomaly_metrics.insert("statutory_anchor".into(), json!(statutory_anchor));
    anomaly_metrics.insert(
        "secondary_role".into(),
        if secondary_role.is_empty() {
            Value::Null
        } else {
            json!(secondary_role)
        },
    );
    anomaly_metrics.insert("is_anchor_case".into(), json!(is_anchor_case));
    anomaly_metrics.insert("as_of_date".into(), json!(as_of_iso));
    anomaly_metrics.insert("source_locator".into(), json!(source_locator));

    let (lead_source_url, lead_artifact_sha256) = if !retrieval_url.is_empty() {
        (Some(retrieval_url), pri_sha_resolved)
    } else if !landing_url.is_empty() {
        (Some(landing_url), None)
    } else {
        (None, None)
    };

    let entity_short = truncate_chars(&authority, 160);
    let lead = AuditLead {
        title: lead_title,
        summary,
        methodology_code: AUDITING_GOVERNMENT_EXAMS_METHODOLOGY.to_string(),
        entity_name: entity_short.clone(),
        jurisdiction: jurisdiction.clone(),
        fiscal_year: fy_event,
        fiscal_year_start: Some(fy_start),
        fiscal_year_end: Some(fy_end),
        monetary_exposure_inr: 0.0,
        severity,
        anomaly_metrics,
        rule_triggered: rule_triggered.to_string(),
        source_locator: Some(source_locator),
        citations: vec![schedule_cit, outcome_cit, benchmark_cit],
        benign_explanations: benign_list,
        suggested_authority: entity_short,
        source_url: lead_source_url,
        artifact_sha256: lead_artifact_sha256,
        editorial_interpretation: None,
        plain_brief: None,
        plain_detail: None,
        amount_type: Some("public_examination_conduct".to_string()),
        ruleset_version: None,
    };

    let run_summary = clean_exam_str(
        &format!(
            "P9 flagged {safe_case_key} ({exam_name}, {jurisdiction}): {rule_triggered} ({disruption_type} / {reason_category}, severity={severity})."
        ),
        Some(1200),
    );
    meta.insert("verdict".into(), json!("flagged_disruption"));
    meta.insert("signal_category".into(), json!(signal_category));
    meta.insert("rule_triggered".into(), json!(rule_triggered));
    meta.insert("case_key".into(), json!(safe_case_key));
    meta.insert("exam_slug".into(), json!(safe_exam_slug));
    meta.insert("disruption_type".into(), json!(disruption_type));
    meta.insert(
        "declared_disruption_type".into(),
        json!(declared_disruption_type),
    );
    meta.insert("label_conflict_detected".into(), json!(label_conflict));
    meta.insert("unevaluable_count".into(), json!(0));
    meta.insert("omitted_leads".into(), json!(0));
    meta.insert("summary".into(), json!(run_summary));

    Ok(EngineOutput {
        leads: vec![lead],
        cleared_count: 0,
        unevaluable_count: 0,
        monetary_audited_inr: 0.0,
        omitted_leads: 0,
        amount_type: "public_examination_conduct".to_string(),
        engine_meta: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_spec(disruption_type: &str, reason: &str, sat: bool) -> Map<String, Value> {
        let mut spec = Map::new();
        spec.insert("case_key".into(), json!("nta-ugc-net-june-2024"));
        spec.insert("exam_name".into(), json!("UGC-NET June 2024"));
        spec.insert("exam_slug".into(), json!("ugc-net"));
        spec.insert("cycle_or_stage".into(), json!("June 2024 Cycle"));
        spec.insert("exam_year".into(), json!(2024));
        spec.insert("jurisdiction_level".into(), json!("union"));
        spec.insert("jurisdiction".into(), json!("Union of India"));
        spec.insert("authority".into(), json!("National Testing Agency"));
        spec.insert("authority_key".into(), json!("nta"));
        spec.insert("authority_type".into(), json!("central_testing_agency"));
        spec.insert("exam_category".into(), json!("teaching_and_faculty"));
        spec.insert("disruption_type".into(), json!(disruption_type));
        spec.insert("disruption_reason_category".into(), json!(reason));
        spec.insert("students_took_exam_before_cancellation".into(), json!(sat));
        spec.insert("scheduled_date".into(), json!("2024-06-18"));
        spec.insert("actual_or_event_date".into(), json!("2024-06-19"));
        spec.insert("delay_days".into(), json!(0));
        spec.insert("affected_candidates_count".into(), json!(908580));
        spec.insert(
            "affected_candidates_basis".into(),
            json!("Official NTA press release"),
        );
        spec.insert(
            "schedule_summary".into(),
            json!("Scheduled to be conducted on 18 June 2024 across India."),
        );
        spec.insert(
            "schedule_document_ref".into(),
            json!("NTA Public Notice dated 15.06.2024"),
        );
        spec.insert(
            "outcome_summary".into(),
            json!("Official conduct update published by authority."),
        );
        spec.insert(
            "outcome_document_ref".into(),
            json!("Ministry Press Release dated 19.06.2024"),
        );
        spec.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "18.06.2024"]),
        );
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "19.06.2024"]),
        );
        spec.insert("is_anchor_case".into(), json!(true));
        spec
    }

    fn page_rec(doc: &str, text: &str, extra_sha: Option<(&str, &str)>) -> Record {
        let mut rec = Map::new();
        rec.insert("page".into(), json!(1));
        rec.insert("raw_text".into(), json!(text));
        if !doc.is_empty() {
            rec.insert("document".into(), json!(doc));
        }
        if let Some((k, v)) = extra_sha {
            rec.insert(k.into(), json!(v));
        }
        rec
    }

    #[test]
    fn corroborating_documents_must_each_support_both_claims() {
        let mut spec = base_spec("delayed", "administrative_or_logistical", false);
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["stands withdrawn", "19.06.2024"]),
        );
        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        ctx.insert(
            "retrieval_url".into(),
            json!("https://example.gov.in/primary.pdf"),
        );
        ctx.insert(
            "secondary_url".into(),
            json!("https://example.gov.in/secondary.pdf"),
        );
        ctx["auditing_government_exams"]["secondary_role"] = json!("corroborating_record");
        let first="National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across centres.";
        let second="Notice dated 19.06.2024: The UGC-NET recruitment notification stands withdrawn with immediate effect prior to conduct.";
        let complete = format!("{first} {second}");
        let run = |ctx: &Context, a: &str, b: &str| {
            let page = |role: &str, text: &str| {
                json!({"document":role,"page":1,"raw_text":text})
                    .as_object()
                    .unwrap()
                    .clone()
            };
            run_p9(&[page("primary", a), page("secondary", b)], ctx).unwrap()
        };
        for (a, b) in [(first, second), (first, &complete), (&complete, second)] {
            let out = run(&ctx, a, b);
            assert_eq!(out.unevaluable_count, 1, "{a} / {b}");
            assert_eq!(out.cleared_count, 0);
            assert!(out.leads.is_empty());
        }
        let out = run(
            &ctx,
            &complete,
            &format!("Additional official confirmation. {complete}"),
        );
        assert_eq!(out.leads.len(), 1, "{:?}", out.engine_meta);
        let cites = &out.leads[0].citations;
        assert_eq!(
            cites[0].source_url.as_deref(),
            Some("https://example.gov.in/primary.pdf")
        );
        assert_eq!(
            cites[1].source_url.as_deref(),
            Some("https://example.gov.in/secondary.pdf")
        );
        for role in [json!("unknown"), json!(true)] {
            ctx["auditing_government_exams"]["secondary_role"] = role;
            assert_eq!(
                run(&ctx, first, second).engine_meta["reason"],
                "invalid_secondary_role"
            );
        }
    }

    #[test]
    fn reclassifies_delayed_with_withdrawal_evidence_to_cancelled_before_conduct() {
        let mut spec = base_spec("delayed", "administrative_or_logistical", false);
        spec.insert("secondary_role".into(), json!("outcome_document"));
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["stands withdrawn", "19.06.2024"]),
        );

        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        ctx.insert(
            "retrieval_url".into(),
            json!("https://nta.ac.in/schedule.pdf"),
        );
        ctx.insert(
            "secondary_url".into(),
            json!("https://nta.ac.in/withdrawal.pdf"),
        );

        let records = vec![
            page_rec(
                "primary",
                "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across centres.",
                None,
            ),
            page_rec(
                "secondary",
                "Notice dated 19.06.2024: The UGC-NET recruitment notification stands withdrawn with immediate effect prior to conduct.",
                None,
            ),
        ];

        let out = run_p9(&records, &ctx).expect("run_p9 succeeds");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.unevaluable_count, 0);
        let lead = &out.leads[0];
        assert_eq!(lead.rule_triggered, "P9-CANCELLED-BEFORE-CONDUCT");
        assert_eq!(
            lead.anomaly_metrics.get("disruption_type"),
            Some(&json!("cancelled_before_conduct"))
        );
        assert_eq!(
            lead.anomaly_metrics.get("declared_disruption_type"),
            Some(&json!("delayed"))
        );
        assert_eq!(
            lead.anomaly_metrics.get("label_conflict_detected"),
            Some(&json!(true))
        );
        let rules: Vec<&str> = lead
            .anomaly_metrics
            .get("triggered_rules")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        assert!(rules.contains(&"P9-LABEL-EVIDENCE-CONFLICT"));
    }

    #[test]
    fn fails_closed_when_flawless_conduct_conflicts_with_disruption_evidence() {
        let mut spec = base_spec("flawless_conduct", "none_flawless", false);
        spec.insert("secondary_role".into(), json!("outcome_document"));
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "19.06.2024"]),
        );

        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));

        let records = vec![
            page_rec(
                "primary",
                "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across India.",
                None,
            ),
            page_rec(
                "secondary",
                "Press Release dated 19.06.2024: The UGC-NET examination is cancelled and will be conducted afresh.",
                None,
            ),
        ];

        let out = run_p9(&records, &ctx).expect("run_p9 succeeds");
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("disruption_label_evidence_conflict"))
        );
    }

    #[test]
    fn negated_disruption_phrase_does_not_conflict_with_flawless_conduct() {
        let mut spec = base_spec("flawless_conduct", "none_flawless", false);
        spec.insert("secondary_role".into(), json!("outcome_document"));
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "19.06.2024"]),
        );

        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));

        let records = vec![
            page_rec(
                "primary",
                "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across India.",
                None,
            ),
            page_rec(
                "secondary",
                "Clarification dated 19.06.2024: The UGC-NET examination was not cancelled and was conducted smoothly without any disruption.",
                None,
            ),
        ];

        let out = run_p9(&records, &ctx).expect("run_p9 succeeds");
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 1);
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(
            out.engine_meta.get("verdict"),
            Some(&json!("cleared_flawless_conduct"))
        );
    }

    #[test]
    fn fails_closed_on_primary_and_secondary_sha256_mismatch_and_digest_flag() {
        let spec = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );

        // 1. digest_verified == false
        let mut ctx1 = Map::new();
        ctx1.insert(
            "auditing_government_exams".into(),
            Value::Object(spec.clone()),
        );
        ctx1.insert("digest_verified".into(), json!(false));
        let recs = vec![page_rec(
            "primary",
            "UGC-NET scheduled 18.06.2024 and cancelled on 19.06.2024 after integrity review.",
            None,
        )];
        let out1 = run_p9(&recs, &ctx1).expect("run_p9 succeeds");
        assert_eq!(out1.unevaluable_count, 1);
        assert_eq!(
            out1.engine_meta.get("reason"),
            Some(&json!("digest_verification_failed"))
        );

        // 2. primary record-level SHA mismatch
        let mut ctx2 = Map::new();
        ctx2.insert(
            "auditing_government_exams".into(),
            Value::Object(spec.clone()),
        );
        ctx2.insert("expected_sha256".into(), json!("aaa111"));
        let recs2 = vec![page_rec(
            "primary",
            "UGC-NET scheduled 18.06.2024 and cancelled on 19.06.2024 after integrity review.",
            Some(("observed_sha256", "bbb222")),
        )];
        let out2 = run_p9(&recs2, &ctx2).expect("run_p9 succeeds");
        assert_eq!(out2.unevaluable_count, 1);
        assert_eq!(
            out2.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );

        // 3. secondary record-level SHA mismatch
        let mut ctx3 = Map::new();
        ctx3.insert("auditing_government_exams".into(), Value::Object(spec));
        ctx3.insert("secondary_expected_sha256".into(), json!("ccc333"));
        let recs3 = vec![
            page_rec(
                "primary",
                "UGC-NET scheduled 18.06.2024 across centres in India.",
                None,
            ),
            page_rec(
                "secondary",
                "UGC-NET cancellation notice dated 19.06.2024 following integrity alert.",
                Some(("secondary_sha256", "ddd444")),
            ),
        ];
        let out3 = run_p9(&recs3, &ctx3).expect("run_p9 succeeds");
        assert_eq!(out3.unevaluable_count, 1);
        assert_eq!(
            out3.engine_meta.get("reason"),
            Some(&json!("secondary_sha256_mismatch"))
        );
    }

    #[test]
    fn word_boundary_prevents_substring_false_matches() {
        assert!(match_token_in_norm("net", "ugc-net examination").is_some());
        assert!(match_token_in_norm("net", "internet portal notice").is_none());
        assert!(match_token_in_norm("paper i", "paper ii answer key").is_none());
        assert!(match_token_in_norm("paper i", "paper i answer key").is_some());
        assert!(match_token_in_norm("2024", "id 20240 issued").is_none());
        assert!(match_token_in_norm("18.06.2024", "dated 18.06.2024 notice").is_some());
    }

    #[test]
    fn flawless_conduct_separates_conduct_date_from_post_conduct_notice_date() {
        let mut spec = base_spec("flawless_conduct", "none_flawless", false);
        spec.insert("scheduled_date".into(), json!("2025-04-07"));
        spec.insert("actual_or_event_date".into(), json!("2025-05-15"));
        spec.insert("delay_days".into(), json!(0));
        spec.insert(
            "schedule_evidence_tokens".into(),
            json!(["07.04.2025", "interview"]),
        );
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["15.05.2025", "selected candidates"]),
        );
        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        let recs = vec![page_rec(
            "primary",
            "Public Service Commission notice dated 15.05.2025: Following the interview held on 07.04.2025 as scheduled, the list of selected candidates is published.",
            None,
        )];
        let out = run_p9(&recs, &ctx).expect("run_p9 succeeds");
        assert_eq!(out.cleared_count, 1);
        assert_eq!(
            out.engine_meta.get("conduct_date"),
            Some(&json!("2025-04-07"))
        );
        assert_eq!(
            out.engine_meta.get("outcome_publication_date"),
            Some(&json!("2025-05-15"))
        );
        let summary = out
            .engine_meta
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            summary.contains("confirmed conducted on 2025-04-07")
                && summary.contains("post-conduct notice dated 2025-05-15"),
            "clearance summary must not report notice date as conduct date: {summary}"
        );
        assert!(!summary.contains("conducted as scheduled on 2025-05-15"));
    }

    #[test]
    fn rejects_clearance_and_notices_dated_after_as_of_date() {
        // D-10: Flawless conduct clearance citing a notice dated after as_of_date (like task 0283)
        // must fail closed as unevaluable rather than clearing.
        let mut spec = base_spec("flawless_conduct", "none_flawless", false);
        spec.insert("scheduled_date".into(), json!("2026-11-14"));
        spec.insert("conduct_date".into(), json!("2026-11-14"));
        spec.insert("actual_or_event_date".into(), json!("2026-12-31"));
        spec.insert("notice_date".into(), json!("2026-12-31"));
        spec.insert("delay_days".into(), json!(0));
        spec.insert(
            "schedule_evidence_tokens".into(),
            json!(["14th November 2026", "Notification"]),
        );
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["31st December 2026", "merit"]),
        );
        let mut ctx = Map::new();
        ctx.insert("as_of_date".into(), json!("2026-11-28"));
        ctx.insert(
            "auditing_government_exams".into(),
            Value::Object(spec.clone()),
        );
        let recs = vec![page_rec(
            "primary",
            "Official Notification dated 14th November 2026 regarding merit list valid up to 31st December 2026.",
            None,
        )];
        let out = run_p9(&recs, &ctx).expect("run_p9");
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("notice_date_after_as_of_date"))
        );

        // Even without explicit notice_date, flawless_conduct with event_date > as_of_date fails closed.
        let mut spec_implicit = spec.clone();
        spec_implicit.remove("notice_date");
        let mut ctx_implicit = Map::new();
        ctx_implicit.insert("as_of_date".into(), json!("2026-11-28"));
        ctx_implicit.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_implicit),
        );
        let out_implicit = run_p9(&recs, &ctx_implicit).expect("run_p9 implicit");
        assert_eq!(out_implicit.cleared_count, 0);
        assert_eq!(out_implicit.unevaluable_count, 1);
        assert_eq!(
            out_implicit.engine_meta.get("reason"),
            Some(&json!("notice_date_after_as_of_date"))
        );

        // Flawless conduct with conduct_date > as_of_date fails closed as conduct_date_after_as_of_date.
        let mut spec_future_conduct = base_spec("flawless_conduct", "none_flawless", false);
        spec_future_conduct.insert("scheduled_date".into(), json!("2025-05-20"));
        spec_future_conduct.insert("actual_or_event_date".into(), json!("2025-05-20"));
        spec_future_conduct.insert("delay_days".into(), json!(0));
        spec_future_conduct.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "20.05.2025"]),
        );
        spec_future_conduct.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "20.05.2025"]),
        );
        let mut ctx_future = Map::new();
        ctx_future.insert("as_of_date".into(), json!("2025-05-10"));
        ctx_future.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_future_conduct),
        );
        let recs_future = vec![page_rec(
            "primary",
            "Official notice for UGC-NET scheduled on 20.05.2025 conducted smoothly.",
            None,
        )];
        let out_future = run_p9(&recs_future, &ctx_future).expect("run_p9 future conduct");
        assert_eq!(out_future.cleared_count, 0);
        assert_eq!(out_future.unevaluable_count, 1);
        assert_eq!(
            out_future.engine_meta.get("reason"),
            Some(&json!("notice_date_after_as_of_date"))
        );

        // Disrupted exam postponed to a future date (actual_or_event_date > as_of_date) via a
        // notice published BEFORE as_of_date still evaluates normally!
        let mut spec_postponed = base_spec("postponed", "administrative_or_logistical", false);
        spec_postponed.insert("scheduled_date".into(), json!("2026-11-02"));
        spec_postponed.insert("actual_or_event_date".into(), json!("2026-12-15"));
        spec_postponed.insert("notice_date".into(), json!("2026-10-15"));
        spec_postponed.insert(
            "outcome_document_ref".into(),
            json!("Public Notice dated 15.10.2026"),
        );
        spec_postponed.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "02.11.2026"]),
        );
        spec_postponed.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "15.12.2026"]),
        );
        let mut ctx_postponed = Map::new();
        ctx_postponed.insert("as_of_date".into(), json!("2026-11-28"));
        ctx_postponed.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_postponed),
        );
        let recs_postponed = vec![page_rec(
            "primary",
            "Public Notice dated 15.10.2026: UGC-NET scheduled on 02.11.2026 is postponed to 15.12.2026.",
            None,
        )];
        let out_postponed = run_p9(&recs_postponed, &ctx_postponed).expect("run_p9 postponed");
        assert_eq!(out_postponed.leads.len(), 1);
        assert_eq!(out_postponed.unevaluable_count, 0);
    }

    fn shared_exam_notice(text: &str, delay: i64, schedule: Option<&str>) -> EngineOutput {
        let mut spec = base_spec("delayed", "administrative_or_logistical", false);
        spec.insert("delay_days".into(), json!(delay));
        spec.insert("is_anchor_case".into(), json!(false));
        let mut records = vec![];
        if let Some(s) = schedule {
            spec.insert("secondary_role".into(), json!("outcome_document"));
            records.push(page_rec("primary", s, None));
        }
        records.push(page_rec(
            if schedule.is_some() {
                "secondary"
            } else {
                "primary"
            },
            text,
            None,
        ));
        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        run_p9(&records, &ctx).unwrap()
    }

    #[test]
    fn shared_notice_does_not_transfer_candidate_count_between_exams() {
        let notice = "UGC-NET scheduled on 18.06.2024 was delayed to 19.06.2024 due to heavy rain.";
        let other = "CSIR-NET was postponed by 14 days for 9,08,580 registered candidates.";
        for source in [
            format!("1. {other}\n2. {notice}"),
            format!("1. {notice}\n2. {other}"),
        ] {
            let out = shared_exam_notice(&source, 1, None);
            assert_eq!(out.leads[0].severity, Severity::Medium, "{source}");
            assert_eq!(
                out.leads[0].anomaly_metrics["affected_candidates_count"],
                Value::Null
            );
        }
        let schedule = format!("1. {other}\n2. UGC-NET is scheduled for 18.06.2024.");
        let out = shared_exam_notice(notice, 1, Some(&schedule));
        assert_eq!(out.leads[0].severity, Severity::Medium);
        let own = "1. UGC-NET is scheduled for 18.06.2024 for 9,08,580 candidates.\n2. CSIR-NET is scheduled separately.";
        let out = shared_exam_notice(notice, 1, Some(own));
        assert_eq!(out.leads[0].severity, Severity::Critical);
        assert_eq!(
            out.leads[0].anomaly_metrics["affected_candidates_count_verified"],
            json!(true)
        );
    }

    #[test]
    fn shared_notice_does_not_transfer_delay_between_exams() {
        let out = shared_exam_notice(
            "1. CSIR-NET was postponed by 14 days.\n2. UGC-NET scheduled on 18.06.2024 was delayed to 19.06.2024 due to heavy rain.",
            14, None,
        );
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("delay_days_date_mismatch"))
        );
        let out = shared_exam_notice(
            "1. CSIR-NET was conducted as planned.\n2. UGC-NET scheduled on 18.06.2024 was postponed by 14 days as per notice dated 19.06.2024.",
            14, None,
        );
        assert_eq!(out.leads.len(), 1, "{:?}", out.engine_meta);
    }

    #[test]
    fn shared_notice_cancellation_of_other_exam_does_not_leak_into_target_exam() {
        // D-34 Case 1: Single-page numbered shared notice where Exam A is cancelled and Exam B
        // (target) was conducted flawlessly -> Exam B MUST clear!
        let mut spec_flawless = base_spec("flawless_conduct", "none_flawless", false);
        spec_flawless.insert("exam_name".into(), json!("UGC-NET June 2024"));
        spec_flawless.insert("exam_slug".into(), json!("ugc-net"));
        spec_flawless.insert("secondary_role".into(), json!("outcome_document"));
        spec_flawless.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "19.06.2024"]),
        );
        let mut ctx = Map::new();
        ctx.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_flawless.clone()),
        );
        let shared_numbered = vec![
            page_rec(
                "primary",
                "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across India.",
                None,
            ),
            page_rec(
                "secondary",
                "NTA Consolidated Press Release dated 19.06.2024:\n1. CSIR-NET 2024 examination is hereby cancelled with immediate effect.\n2. UGC-NET June 2024 examination was conducted smoothly across all centres and results are declared.",
                None,
            ),
        ];
        let out1 = run_p9(&shared_numbered, &ctx).expect("run_p9 shared numbered");
        assert_eq!(
            out1.cleared_count, 1,
            "CSIR-NET cancellation must not flip UGC-NET to conflict: {:?}",
            out1.engine_meta
        );
        assert_eq!(out1.unevaluable_count, 0);

        // D-34 Case 2: Reversed order prose on same page (Target flawless first, Other exam cancelled second).
        let shared_prose_rev = vec![
            page_rec(
                "primary",
                "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across India.",
                None,
            ),
            page_rec(
                "secondary",
                "NTA Press Release dated 19.06.2024: The UGC-NET June 2024 examination was conducted smoothly across all centres. Separately, the CSIR-NET 2024 examination stands cancelled with immediate effect.",
                None,
            ),
        ];
        let out2 = run_p9(&shared_prose_rev, &ctx).expect("run_p9 shared prose rev");
        assert_eq!(
            out2.cleared_count, 1,
            "Trailing CSIR-NET cancellation must not leak into UGC-NET: {:?}",
            out2.engine_meta
        );
        assert_eq!(out2.unevaluable_count, 0);

        // D-34 Case 3: Multi-page shared notice where Page 1 cancels Exam A and Page 2 clears Exam B.
        let mut spec_multipage = spec_flawless;
        spec_multipage.insert(
            "record_selector".into(),
            json!({"schedule_page": 1, "outcome_page": 2}),
        );
        let mut ctx_mp = Map::new();
        ctx_mp.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_multipage),
        );
        let mut page2 = page_rec(
            "secondary",
            "Press Release dated 19.06.2024: UGC-NET June 2024 was conducted smoothly across 317 cities.",
            None,
        );
        page2.insert("page".into(), json!(2));
        let multipage_recs = vec![
            page_rec(
                "primary",
                "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across India.",
                None,
            ),
            page_rec(
                "secondary",
                "Notice: CSIR-NET 2024 examination is hereby cancelled with immediate effect due to administrative reasons.",
                None,
            ),
            page2,
        ];
        let out3 = run_p9(&multipage_recs, &ctx_mp).expect("run_p9 multipage");
        assert_eq!(
            out3.cleared_count, 1,
            "Page 1 cancellation must not leak onto Page 2 exam"
        );
        assert_eq!(out3.unevaluable_count, 0);

        // D-34 Case 4: Shared UPSC notice where CBI DSP LDCE stands withdrawn while UPSC ESE
        // Prelims 2025 is delayed/revised without an explicit 'postponed' keyword -> ESE Prelims
        // must NOT be wrongly reclassified to cancelled_before_conduct!
        let mut spec_ese = base_spec("delayed", "administrative_or_logistical", false);
        spec_ese.insert(
            "exam_name".into(),
            json!("UPSC Engineering Services (Preliminary) Examination, 2025"),
        );
        spec_ese.insert("exam_slug".into(), json!("upsc-ese-prelims"));
        spec_ese.insert(
            "authority".into(),
            json!("Union Public Service Commission (UPSC)"),
        );
        spec_ese.insert("secondary_role".into(), json!("outcome_document"));
        spec_ese.insert(
            "schedule_evidence_tokens".into(),
            json!(["Engineering Services", "18.06.2024"]),
        );
        spec_ese.insert(
            "outcome_evidence_tokens".into(),
            json!(["inclusion of IRMS in ESE, 2025", "08.06.2025"]),
        );
        let mut ctx_ese = Map::new();
        ctx_ese.insert("auditing_government_exams".into(), Value::Object(spec_ese));
        let shared_upsc = vec![
            page_rec(
                "primary",
                "UPSC Calendar: Engineering Services (Preliminary) Examination scheduled on 18.06.2024.",
                None,
            ),
            page_rec(
                "secondary",
                "UPSC Programme Update:\n1. CBI (DSP) LDCE, 2024 recruitment notification stands withdrawn with immediate effect.\n2. Engineering Services (Preliminary) Examination, 2025: inclusion of IRMS in ESE, 2025 shifted conduct to 08.06.2025.",
                None,
            ),
        ];
        let out4 = run_p9(&shared_upsc, &ctx_ese).expect("run_p9 shared upsc");
        assert_eq!(out4.leads.len(), 1);
        assert_eq!(
            out4.leads[0].anomaly_metrics.get("disruption_type"),
            Some(&json!("delayed")),
            "CBI LDCE withdrawal must not reclassify ESE Prelims to cancelled_before_conduct"
        );
        assert_eq!(
            out4.leads[0].anomaly_metrics.get("label_conflict_detected"),
            Some(&json!(false))
        );

        // D-34 Case 5 (Negative control): Genuine single-exam multi-sentence cancellation STILL
        // fails closed as disruption_label_evidence_conflict via anaphoric continuation!
        let mut spec_genuine = base_spec("flawless_conduct", "none_flawless", false);
        spec_genuine.insert("secondary_role".into(), json!("outcome_document"));
        spec_genuine.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "19.06.2024"]),
        );
        let mut ctx_gen = Map::new();
        ctx_gen.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_genuine),
        );
        let genuine_cancel = vec![
            page_rec(
                "primary",
                "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across India.",
                None,
            ),
            page_rec(
                "secondary",
                "PUBLIC NOTICE — UGC-NET JUNE 2024 (Dated 19.06.2024).\nThe examination is hereby cancelled with immediate effect and will be conducted afresh.",
                None,
            ),
        ];
        let out5 = run_p9(&genuine_cancel, &ctx_gen).expect("run_p9 genuine cancel");
        assert_eq!(out5.cleared_count, 0);
        assert_eq!(out5.unevaluable_count, 1);
        assert_eq!(
            out5.engine_meta.get("reason"),
            Some(&json!("disruption_label_evidence_conflict"))
        );
    }

    #[test]
    fn queued_exam_examples_use_current_rules_and_their_own_notice_dates() {
        let projects = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../projects");
        let read = |file: &str| -> Value {
            serde_json::from_slice(&std::fs::read(projects.join(file)).unwrap()).unwrap()
        };
        let manifest = read("auditing-government-exams.json");
        let coverage = read("auditing-government-exams/coverage.json");
        let tasks = manifest["tasks"].as_array().unwrap();
        let mut mismatches = Vec::new();
        for group in ["anchor_cases", "sample_leads"] {
            for row in coverage[group].as_array().unwrap() {
                // These fixtures describe the catalog, before documentary checks.
                if !row["finding_id"].is_null() {
                    continue;
                }
                let task_id = &row["task_id"];
                let task = tasks.iter().find(|t| &t["id"] == task_id).unwrap();
                let spec = &task["payload"]["context"]["auditing_government_exams"];
                let (flagged, rule, signal, _, severity) = evaluate_exam_disruption_rule(
                    spec["disruption_type"].as_str().unwrap(),
                    spec["disruption_reason_category"].as_str().unwrap(),
                    spec["students_took_exam_before_cancellation"]
                        .as_bool()
                        .unwrap(),
                    spec["delay_days"].as_i64(),
                    spec["affected_candidates_count"].as_i64(),
                    spec["is_anchor_case"].as_bool().unwrap(),
                    None,
                );
                if !flagged
                    || row["severity"] != severity.as_str()
                    || row["notice_date"] != spec["notice_date"]
                    || (group == "sample_leads"
                        && (row["rule_triggered"] != rule || row["signal_category"] != signal))
                {
                    mismatches.push(format!(
                        "{group} {task_id} expected {rule} {severity} and notice {}",
                        spec["notice_date"]
                    ));
                }
            }
        }
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    }

    #[test]
    fn checked_in_p9_manifest_and_csv_satisfy_d10_and_d80_invariants() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let manifest_path = root.join("projects/auditing-government-exams.json");
        let csv_path = root.join("projects/auditing-government-exams/documents.csv");
        let manifest: Value = serde_json::from_str(
            &std::fs::read_to_string(&manifest_path).expect("read auditing-government-exams.json"),
        )
        .expect("parse auditing-government-exams.json");
        let tasks = manifest
            .get("tasks")
            .and_then(Value::as_array)
            .expect("tasks array");

        // D-10: No flawless_conduct task in manifest may cite a conduct/notice/event date after as_of_date.
        // D-80: No two tasks may duplicate identical (sha256, dates, schedule_tokens, outcome_tokens),
        //       and duplicate IBPS Corrigendum-CRP-RRB-XIV-1.pdf must be absent from manifest & CSV.
        let mut seen_sigs = std::collections::HashSet::new();
        let mut seen_ibps_rrb_xiv = 0usize;
        for task in tasks {
            let tid = task.get("id").and_then(Value::as_str).unwrap_or("");
            assert_ne!(
                tid, "p9-union-ibps-common-recruitment-process-corrig-0459",
                "duplicate IBPS task 0459 must be removed"
            );
            let payload = task
                .get("payload")
                .and_then(Value::as_object)
                .expect("payload");
            let ctx = payload
                .get("context")
                .and_then(Value::as_object)
                .expect("ctx");
            let spec = ctx
                .get("auditing_government_exams")
                .and_then(Value::as_object)
                .expect("spec");

            if payload.get("expected_sha256").and_then(Value::as_str)
                == Some("ebbbffb1b0b04e74ecf2e57b1b8e92e1b3d3f1ba65d1f57d87c84c9a4a08ef92")
            {
                seen_ibps_rrb_xiv += 1;
            }

            let as_of = parse_iso_date(ctx.get("as_of_date")).expect("as_of_date");
            if let Some(nd) = parse_iso_date(spec.get("notice_date")) {
                assert!(
                    nd <= as_of,
                    "task {tid} has notice_date {nd} after as_of_date {as_of}"
                );
            }
            if spec.get("disruption_type").and_then(Value::as_str) == Some("flawless_conduct") {
                let ev = parse_iso_date(spec.get("actual_or_event_date")).expect("event_date");
                let sd = parse_iso_date(spec.get("scheduled_date")).expect("sched_date");
                assert!(
                    ev <= as_of && sd <= as_of,
                    "flawless_conduct task {tid} has date after as_of_date {as_of}"
                );
            }

            let sig = (
                payload
                    .get("expected_sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                payload
                    .get("secondary_expected_sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                spec.get("scheduled_date")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                spec.get("actual_or_event_date")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                spec.get("schedule_evidence_tokens").cloned(),
                spec.get("outcome_evidence_tokens").cloned(),
            );
            assert!(
                seen_sigs.insert(sig),
                "duplicate P9 task signature detected at {tid}"
            );
        }
        assert_eq!(
            seen_ibps_rrb_xiv, 1,
            "IBPS Corrigendum-CRP-RRB-XIV PDF must appear exactly once in manifest"
        );

        let csv_text = std::fs::read_to_string(&csv_path).expect("read documents.csv");
        let sha_hits = csv_text
            .lines()
            .filter(|ln| {
                ln.contains("ebbbffb1b0b04e74ecf2e57b1b8e92e1b3d3f1ba65d1f57d87c84c9a4a08ef92")
            })
            .count();
        assert_eq!(
            sha_hits, 1,
            "IBPS Corrigendum-CRP-RRB-XIV SHA must appear exactly once in documents.csv"
        );
        assert!(!csv_text.contains("p9-doc-220c3200405f"));
    }

    #[test]
    fn f004_ungrounded_affected_candidates_does_not_escalate_or_emit_count() {
        let mut spec = base_spec("delayed", "administrative_or_logistical", false);
        spec.insert("is_anchor_case".into(), json!(false));
        spec.insert("delay_days".into(), json!(1));
        spec.insert("affected_candidates_count".into(), json!(908580));
        spec.insert(
            "affected_candidates_basis".into(),
            json!("Approx. appeared candidates reported in notice"),
        );
        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        let recs = vec![page_rec(
            "primary",
            "Public Notice: UGC-NET scheduled on 18.06.2024 is delayed to 19.06.2024 due to administrative reasons.",
            None,
        )];
        let out = run_p9(&recs, &ctx).expect("run_p9 succeeds");
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        assert_eq!(lead.severity, Severity::Medium);
        assert_eq!(
            lead.anomaly_metrics.get("affected_candidates_count"),
            Some(&Value::Null)
        );
        assert_eq!(
            lead.anomaly_metrics
                .get("affected_candidates_count_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            lead.anomaly_metrics
                .get("unverified_affected_candidates_claimed"),
            Some(&json!(908580))
        );
        assert!(!lead.summary.contains("Documented affected candidates:"));

        // When the document explicitly prints the candidate count ("9,08,580"), it verifies & escalates.
        let recs_ok = vec![page_rec(
            "primary",
            "Public Notice: UGC-NET scheduled on 18.06.2024 is delayed to 19.06.2024 affecting 9,08,580 appeared candidates.",
            None,
        )];
        let out_ok = run_p9(&recs_ok, &ctx).expect("run_p9 succeeds");
        assert_eq!(out_ok.leads[0].severity, Severity::Critical);
        assert_eq!(
            out_ok.leads[0]
                .anomaly_metrics
                .get("affected_candidates_count"),
            Some(&json!(908580))
        );
        assert_eq!(
            out_ok.leads[0]
                .anomaly_metrics
                .get("affected_candidates_count_verified"),
            Some(&json!(true))
        );
    }

    #[test]
    fn f043_rejects_contradictory_notice_date_while_preserving_valid_and_null_cases() {
        // Contradictory notice_date vs outcome_document_ref -> unevaluable
        let mut spec_bad = base_spec("delayed", "administrative_or_logistical", false);
        spec_bad.insert("notice_date".into(), json!("2025-04-01"));
        spec_bad.insert(
            "outcome_document_ref".into(),
            json!("NTA Press Release dated 06 May 2025"),
        );
        let mut ctx_bad = Map::new();
        ctx_bad.insert("auditing_government_exams".into(), Value::Object(spec_bad));
        let recs = vec![page_rec(
            "primary",
            "UGC-NET scheduled 18.06.2024 delayed per Press Release dated 19.06.2024.",
            None,
        )];
        let out_bad = run_p9(&recs, &ctx_bad).expect("run_p9");
        assert_eq!(out_bad.unevaluable_count, 1);
        assert_eq!(
            out_bad.engine_meta.get("reason"),
            Some(&json!("notice_date_ref_mismatch"))
        );

        // Valid p9-...-0283 pattern: notice_date matches outcome_document_ref, while outcome_evidence_tokens
        // contains merit-validity date ("31st December 2026") -> MUST NOT reject!
        let mut spec_0283 = base_spec("flawless_conduct", "none_flawless", false);
        spec_0283.insert("scheduled_date".into(), json!("2026-11-14"));
        spec_0283.insert("conduct_date".into(), json!("2026-11-14"));
        spec_0283.insert("actual_or_event_date".into(), json!("2026-11-14"));
        spec_0283.insert("notice_date".into(), json!("2026-11-14"));
        spec_0283.insert("delay_days".into(), json!(0));
        spec_0283.insert(
            "outcome_document_ref".into(),
            json!("Administration of UT of Dadra & Nagar Haveli Official Notice (2026-11-14)"),
        );
        spec_0283.insert(
            "schedule_evidence_tokens".into(),
            json!(["14th November 2026", "Notification"]),
        );
        spec_0283.insert(
            "outcome_evidence_tokens".into(),
            json!(["31st December 2026", "merit"]),
        );
        let mut ctx_0283 = Map::new();
        ctx_0283.insert("as_of_date".into(), json!("2026-11-28"));
        ctx_0283.insert("auditing_government_exams".into(), Value::Object(spec_0283));
        let recs_0283 = vec![page_rec(
            "primary",
            "Official Notification dated 14th November 2026 regarding merit list valid up to 31st December 2026.",
            None,
        )];
        let out_0283 = run_p9(&recs_0283, &ctx_0283).expect("run_p9 0283");
        assert_eq!(out_0283.cleared_count, 1);
        assert_eq!(out_0283.unevaluable_count, 0);

        // Valid notice_date: null -> MUST NOT reject!
        let mut spec_null = base_spec("delayed", "administrative_or_logistical", false);
        spec_null.insert("notice_date".into(), Value::Null);
        let mut ctx_null = Map::new();
        ctx_null.insert("auditing_government_exams".into(), Value::Object(spec_null));
        let out_null = run_p9(&recs, &ctx_null).expect("run_p9 null notice_date");
        assert_eq!(out_null.leads.len(), 1);
        assert_eq!(out_null.unevaluable_count, 0);
    }

    #[test]
    fn candidate_count_is_exact_and_keeps_the_printed_units() {
        for (count, text) in [
            (500_000, "4.99 lakh candidates attended."),
            (50_000, "0.499 lakh applicants sat for the exam."),
            (100_000, "1,00,00,0 registered candidates."),
            (50_000, "50,000.00000001 candidates attended."),
            (50, "50% of candidates attended."),
            (50, "Attendance: 50 per cent of the registered candidates."),
            (50, "Registration is open. Candidates: -50."),
            (50, "Between 25–50 students sat for this exam."),
            (50, "Applications from 50 to 100 candidates."),
            (50, "Candidate roll number: 50."),
            (50, "Candidates paid a processing charge of 50."),
            (
                50,
                "Registration for candidates closed. There were 50 vacancies.",
            ),
            (50, "Candidates were present. There were 50 rooms."),
            (50, "50 candidate feedback submissions."),
            (50, "Candidates: 50 exam centres."),
            (2024, "Candidates registered in 2024."),
            (2024, "Candidates who appeared in the June 2024 exam: 50."),
            (50, "Over 50 applicants."),
            (50, "The 50th candidate appeared for the exam."),
            (50, "At least 50 candidates were shortlisted."),
            (50, "50 candidate ID cards."),
            (50, "The fee is ₹50 per candidate."),
            (50, "A total of 50,000 candidates were affected."),
        ] {
            assert!(!verify_affected_candidates(count, text), "{text}");
        }
        for (count, text) in [
            (500_000, "5 lakh registered candidates attended."),
            (50_000, "0.05 million applicants appeared."),
            (1_200_000, "1,200,000 shortlisted students."),
            (908_580, "Appeared: 9,08,580."),
            (369, "Results of 369 Class X students were withheld."),
            (302, "302 (190 + 85 + 27) candidates were recommended."),
            (60, "60 (Sixty) candidates appeared."),
            (50, "Candidates - 50."),
            (50, "Total attendance: 50."),
            (50, "50 appeared for the examination."),
            (50, "Candidates who appeared in the June 2024 exam: 50."),
        ] {
            assert!(verify_affected_candidates(count, text), "{text}");
        }
        assert_eq!(
            parse_optional_nonneg_int(Some(&json!("1,00,00,0")), MAX_CANDIDATES_COUNT),
            None
        );
        assert_eq!(
            parse_optional_nonneg_int(Some(&json!("1,00,000")), MAX_CANDIDATES_COUNT),
            Some(100_000)
        );
    }

    #[test]
    fn rounded_candidate_figure_cannot_push_a_lead_to_critical() {
        let mut spec = base_spec("delayed", "administrative_or_logistical", false);
        spec.insert("is_anchor_case".into(), json!(false));
        spec.insert("delay_days".into(), json!(1));
        spec.insert("affected_candidates_count".into(), json!(500_000));
        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        let recs = [page_rec("primary",
            "Public Notice: UGC-NET scheduled on 18.06.2024 is delayed to 19.06.2024 affecting 4.99 lakh candidates.", None)];
        let result = run_p9(&recs, &ctx).unwrap();
        let lead = &result.leads[0];
        assert_eq!(lead.severity, Severity::Medium);
        assert_eq!(
            lead.anomaly_metrics["affected_candidates_count"],
            Value::Null
        );
        assert_eq!(
            lead.anomaly_metrics["unverified_affected_candidates_claimed"],
            json!(500_000)
        );
    }

    #[test]
    fn ei06_sentence_ending_candidate_counts_verify_and_non_candidate_numbers_reject() {
        assert!(verify_affected_candidates(
            908_580,
            "Total number of candidates who appeared in UGC-NET June 2024 was 9,08,580."
        ));
        assert!(verify_affected_candidates(
            2_400_000,
            "Total affected candidates:24 lakh."
        ));
        let notice =
            "Notice No. 50000: examination fee is Rs. 500 for 50000 posts across 200 centres.";
        assert!(!verify_affected_candidates(50_000, notice));
        assert!(!verify_affected_candidates(500, notice));
    }

    #[test]
    fn ei14_modal_negation_and_missing_notice_date_future_guard() {
        // 1. "shall not be cancelled" must NOT conflict with flawless_conduct or reclassify postponed!
        let (resolved, conflict, _) = crosscheck_disruption_against_evidence(
            "flawless_conduct",
            false,
            Some("Clarification: The examination shall not be cancelled and was neither postponed nor disrupted."),
        );
        assert_eq!(resolved, "flawless_conduct");
        assert!(!conflict);

        // 2. partial_reexam_or_glitch with missing notice_date and event_date > as_of_date fails closed
        let mut spec_future =
            base_spec("partial_reexam_or_glitch", "technical_or_cbt_glitch", false);
        spec_future.insert("scheduled_date".into(), json!("2026-11-20"));
        spec_future.insert("actual_or_event_date".into(), json!("2026-12-10"));
        spec_future.insert(
            "outcome_summary".into(),
            json!("Official DSSSB record dated 2026-12-10 recorded a technical glitch."),
        );
        spec_future.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "20.11.2026"]),
        );
        spec_future.insert(
            "outcome_evidence_tokens".into(),
            json!(["10.12.2026", "technical glitch"]),
        );
        let mut ctx_future = Map::new();
        ctx_future.insert("as_of_date".into(), json!("2026-11-28"));
        ctx_future.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_future),
        );
        let recs_future = vec![page_rec(
            "primary",
            "UGC-NET scheduled 20.11.2026; DSSSB record dated 10.12.2026 documented technical glitch.",
            None,
        )];
        let out_future = run_p9(&recs_future, &ctx_future).expect("p9 ei14 future");
        assert!(out_future.leads.is_empty());
        assert_eq!(out_future.unevaluable_count, 1);
        assert_eq!(
            out_future.engine_meta.get("reason"),
            Some(&json!("notice_date_after_as_of_date"))
        );

        // 3. cancelled_after_conduct without explicit conduct_date uses sched_dt, NOT future event_dt!
        let mut spec_cac = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        spec_cac.insert("scheduled_date".into(), json!("2026-11-26"));
        spec_cac.insert("actual_or_event_date".into(), json!("2026-12-02"));
        spec_cac.insert("notice_date".into(), json!("2026-11-27"));
        spec_cac.insert(
            "outcome_document_ref".into(),
            json!("SSC Notice dated 27.11.2026"),
        );
        spec_cac.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "26.11.2026"]),
        );
        spec_cac.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "27.11.2026"]),
        );
        let mut ctx_cac = Map::new();
        ctx_cac.insert("as_of_date".into(), json!("2026-11-28"));
        ctx_cac.insert("auditing_government_exams".into(), Value::Object(spec_cac));
        let recs_cac = vec![page_rec(
            "primary",
            "UGC-NET conducted 26.11.2026 cancelled via notice dated 27.11.2026; re-exam 02.12.2026.",
            None,
        )];
        let out_cac = run_p9(&recs_cac, &ctx_cac).expect("p9 ei14 cac");
        assert_eq!(out_cac.leads.len(), 1);
        assert_eq!(
            out_cac.leads[0].anomaly_metrics.get("conduct_date"),
            Some(&json!("2026-11-26"))
        );
    }

    #[test]
    fn ei15_p9_validates_urls_and_binds_sha_strictly_to_retrieval_url() {
        let spec = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        let sha = "d".repeat(64);
        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        ctx.insert(
            "retrieval_url".into(),
            json!("https://nta.ac.in/notice.pdf"),
        );
        ctx.insert(
            "source_landing_page".into(),
            json!("https://nta.ac.in/portal"),
        );
        ctx.insert("secondary_url".into(), json!("javascript:alert(1)"));
        ctx.insert("expected_sha256".into(), json!(sha));
        let recs = vec![
            page_rec(
                "primary",
                "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024.",
                None,
            ),
            page_rec(
                "secondary",
                "NTA Press Release: UGC-NET examination cancelled on 19.06.2024 following integrity review.",
                None,
            ),
        ];
        let out = run_p9(&recs, &ctx).expect("p9 ei15");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].source_url.as_deref(),
            Some("https://nta.ac.in/notice.pdf")
        );
        assert_eq!(out.leads[0].artifact_sha256.as_deref(), Some(sha.as_str()));
        for cit in &out.leads[0].citations {
            let u = cit.source_url.as_deref().unwrap_or("");
            assert!(!u.contains("javascript:"));
            if cit.source_sha256.is_some() {
                assert_eq!(
                    cit.source_url.as_deref(),
                    Some("https://nta.ac.in/notice.pdf"),
                    "SHA-256 must bind strictly to retrieval_url, never landing_url"
                );
            }
        }
        // Configured secondary_url (even rejected javascript:) with 0 secondary records fails closed.
        let out_unloaded = run_p9(&recs[..1], &ctx).expect("p9 ei15 unloaded secondary");
        assert!(out_unloaded.leads.is_empty());
        assert_eq!(out_unloaded.unevaluable_count, 1);
        assert_eq!(
            out_unloaded.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );
    }

    #[test]
    fn only_an_affirmative_exact_delay_can_override_the_event_dates() {
        for (days, source) in [
            (90, "The exam was not delayed by 90 days."),
            (90, "There was no delay of 90 days."),
            (90, "A delay of 90 days was ruled out."),
            (90, "The request for postponement by 90 days was denied."),
            (90, "The test may be postponed by 90 days."),
            (
                90,
                "The exam was postponed and applicants have 90 days to respond.",
            ),
            (
                90,
                "Because of the delay, candidates can submit forms for 90 days.",
            ),
            (90, "The test was delayed by 30-90 days."),
            (90, "The delay was 90 to 120 days."),
            (90, "The test was postponed by 89 days."),
            (90, "The test was postponed by 3 months."),
            (90, "The exam was delayed by 1,090 days."),
            (90, "The application deadline was postponed by 90 days."),
            (90, "The exam was postponed by 90 days or 100 days."),
            (90, "The exam was delayed by 90 days and 2 weeks."),
            (60, "A delay of 59 days was recorded."),
            (60, "The exam was deferred by 2 months."),
            (60, "The exam was delayed by up to 60 days."),
            (15, "The exam was postponed by 2 weeks."),
            (1, "The test was delayed by 0 days."),
        ] {
            assert!(!verify_delay_days(days, source), "{source}");
        }
        for (days, source) in [
            (90, "The examination was postponed by 90 days."),
            (
                90,
                "The examination was rescheduled after a delay of 90 days.",
            ),
            (
                90,
                "A 90-day delay in conducting the examination was reported.",
            ),
            (90, "The examination was held 90 days later than scheduled."),
            (90, "Postponed for a period of 90 days."),
            (
                90,
                "No further delay is expected. The exam was postponed by 90 days.",
            ),
            (90, "The exam was delayed by 90 days, not 60 days."),
            (14, "The exam was deferred for 2 weeks."),
            (1090, "The exam was delayed by 1,090 days."),
        ] {
            assert!(verify_delay_days(days, source), "{source}");
        }
    }

    #[test]
    fn one_day_mismatch_cannot_change_the_delay_severity() {
        let mut spec = base_spec("delayed", "administrative_or_logistical", false);
        spec.insert("is_anchor_case".into(), json!(false));
        spec.insert("scheduled_date".into(), json!("2024-04-21"));
        spec.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "21.04.2024"]),
        );
        let records = [page_rec("primary", "UGC-NET scheduled on 21.04.2024 was delayed to 19.06.2024 due to administrative reasons.", None)];
        for days in [59, 60] {
            spec.insert("delay_days".into(), json!(days));
            let mut ctx = Map::new();
            ctx.insert(
                "auditing_government_exams".into(),
                Value::Object(spec.clone()),
            );
            let out = run_p9(&records, &ctx).unwrap();
            if days == 59 {
                assert_eq!(out.leads[0].severity, Severity::Medium);
            } else {
                assert!(out.leads.is_empty());
                assert_eq!(
                    out.engine_meta.get("reason"),
                    Some(&json!("delay_days_date_mismatch"))
                );
            }
        }
    }

    #[test]
    fn ei22_invalid_or_divergent_delay_days_fails_closed() {
        // 1. Out-of-range delay_days (2000 > MAX_DELAY_DAYS) on flawless_conduct MUST fail closed, never clear!
        let mut spec_oob = base_spec("flawless_conduct", "none_flawless", false);
        spec_oob.insert("delay_days".into(), json!(2000));
        let mut ctx_oob = Map::new();
        ctx_oob.insert("auditing_government_exams".into(), Value::Object(spec_oob));
        let recs = vec![page_rec(
            "primary",
            "UGC-NET scheduled 18.06.2024 conducted smoothly on 19.06.2024.",
            None,
        )];
        let out_oob = run_p9(&recs, &ctx_oob).expect("p9 ei22 oob");
        assert_eq!(out_oob.cleared_count, 0);
        assert_eq!(out_oob.unevaluable_count, 1);
        assert_eq!(
            out_oob.engine_meta.get("reason"),
            Some(&json!("invalid_delay_days"))
        );

        // 2. Explicit delay_days (366) materially diverging from 270-day postponed span fails closed!
        let mut spec_div = base_spec("postponed", "administrative_or_logistical", false);
        spec_div.insert("scheduled_date".into(), json!("2025-09-01"));
        spec_div.insert("actual_or_event_date".into(), json!("2026-05-29"));
        spec_div.insert("delay_days".into(), json!(366));
        spec_div.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "01.09.2025"]),
        );
        spec_div.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "29.05.2026"]),
        );
        let recs_div = vec![page_rec(
            "primary",
            "UGC-NET originally scheduled for 01.09.2025 was postponed to 29.05.2026 due to administrative scheduling.",
            None,
        )];
        let mut ctx_div = Map::new();
        ctx_div.insert("auditing_government_exams".into(), Value::Object(spec_div));
        let out_div = run_p9(&recs_div, &ctx_div).expect("p9 ei22 div");
        assert!(out_div.leads.is_empty());
        assert_eq!(out_div.unevaluable_count, 1);
        assert_eq!(
            out_div.engine_meta.get("reason"),
            Some(&json!("delay_days_date_mismatch"))
        );
    }

    #[test]
    fn finding13_null_keys_do_not_shadow_fallback_dates_urls_or_authority() {
        let pri_sha = "a".repeat(64);
        let mut spec = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        spec.insert("notice_date".into(), Value::Null);
        spec.insert("outcome_publication_date".into(), json!("2026-12-31"));
        spec.insert("jurisdiction".into(), Value::Null);
        spec.insert("authority".into(), Value::Null);

        let mut ctx = Map::new();
        ctx.insert("as_of_date".into(), json!("2026-06-01"));
        ctx.insert(
            "auditing_government_exams".into(),
            Value::Object(spec.clone()),
        );
        let recs = vec![page_rec(
            "primary",
            "UGC-NET scheduled 18.06.2024 cancelled on 19.06.2024 due to compromised integrity.",
            None,
        )];
        // notice_date: null must fall back to outcome_publication_date and trip D-10 guard
        let out_future = run_p9(&recs, &ctx).expect("p9 null notice_date fallback");
        assert_eq!(out_future.unevaluable_count, 1);
        assert_eq!(
            out_future.engine_meta.get("reason"),
            Some(&json!("notice_date_after_as_of_date"))
        );

        // Now with valid date + null retrieval_url / jurisdiction / authority -> must fall back cleanly
        spec.insert("outcome_publication_date".into(), json!("2024-06-19"));
        let mut ctx2 = Map::new();
        ctx2.insert("as_of_date".into(), json!("2026-06-01"));
        ctx2.insert("retrieval_url".into(), Value::Null);
        ctx2.insert("dataset_url".into(), json!("https://nta.ac.in/notice.pdf"));
        ctx2.insert("jurisdiction".into(), json!("Union of India"));
        ctx2.insert(
            "official_publisher".into(),
            json!("National Testing Agency"),
        );
        ctx2.insert("expected_sha256".into(), json!(pri_sha));
        ctx2.insert("auditing_government_exams".into(), Value::Object(spec));
        let out_ok = run_p9(&recs, &ctx2).expect("p9 null fallback url/authority");
        assert_eq!(out_ok.leads.len(), 1);
        assert_eq!(
            out_ok.leads[0].source_url.as_deref(),
            Some("https://nta.ac.in/notice.pdf")
        );
        assert_eq!(
            out_ok.leads[0].artifact_sha256.as_deref(),
            Some(pri_sha.as_str())
        );
        assert_eq!(out_ok.leads[0].entity_name, "National Testing Agency");
    }

    #[test]
    fn finding53_secondary_citation_never_falls_back_to_primary_url_and_sha() {
        let pri_sha = "1".repeat(64);
        let spec = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        let mut ctx = Map::new();
        ctx.insert(
            "retrieval_url".into(),
            json!("https://nta.ac.in/schedule.pdf"),
        );
        ctx.insert("secondary_url".into(), Value::Null);
        ctx.insert("expected_sha256".into(), json!(pri_sha));
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        let recs = vec![
            page_rec(
                "primary",
                "Public Notice: UGC-NET examination scheduled on 18.06.2024 across India.",
                None,
            ),
            page_rec(
                "secondary",
                "Press Release: UGC-NET conducted 18.06.2024 is cancelled on 19.06.2024.",
                None,
            ),
        ];
        let out = run_p9(&recs, &ctx).expect("p9 finding53");
        assert_eq!(out.leads.len(), 1);
        let outcome_cit = out.leads[0]
            .citations
            .iter()
            .find(|c| c.role.as_deref() == Some("conduct_outcome"))
            .expect("conduct_outcome citation");
        assert!(
            outcome_cit.source_url.is_none(),
            "secondary citation must not inherit primary retrieval_url: {:?}",
            outcome_cit.source_url
        );
        assert!(
            outcome_cit.source_sha256.is_none(),
            "secondary citation must not inherit primary sha256: {:?}",
            outcome_cit.source_sha256
        );
    }

    #[test]
    fn finding62_deduplicates_and_bounds_p9_evidence_tokens() {
        let recs = vec![page_rec(
            "primary",
            "UGC-NET scheduled 18.06.2024 cancelled on 19.06.2024 due to compromised integrity.",
            None,
        )];

        // Duplicate normalized tokens ["UGC-NET", "ugc-net"] only count as 1 distinct token (< MIN_EVIDENCE_TOKENS)
        let mut spec_dup = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        spec_dup.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "ugc-net", "  UGC-NET  "]),
        );
        let mut ctx_dup = Map::new();
        ctx_dup.insert("auditing_government_exams".into(), Value::Object(spec_dup));
        let out_dup = run_p9(&recs, &ctx_dup).expect("p9 dedup tokens");
        assert_eq!(out_dup.unevaluable_count, 1);
        assert_eq!(
            out_dup.engine_meta.get("reason"),
            Some(&json!("insufficient_evidence_tokens"))
        );

        // > MAX_EVIDENCE_TOKENS (11 distinct tokens) fails closed
        let mut spec_many = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        let eleven: Vec<String> = (1..=11).map(|i| format!("token-{i}")).collect();
        spec_many.insert("schedule_evidence_tokens".into(), json!(eleven));
        let mut ctx_many = Map::new();
        ctx_many.insert("auditing_government_exams".into(), Value::Object(spec_many));
        let out_many = run_p9(&recs, &ctx_many).expect("p9 max tokens");
        assert_eq!(out_many.unevaluable_count, 1);
        assert_eq!(
            out_many.engine_meta.get("reason"),
            Some(&json!("too_many_evidence_tokens"))
        );
    }

    #[test]
    fn stack02_p9_digest_gate_delay_days_f004_static_fallback_statutory_and_meta_scrub() {
        // 1. VB-L70: statutory phrases preserved and truncation never bisects [REDACTED_*] tokens
        assert_eq!(
            neutral_text("Inquiry under Prevention of Corruption Act by Anti-Corruption Bureau."),
            "Inquiry under Prevention of Corruption Act by Anti-Corruption Bureau."
        );
        let trunc = truncate_chars_with_ellipsis("Officer [REDACTED_PHONE] called", 16);
        assert!(
            !trunc.contains("[REDACTED_") || trunc.contains("[REDACTED_PHONE]"),
            "must not bisect redaction token: {trunc}"
        );
        let trunc_plain = truncate_chars("Officer [REDACTED_PHONE] called", 15);
        assert!(
            !trunc_plain.contains("[REDACTED_") || trunc_plain.contains("[REDACTED_PHONE]"),
            "must not bisect redaction token: {trunc_plain}"
        );

        // 2. VB-H59: single-doc secondary_digest_verified=false does NOT falsely fail closed,
        //    while string digest_verified="false" DOES fail closed.
        let spec_single = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        let recs_single = vec![page_rec(
            "primary",
            "UGC-NET scheduled 18.06.2024 cancelled on 19.06.2024 affecting 9,08,580 candidates.",
            None,
        )];
        let mut ctx_single = Map::new();
        ctx_single.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_single.clone()),
        );
        ctx_single.insert("secondary_digest_verified".into(), json!(false));
        let out_single = run_p9(&recs_single, &ctx_single).expect("p9 single-doc sec false");
        assert_eq!(out_single.leads.len(), 1);

        let mut ctx_str_false = Map::new();
        ctx_str_false.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_single),
        );
        ctx_str_false.insert("digest_verified".into(), json!("false"));
        let out_str_false = run_p9(&recs_single, &ctx_str_false).expect("p9 str false");
        assert_eq!(out_str_false.unevaluable_count, 1);
        assert_eq!(
            out_str_false.engine_meta.get("reason"),
            Some(&json!("digest_verification_failed"))
        );

        // 3. VB-M106: event_dt == sched_dt with delay_days=120 fails closed
        let mut spec_eq = base_spec("postponed", "administrative_or_logistical", false);
        spec_eq.insert("scheduled_date".into(), json!("2024-06-18"));
        spec_eq.insert("actual_or_event_date".into(), json!("2024-06-18"));
        spec_eq.insert("delay_days".into(), json!(120));
        spec_eq.insert("is_anchor_case".into(), json!(false));
        let mut ctx_eq = Map::new();
        ctx_eq.insert("auditing_government_exams".into(), Value::Object(spec_eq));
        let out_eq = run_p9(&recs_single, &ctx_eq).expect("p9 eq delay");
        assert_eq!(out_eq.unevaluable_count, 1);
        assert_eq!(
            out_eq.engine_meta.get("reason"),
            Some(&json!("delay_days_date_mismatch"))
        );

        // 4. VB-M106: event_dt < sched_dt with unverified delay_days=120 fails closed,
        //    but verifies when the notice explicitly records "postponed by 90 days".
        let mut spec_pre = base_spec("postponed", "administrative_or_logistical", false);
        spec_pre.insert("scheduled_date".into(), json!("2024-06-18"));
        spec_pre.insert("actual_or_event_date".into(), json!("2024-06-10"));
        spec_pre.insert("delay_days".into(), json!(90));
        spec_pre.insert("is_anchor_case".into(), json!(false));
        spec_pre.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "10.06.2024"]),
        );
        let recs_pre_unver = vec![page_rec(
            "primary",
            "Public Notice dated 10.06.2024: UGC-NET scheduled on 18.06.2024 stands postponed until further orders.",
            None,
        )];
        let mut ctx_pre = Map::new();
        ctx_pre.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_pre.clone()),
        );
        let out_pre_unver = run_p9(&recs_pre_unver, &ctx_pre).expect("p9 pre unver");
        assert_eq!(out_pre_unver.unevaluable_count, 1);
        assert_eq!(
            out_pre_unver.engine_meta.get("reason"),
            Some(&json!("delay_days_date_mismatch"))
        );

        let recs_pre_ver = vec![page_rec(
            "primary",
            "Public Notice dated 10.06.2024: UGC-NET scheduled on 18.06.2024 is postponed by 90 days.",
            None,
        )];
        let out_pre_ver = run_p9(&recs_pre_ver, &ctx_pre).expect("p9 pre ver");
        assert_eq!(out_pre_ver.leads.len(), 1);

        // 5. VB-M106: affected_candidates_count=0 does not auto-verify, and F004 rejection
        //    uses static fallback without leaking affected_candidates_basis into lead.summary.
        let mut spec_zero = base_spec("delayed", "administrative_or_logistical", false);
        spec_zero.insert("is_anchor_case".into(), json!(false));
        spec_zero.insert("affected_candidates_count".into(), json!(0));
        spec_zero.insert(
            "affected_candidates_basis".into(),
            json!("Claimed 777777 candidates in external media"),
        );
        let mut ctx_zero = Map::new();
        ctx_zero.insert("auditing_government_exams".into(), Value::Object(spec_zero));
        let recs_plain = vec![page_rec(
            "primary",
            "Public Notice: UGC-NET scheduled on 18.06.2024 is delayed to 19.06.2024 due to administrative reasons.",
            None,
        )];
        let out_zero = run_p9(&recs_plain, &ctx_zero).expect("p9 zero cand");
        assert_eq!(out_zero.leads.len(), 1);
        let zlead = &out_zero.leads[0];
        assert_eq!(
            zlead.anomaly_metrics.get("affected_candidates_count"),
            Some(&Value::Null)
        );
        assert_eq!(
            zlead
                .anomaly_metrics
                .get("affected_candidates_count_verified"),
            Some(&json!(false))
        );
        assert!(!zlead.summary.contains("777777"));
        assert!(zlead
            .summary
            .contains("not verified in cited official document"));

        // 6. VB-H57: case_key and exam_slug with PII/forbidden terms are scrubbed in engine_meta & summary
        let mut spec_dirty = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        spec_dirty.insert("case_key".into(), json!("fraud-exam-9876543210"));
        spec_dirty.insert("exam_slug".into(), json!("scam-slug-test@example.com"));
        let mut ctx_dirty = Map::new();
        ctx_dirty.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_dirty),
        );
        let out_dirty = run_p9(&recs_single, &ctx_dirty).expect("p9 dirty meta");
        let meta_ck = out_dirty.engine_meta["case_key"].as_str().unwrap_or("");
        let meta_slug = out_dirty.engine_meta["exam_slug"].as_str().unwrap_or("");
        let meta_sum = out_dirty.engine_meta["summary"].as_str().unwrap_or("");
        assert!(!meta_ck.to_ascii_lowercase().contains("fraud"));
        assert!(!meta_ck.contains("9876543210"));
        assert!(!meta_slug.to_ascii_lowercase().contains("scam"));
        assert!(!meta_slug.contains("test@example.com"));
        assert!(!meta_sum.to_ascii_lowercase().contains("fraud"));
        assert!(!meta_sum.contains("9876543210"));
    }

    #[test]
    fn vb2_h26_h27_h28_h35_h36_m43_p9_fixes() {
        // 1. VB2-AWD-H26: Punctuation / 1-char evidence tokens fail closed.
        let mut spec_punct = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        spec_punct.insert("schedule_evidence_tokens".into(), json!([".", ","]));
        spec_punct.insert("outcome_evidence_tokens".into(), json!(["a", "b"]));
        let mut ctx_punct = Map::new();
        ctx_punct.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_punct),
        );
        let recs_any = vec![page_rec(
            "primary",
            "Notification of holiday schedule, effective immediately across all administrative offices a b.",
            None,
        )];
        let out_punct = run_p9(&recs_any, &ctx_punct).expect("p9 h26");
        assert_eq!(out_punct.unevaluable_count, 1);
        assert_eq!(
            out_punct.engine_meta.get("reason"),
            Some(&json!("invalid_evidence_tokens"))
        );

        // 2. VB2-AWD-H27: Left-edge PII anchor scrubbed BEFORE window slicing.
        let pad_left = "Administrative examination schedule preamble text. ".repeat(10);
        let pad_right = " Additional official circular compliance text.".repeat(10);
        let raw_pii = format!(
            "{pad_left}Petitioner Ramesh Verma S/o Mahesh Verma, R/o House No. 14, Sector 9, Lucknow; Bank A/c No. 123456789012; UGC-NET 19.06.2024 cancelled.{pad_right}"
        );
        let win = extract_verbatim_window(&raw_pii, "UGC-NET", 220);
        assert!(
            !win.contains("123456789012"),
            "bank account must be scrubbed before slicing: {win}"
        );
        assert!(
            !win.contains("Mahesh Verma"),
            "parentage PII must be scrubbed before slicing: {win}"
        );

        // 3. VB2-AWD-H28: Post-truncation neutrality prevents split statutory title or word crash.
        let stat_str = format!(
            "{} Prevention of Corruption Act 1988 stealth review",
            "A".repeat(142)
        );
        let cleaned_stat = clean_exam_str(&stat_str, Some(168));
        assert!(
            aiwatchdogs_core::safety::scan_forbidden_terms(&cleaned_stat).is_empty(),
            "post-truncation text must pass BNS neutrality lint: {cleaned_stat}"
        );

        // 4. VB2-AWD-H35: delay_days verified for partial_reexam_or_glitch / cancelled_*;
        //    tight <= 1d tolerance blocks +30d escalation; decimal & schedule boilerplate rejected.
        let mut spec_glitch =
            base_spec("partial_reexam_or_glitch", "technical_or_cbt_glitch", false);
        spec_glitch.insert("scheduled_date".into(), json!("2024-06-18"));
        spec_glitch.insert("actual_or_event_date".into(), json!("2024-06-18"));
        spec_glitch.insert("delay_days".into(), json!(1500));
        spec_glitch.insert("is_anchor_case".into(), json!(false));
        spec_glitch.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "18.06.2024"]),
        );
        let mut ctx_glitch = Map::new();
        ctx_glitch.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_glitch),
        );
        let recs_glitch = vec![page_rec(
            "primary",
            "Public Notice: UGC-NET conducted on 18.06.2024 had a CBT server glitch at one centre.",
            None,
        )];
        let out_glitch = run_p9(&recs_glitch, &ctx_glitch).expect("p9 h35 glitch");
        assert_eq!(out_glitch.unevaluable_count, 1);
        assert_eq!(
            out_glitch.engine_meta.get("reason"),
            Some(&json!("delay_days_date_mismatch"))
        );

        // +30d escalation bypass (34d -> 64d) now fails closed
        let mut spec_esc = base_spec("postponed", "administrative_or_logistical", false);
        spec_esc.insert("scheduled_date".into(), json!("2024-06-01"));
        spec_esc.insert("actual_or_event_date".into(), json!("2024-07-05"));
        spec_esc.insert("delay_days".into(), json!(64));
        spec_esc.insert("is_anchor_case".into(), json!(false));
        spec_esc.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "01.06.2024"]),
        );
        spec_esc.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "05.07.2024"]),
        );
        let mut ctx_esc = Map::new();
        ctx_esc.insert("auditing_government_exams".into(), Value::Object(spec_esc));
        let recs_esc = vec![page_rec(
            "primary",
            "Public Notice: UGC-NET scheduled on 01.06.2024 is postponed to 05.07.2024.",
            None,
        )];
        let out_esc = run_p9(&recs_esc, &ctx_esc).expect("p9 h35 esc");
        assert_eq!(out_esc.unevaluable_count, 1);
        assert_eq!(
            out_esc.engine_meta.get("reason"),
            Some(&json!("delay_days_date_mismatch"))
        );

        // Boilerplate ("Admit card validity: 3 months") & decimal ("1.5 years") must NOT verify delay_days,
        // and schedule_segments must NOT validate outcome delay_days.
        let boilerplate = "Admit card validity: 3 months. Minimum experience: 1.5 years. File objections within 90 days.";
        assert!(!verify_delay_days(90, boilerplate));
        assert!(!verify_delay_days(1825, boilerplate));

        // 5. VB2-AWD-H36: cancelled_after_conduct & cancelled_before_conduct without notice_date
        //    cannot bypass as_of_date when actual_or_event_date > as_of_date.
        let mut spec_fut_cac = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        spec_fut_cac.insert("scheduled_date".into(), json!("2024-06-10"));
        spec_fut_cac.insert("actual_or_event_date".into(), json!("2024-07-01"));
        spec_fut_cac.insert("outcome_document_ref".into(), json!("Official Notice"));
        spec_fut_cac.insert("outcome_summary".into(), json!("Examination cancelled."));
        spec_fut_cac.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "10.06.2024"]),
        );
        spec_fut_cac.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "cancelled"]),
        );
        let mut ctx_fut_cac = Map::new();
        ctx_fut_cac.insert("as_of_date".into(), json!("2024-06-15"));
        ctx_fut_cac.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_fut_cac),
        );
        let recs_fut_cac = vec![page_rec(
            "primary",
            "UGC-NET conducted on 10.06.2024 was subsequently cancelled due to integrity breach.",
            None,
        )];
        let out_fut_cac = run_p9(&recs_fut_cac, &ctx_fut_cac).expect("p9 h36 cac");
        assert_eq!(out_fut_cac.unevaluable_count, 1);
        assert_eq!(
            out_fut_cac.engine_meta.get("reason"),
            Some(&json!("notice_date_after_as_of_date"))
        );

        let mut spec_fut_cbc = base_spec(
            "cancelled_before_conduct",
            "administrative_or_logistical",
            false,
        );
        spec_fut_cbc.insert("scheduled_date".into(), json!("2024-08-01"));
        spec_fut_cbc.insert("actual_or_event_date".into(), json!("2024-07-15"));
        spec_fut_cbc.insert("outcome_document_ref".into(), json!("Official Notice"));
        spec_fut_cbc.insert("outcome_summary".into(), json!("Examination cancelled."));
        spec_fut_cbc.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "01.08.2024"]),
        );
        spec_fut_cbc.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "cancelled"]),
        );
        let mut ctx_fut_cbc = Map::new();
        ctx_fut_cbc.insert("as_of_date".into(), json!("2024-06-15"));
        ctx_fut_cbc.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_fut_cbc),
        );
        let recs_fut_cbc = vec![page_rec(
            "primary",
            "UGC-NET scheduled for 01.08.2024 stands cancelled prior to conduct.",
            None,
        )];
        let out_fut_cbc = run_p9(&recs_fut_cbc, &ctx_fut_cbc).expect("p9 h36 cbc");
        assert_eq!(out_fut_cbc.unevaluable_count, 1);
        assert_eq!(
            out_fut_cbc.engine_meta.get("reason"),
            Some(&json!("notice_date_after_as_of_date"))
        );

        // 6. VB2-AWD-M43: Soft-hyphenated / ZWSP cancellation caught by disruption cross-check.
        let mut spec_shy = base_spec("flawless_conduct", "none_flawless", false);
        spec_shy.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "June 2024"]),
        );
        spec_shy.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "June 2024"]),
        );
        let mut ctx_shy = Map::new();
        ctx_shy.insert("auditing_government_exams".into(), Value::Object(spec_shy));
        let recs_shy = vec![page_rec(
            "primary",
            "The UGC-NET June 2024 examination stands can\u{00AD}celled and with\u{200B}drawn with immediate effect.",
            None,
        )];
        let out_shy = run_p9(&recs_shy, &ctx_shy).expect("p9 m43 soft hyphen");
        assert_eq!(out_shy.cleared_count, 0);
        assert_eq!(out_shy.unevaluable_count, 1);
        assert_eq!(
            out_shy.engine_meta.get("reason"),
            Some(&json!("disruption_label_evidence_conflict"))
        );
    }

    #[test]
    fn w3_m09_p9_fails_closed_when_configured_secondary_unloaded() {
        let primary_only_flagged = vec![page_rec(
            "primary",
            "National Testing Agency Public Notice: UGC-NET scheduled 18.06.2024 cancelled on 19.06.2024.",
            None,
        )];
        let primary_only_flawless = vec![page_rec(
            "primary",
            "National Testing Agency Public Notice: UGC-NET scheduled 18.06.2024 conducted smoothly on 19.06.2024.",
            None,
        )];

        // 1. secondary_expected_sha256 without secondary records fails closed (neither flags nor clears).
        let mut ctx_sha = Map::new();
        ctx_sha.insert(
            "auditing_government_exams".into(),
            Value::Object(base_spec("flawless_conduct", "none_flawless", false)),
        );
        ctx_sha.insert("secondary_expected_sha256".into(), json!("b".repeat(64)));
        let out_sha = run_p9(&primary_only_flawless, &ctx_sha).expect("p9 sec sha unloaded");
        assert!(out_sha.leads.is_empty());
        assert_eq!(out_sha.cleared_count, 0);
        assert_eq!(out_sha.unevaluable_count, 1);
        assert_eq!(
            out_sha.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );

        // 2. spec["secondary_role"] configured without secondary records fails closed.
        let mut spec_role = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        spec_role.insert("secondary_role".into(), json!("outcome_document"));
        let mut ctx_role = Map::new();
        ctx_role.insert("auditing_government_exams".into(), Value::Object(spec_role));
        let out_role = run_p9(&primary_only_flagged, &ctx_role).expect("p9 sec role unloaded");
        assert!(out_role.leads.is_empty());
        assert_eq!(out_role.cleared_count, 0);
        assert_eq!(out_role.unevaluable_count, 1);
        assert_eq!(
            out_role.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );

        // 3. Rejected non-HTTPS secondary_url without secondary records fails closed.
        let mut ctx_http = Map::new();
        ctx_http.insert(
            "auditing_government_exams".into(),
            Value::Object(base_spec(
                "cancelled_after_conduct",
                "paper_integrity_compromise",
                true,
            )),
        );
        ctx_http.insert(
            "retrieval_url".into(),
            json!("https://nta.ac.in/schedule.pdf"),
        );
        ctx_http.insert(
            "secondary_url".into(),
            json!("http://nta.ac.in/insecure-outcome.pdf"),
        );
        let out_http = run_p9(&primary_only_flagged, &ctx_http).expect("p9 sec http unloaded");
        assert!(out_http.leads.is_empty());
        assert_eq!(out_http.unevaluable_count, 1);
        assert_eq!(
            out_http.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );

        // 4. secondary_path configured without secondary records fails closed in direct run_p9.
        let mut ctx_path = Map::new();
        ctx_path.insert(
            "auditing_government_exams".into(),
            Value::Object(base_spec(
                "cancelled_after_conduct",
                "paper_integrity_compromise",
                true,
            )),
        );
        ctx_path.insert("secondary_path".into(), json!("/tmp/missing-sec-p9.pdf"));
        let out_path = run_p9(&primary_only_flagged, &ctx_path).expect("p9 sec path unloaded");
        assert!(out_path.leads.is_empty());
        assert_eq!(out_path.unevaluable_count, 1);
        assert_eq!(
            out_path.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );

        // 5. Same URL for secondary_url and retrieval_url with no other secondary config still works.
        let mut ctx_same = Map::new();
        ctx_same.insert(
            "auditing_government_exams".into(),
            Value::Object(base_spec(
                "cancelled_after_conduct",
                "paper_integrity_compromise",
                true,
            )),
        );
        ctx_same.insert(
            "retrieval_url".into(),
            json!("https://nta.ac.in/single-notice.pdf"),
        );
        ctx_same.insert(
            "secondary_url".into(),
            json!("https://nta.ac.in/single-notice.pdf"),
        );
        let out_same = run_p9(&primary_only_flagged, &ctx_same).expect("p9 same url");
        assert_eq!(out_same.leads.len(), 1);
        assert_eq!(out_same.unevaluable_count, 0);
    }

    #[test]
    fn p9_masks_ordinal_month_dates_before_standalone_ordinals() {
        // Month-day-year with ordinal suffix must mask the whole date including the year
        // so the year cannot match as a candidate count or delay duration.
        assert!(!verify_affected_candidates(
            2024,
            "On June 18th, 2024 candidates appeared for the UGC-NET examination."
        ));
        assert!(!verify_affected_candidates(
            2024,
            "On 18th June, 2024 candidates appeared for the UGC-NET examination."
        ));
        assert!(!verify_affected_candidates(
            2026,
            "Results declared on 13th May, 2026 candidates may check portal."
        ));
        assert!(!verify_delay_days(
            2024,
            "The examination was postponed on June 18th, 2024 days notice."
        ));
        // Real counts and delays alongside ordinal dates still verify cleanly, and
        // standalone ordinals remain masked.
        assert!(verify_affected_candidates(
            908_580,
            "On June 18th, 2024, in the 2nd shift, 908,580 candidates appeared for UGC-NET."
        ));
        assert!(!verify_affected_candidates(
            2,
            "On 18th June, 2024, 2nd shift candidates appeared."
        ));
        assert!(verify_delay_days(
            45,
            "Scheduled on 18th June, 2024, the exam was postponed by 45 days."
        ));
    }

    #[test]
    fn eng21_split_into_clauses_splits_after_4digit_year_and_isolates_shared_notice() {
        let text = "UGC-NET June 2024 was conducted smoothly on 18 June 2024. CSIR-NET 2024 is hereby cancelled with immediate effect.";
        let clauses = split_into_clauses(text);
        assert_eq!(
            clauses.len(),
            2,
            "must split after 4-digit year '2024.': {clauses:?}"
        );

        let mut spec = base_spec("flawless_conduct", "none_flawless", false);
        spec.insert("secondary_role".into(), json!("outcome_document"));
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "18 June 2024"]),
        );
        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        let recs = vec![
            page_rec(
                "primary",
                "NTA Public Notice: UGC-NET June 2024 scheduled on 18.06.2024.",
                None,
            ),
            page_rec("secondary", text, None),
        ];
        let out = run_p9(&recs, &ctx).expect("p9 eng21");
        assert_eq!(
            out.cleared_count, 1,
            "CSIR-NET cancellation after '2024.' must not leak into UGC-NET flawless_conduct: {:?}",
            out.engine_meta
        );
    }

    #[test]
    fn eng22_single_exam_anaphoric_cancellation_and_headcount_sentences_stay_in_scope() {
        let notice = "PUBLIC NOTICE — UGC-NET JUNE 2024 (Dated 19.06.2024).\n\
The examination held on 18 June 2024 is hereby cancelled with immediate effect due to unavoidable circumstances and compromised integrity.\n\
A total of 9,08,580 candidates appeared for the examination.";

        // 1. Mislabeled flawless_conduct MUST fail closed as disruption_label_evidence_conflict (never fail open!).
        let mut spec_flawless = base_spec("flawless_conduct", "none_flawless", false);
        spec_flawless.insert("secondary_role".into(), json!("outcome_document"));
        spec_flawless.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "19.06.2024"]),
        );
        let mut ctx_fl = Map::new();
        ctx_fl.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_flawless),
        );
        let recs = vec![
            page_rec(
                "primary",
                "NTA Public Notice: UGC-NET scheduled on 18.06.2024.",
                None,
            ),
            page_rec("secondary", notice, None),
        ];
        let out_fl = run_p9(&recs, &ctx_fl).expect("p9 eng22 conflict");
        assert_eq!(
            out_fl.cleared_count, 0,
            "anaphoric cancellation sentence must not be dropped"
        );
        assert_eq!(out_fl.unevaluable_count, 1);
        assert_eq!(
            out_fl.engine_meta.get("reason"),
            Some(&json!("disruption_label_evidence_conflict"))
        );

        // 2. Valid cancellation task must retain anaphoric headcount sentence (9,08,580 -> verified, Critical).
        let mut spec_cancel = base_spec(
            "cancelled_after_conduct",
            "paper_integrity_compromise",
            true,
        );
        spec_cancel.insert("secondary_role".into(), json!("outcome_document"));
        spec_cancel.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "19.06.2024"]),
        );
        spec_cancel.insert("affected_candidates_count".into(), json!(908_580));
        let mut ctx_cn = Map::new();
        ctx_cn.insert(
            "auditing_government_exams".into(),
            Value::Object(spec_cancel),
        );
        let out_cn = run_p9(&recs, &ctx_cn).expect("p9 eng22 headcount");
        assert_eq!(out_cn.leads.len(), 1);
        assert_eq!(
            out_cn.leads[0]
                .anomaly_metrics
                .get("affected_candidates_count"),
            Some(&json!(908_580))
        );
        assert_eq!(
            out_cn.leads[0]
                .anomaly_metrics
                .get("affected_candidates_count_verified"),
            Some(&json!(true))
        );
        assert_eq!(out_cn.leads[0].severity, Severity::Critical);
    }

    #[test]
    fn eng23_reclassification_to_cancelled_before_conduct_enforces_d10_as_of_date() {
        let mut spec = base_spec("delayed", "administrative_or_logistical", false);
        spec.insert("scheduled_date".into(), json!("2024-08-01"));
        spec.insert("actual_or_event_date".into(), json!("2024-07-15"));
        spec.remove("notice_date");
        spec.remove("outcome_publication_date");
        spec.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "01.08.2024"]),
        );
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "stands cancelled"]),
        );
        let mut ctx = Map::new();
        ctx.insert("as_of_date".into(), json!("2024-06-15"));
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        let recs = vec![page_rec(
            "primary",
            "Public Notice: UGC-NET scheduled on 01.08.2024 stands cancelled with immediate effect prior to conduct.",
            None,
        )];
        let out = run_p9(&recs, &ctx).expect("p9 eng23");
        assert!(
            out.leads.is_empty(),
            "reclassified cancelled_before_conduct after as_of_date must not emit lead"
        );
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("notice_date_after_as_of_date"))
        );
    }

    #[test]
    fn eng44_direct_run_p9_parses_rfc3339_and_rejects_malformed_as_of_date() {
        let mut spec = base_spec("flawless_conduct", "none_flawless", false);
        spec.insert("scheduled_date".into(), json!("2025-05-20"));
        spec.insert("actual_or_event_date".into(), json!("2025-05-20"));
        spec.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "20.05.2025"]),
        );
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "20.05.2025"]),
        );
        let recs = vec![page_rec(
            "primary",
            "NTA Public Notice: UGC-NET scheduled on 20.05.2025 was conducted smoothly on 20.05.2025.",
            None,
        )];

        // 1. RFC 3339 as_of_date must parse to 2024-06-15 and block 2025-05-20 exam.
        let mut ctx_rfc = Map::new();
        ctx_rfc.insert("as_of_date".into(), json!("2024-06-15T12:00:00Z"));
        ctx_rfc.insert(
            "auditing_government_exams".into(),
            Value::Object(spec.clone()),
        );
        let out_rfc = run_p9(&recs, &ctx_rfc).expect("p9 eng44 rfc3339");
        assert_eq!(out_rfc.cleared_count, 0);
        assert_eq!(out_rfc.unevaluable_count, 1);

        // 2. Malformed as_of_date must fail closed with invalid_as_of_date (never default to win_end).
        let mut ctx_bad = Map::new();
        ctx_bad.insert("as_of_date".into(), json!("not-a-date"));
        ctx_bad.insert("auditing_government_exams".into(), Value::Object(spec));
        let out_bad = run_p9(&recs, &ctx_bad).expect("p9 eng44 invalid");
        assert_eq!(out_bad.cleared_count, 0);
        assert_eq!(out_bad.unevaluable_count, 1);
        assert_eq!(
            out_bad.engine_meta.get("reason"),
            Some(&json!("invalid_as_of_date"))
        );
    }

    #[test]
    fn eng45_document_verified_delay_above_30_days_difference_succeeds() {
        let mut spec = base_spec("postponed", "administrative_or_logistical", false);
        spec.insert("scheduled_date".into(), json!("2024-06-18"));
        spec.insert("actual_or_event_date".into(), json!("2024-06-19"));
        spec.insert("delay_days".into(), json!(90));
        spec.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "18.06.2024"]),
        );
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "postponed by 90 days"]),
        );
        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        let recs = vec![page_rec(
            "primary",
            "NTA Public Notice dated 19.06.2024: UGC-NET scheduled for 18.06.2024 is postponed by 90 days.",
            None,
        )];
        let out = run_p9(&recs, &ctx).expect("p9 eng45");
        assert_eq!(
            out.leads.len(),
            1,
            "document-verified 90-day postponement must not be blocked pre-document: {:?}",
            out.engine_meta
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("delay_days"),
            Some(&json!(90))
        );
    }

    #[test]
    fn eng57_flawless_conduct_pre_conduct_notice_not_mislabeled_post_conduct() {
        let mut spec = base_spec("flawless_conduct", "none_flawless", false);
        spec.insert("scheduled_date".into(), json!("2025-09-30"));
        spec.insert("actual_or_event_date".into(), json!("2025-09-30"));
        spec.insert("notice_date".into(), json!("2025-09-12"));
        spec.insert(
            "outcome_document_ref".into(),
            json!("NTA Notice dated 12.09.2025"),
        );
        spec.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "30.09.2025"]),
        );
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "12.09.2025"]),
        );
        let mut ctx = Map::new();
        ctx.insert("as_of_date".into(), json!("2025-10-15"));
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        let recs = vec![page_rec(
            "primary",
            "Notice dated 12.09.2025: UGC-NET schedule confirmed for 30.09.2025 across all centres.",
            None,
        )];
        let out = run_p9(&recs, &ctx).expect("p9 eng57");
        assert_eq!(out.cleared_count, 1);
        let summary = out
            .engine_meta
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            !summary.contains("post-conduct notice"),
            "pre-conduct notice (2025-09-12 < 2025-09-30) must not be labeled 'post-conduct notice': {summary}"
        );
        assert!(
            summary.contains("notice dated 2025-09-12"),
            "expected 'notice dated 2025-09-12' in summary: {summary}"
        );
    }
}
