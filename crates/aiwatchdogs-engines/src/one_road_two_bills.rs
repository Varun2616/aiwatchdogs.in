//! OR1: One Road, Two Bills — duplicate billing & dual-agency claim detection on Union CAG audit reports.
//!
//! Evaluates non-overlapping paragraph/section windows of pinned CAG Union audit reports,
//! explicitly checking double-funding / claimed-from-both overrides BEFORE legitimate
//! co-funding exclusion (R4-MED-35), excluding negated signals, flattened audit tables,
//! and taxpayer-only E-Way Bill observations.

use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

use aiwatchdogs_core::models::{clamp_nonneg_finite, AuditLead, Citation, Severity};
use aiwatchdogs_core::safety::{compute_sha256, sanitize_external_neutrality_text, scrub_pii};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_reason, first_non_blank_value, record_is_secondary,
    slice_scrubbed_char_window, truncate_scrubbed_then_neutralize, validate_safe_citation_url,
};
use crate::{Context, EngineError, EngineOutput, Record};

pub const ONE_ROAD_TWO_BILLS_METHODOLOGY: &str = "OR1";
pub const MAX_WINDOWS_PER_TASK: usize = 20;
pub const MAX_ENTITY_LENGTH: usize = 200;
const MAX_EXCERPT_CHARS: usize = 360;
const INR_CRORE: f64 = 10_000_000.0;
const INR_LAKH: f64 = 100_000.0;
const INR_THOUSAND: f64 = 1_000.0;

static YEAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^20\d{2}$").expect("valid YEAR_RE"));
static SHA256_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").expect("valid SHA256_RE"));
static SECTION_NUMBER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+(?:\.\d+)+$").expect("valid SECTION_NUMBER_RE"));
static ROMAN_PAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^m{0,3}(?:cm|cd|d?c{0,3})(?:xc|xl|l?x{0,3})(?:ix|iv|v?i{0,3})$")
        .expect("valid ROMAN_PAGE_RE")
});
static REPORT_HEADER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^Report No\.\s*\d+ of 20\d{2}$").expect("valid"));
static EXECUTIVE_SUMMARY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^Executive Summary\s*:?$").expect("valid"));
static SUMMARY_REFERENCE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\(Para(?:graph)?\.?\s+(\d+(?:\.\d+)+)\)$").expect("valid"));
static RECOMMENDATION_HEADING_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^Recommendations?(?:\s*:\s*(.*))?$").expect("valid"));
static NUMBERED_HEADING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(?:(?:Para(?:graph)?\.?\s*)?(\d+(?:\.\d+)+)\s+([A-Z][^\n]{5,140})|((?:Chapter|CHAPTER)\s+[IVXLC\d]+)\s*[:\-–]?\s*([^\n]{0,120}))$",
    )
    .expect("valid")
});
static TOC_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\.{3,}|…|\s{3,}\d{1,3})\s*$").expect("valid"));
static PAGE_NUMBER_ONLY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*(?:page\s*)?(\d{1,4})\s*$").expect("valid"));
static FIGURE_CHART_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:fig(?:ure)?\.?|chart|graph|exhibit)\s+\d+(?:\.\d+)*\b").expect("valid")
});

static ABBREV_DOT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Rs|Cr|No|Nos|Sr|Dr|Mr|Mrs|Ms|Fig|Sec|Art|Vol|Ltd|Pvt|Para|Dept|Govt|pp|p|M/s|sl)\.\s+")
        .expect("valid")
});
static RUPEE_AMOUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:₹|INR|Rs\.?)\s*([\d,]+(?:\.\d+)?)\s*(crores?|crs?\.?|lakhs?|lacs?|thousands?)(?:[0-9]{1,3}|[⁰¹²³⁴⁵⁶⁷⁸⁹]{1,3})?",
    )
    .expect("valid")
});

static METHODOLOGY_BOILERPLATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:to\s+(?:verify|ascertain|examine|check|assess|ensure)\s+whether|should\s+ensure\s+(?:that|no)|adequate\s+(?:checks|controls|system)\s+to\s+(?:prevent|avoid|detect)|risk\s+of\s+(?:duplicate|double)|possibility\s+of\s+(?:duplicate|double)|prevent\s+(?:duplicate|double)|avoid\s+(?:duplicate|double)|audit\s+(?:objective|objectives|criteria|methodology|scope|approach|sampling)|manual\s+of\s+(?:standing\s+orders|local\s+audit)|table\s+of\s+contents|list\s+of\s+(?:abbreviations|acronyms|appendices|annexures|tables))\b",
    )
    .expect("valid")
});

static LEGITIMATE_COFUNDING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:cost[\s-]+shar(?:e|ed|ing)|shared\s+(?:on|in)\s+(?:the\s+)?(?:ratio\s+of\s+)?\d+\s*:\s*\d+|funding\s+pattern\s+(?:of\s+)?\d+\s*:\s*\d+|centre[\s-]+state\s+shar(?:e|ing)|central\s+share\s+and\s+state\s+share|co[\s-]*fund(?:ed|ing)|co[\s-]*financ(?:ed|ing)|jointly\s+funded|matching\s+(?:grant|contribution|share)|counterpart\s+funding|viability\s+gap\s+funding|pooled\s+funding|convergence\s+of\s+schemes?\s+as\s+per\s+guidelines)\b",
    )
    .expect("valid")
});

static STRONG_DUPLICATE_BILLING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:double\s+payments?|duplicate\s+payments?|paid\s+twice|billed\s+twice|(?:paid|billed|reimbursed|claimed|drawn)\s+(?:[^\n.;,]{1,45}\s+)?twice|double\s+billing|duplicate\s+billing|duplicate\s+bills?|double\s+bills?|double\s+booking|booked\s+twice|twice\s+for\s+the\s+same|two\s+bills|two\s+vouchers|two\s+receipts|duplicate\s+vouchers?|double\s+vouchers?|duplicate\s+invoices?|same\s+invoice|same\s+bill|same\s+voucher|reimbursed\s+twice|claimed\s+twice|drawn\s+twice|double\s+drawal|duplicate\s+claims?|double\s+claims?|double\s+reimbursement|double\s+disbursement|paid\s+again|re[\s-]?billed|already\s+paid\b[^\n.]{0,60}\bagain)\b",
    )
    .expect("valid")
});

static TWICE_FREQ_SUFFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:\s+(?:a|per)\s+(?:year|month|week|day)\b|-)").expect("valid")
});

static NEGATED_SIGNAL_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(?:did|does|do|could|would|should)\s+not\s+(?:find|notice|observe|detect|reveal|indicate|report|show|come\s+across|make|pay|bill|reimburse|claim|draw|book)\b(?:\s+(?:any|such|cases?\s+of|instances?\s+of|evidence\s+of|a|an|the|further|apparent|alleged|duplicate|double|billing|payment|payments|or|nor)){0,6}|(?:was|were|is|are|had\s+been|has\s+been|have\s+been|had|has|have)\s+not\b(?:\s+(?:been|any|such|made|found|noticed|observed|detected|reported|the|a|an)){0,4}|(?:no|neither|never|without)\b(?:\s+(?:any|such|further|apparent|alleged|cases?\s+of|instances?\s+of|evidence\s+of|duplicate|double|billing|payment|payments|or|nor)){0,6}|not\b(?:\s+(?:been|any|such|the|a|an|made|found|noticed|observed|detected|reported)){0,4})\s*$",
    )
    .expect("valid")
});

static NEGATED_PAYMENT_VERB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(?:was|were|is|are|had\s+been|has\s+been|have\s+been|did|does|do)\s+not|never)\s+(?:been\s+)?(?:paid|pay|billed|bill|reimbursed|reimburse|claimed|claim|drawn|draw|booked|book|funded|fund|sanctioned|sanction)\b|\bno\s+(?:invoice|bill|voucher|work|works|contractor|claim|amount|payment)\s+(?:was|were|had\s+been|has\s+been)\s+(?:paid|billed|reimbursed|claimed|drawn|booked|funded|sanctioned)\b",
    )
    .expect("valid")
});

static EXPLICIT_DOUBLE_FUNDING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:double\s+funding|duplicate\s+funding|(?:claimed|billed|paid|drawn|reimbursed|funded|sanctioned)\s+(?:from|under|by)\s+both|funded\s+twice|sanctioned\s+twice)\b",
    )
    .expect("valid")
});

static DUAL_AGENCY_OVERLAP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:two\s+agencies|two\s+departments|two\s+ministries|both\s+agencies|both\s+departments|both\s+ministries|both\s+schemes|(?:claimed|billed|paid|funded|sanctioned|disbursed|drawn|reimbursed)\s+(?:from|under|by|to)\s+another\s+(?:agency|department|ministry|scheme)|overlapping\s+works?|duplicate\s+works?|already\s+(?:executed|constructed|completed)\b[^\n.]{0,60}\b(?:again|another|same)|double\s+funding|duplicate\s+funding|(?:claimed|billed|paid|drawn|reimbursed|funded|sanctioned)\s+(?:from|under|by)\s+both|funded\s+twice|sanctioned\s+twice)\b",
    )
    .expect("valid")
});

static TAX_EWB_ONLY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:ewb|ewbs|e[\s-]*way\s+bills?)\b").expect("valid"));
static GOV_DISBURSEMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:disburs(?:e|ed|ement)|reimburs(?:e|ed|ement)|drawback|grant|subsidy|contractor|work|works|bill\s+paid|paid\s+twice|double\s+payment)\b")
        .expect("valid")
});
static IRREGULARITY_INDICATOR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:irregular(?:ly|ity|ities)?|excess\s+payment|overpayment|avoidable|infructuous|unfruitful|wasteful|undue\s+benefit|loss\s+to|recoverable|audit\s+observed|audit\s+noticed|audit\s+scrutiny|scrutiny\s+revealed|test\s+check\s+revealed|lack\s+of\s+reconciliation|without\s+verifying|inadmissible|duplicate|double|twice)\b")
        .expect("valid")
});
static PROJECT_SPENDING_CONTEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:work|works|project|projects|road|roads|bridge|highway|building|railway|construction|contract|contractor|voucher|vouchers|bill|bills|invoice|invoices|receipt|receipts|claim|claims|grant|grants|scheme|schemes|reimbursement|disbursement|payment|payments|expenditure|agency|agencies|division|ministry|department|cpse|psu)\b")
        .expect("valid")
});

const AGENCY_PATTERN: &str = r"\b(?:Ministry\s+of\s+[A-Z][A-Za-z&\-]+(?:\s+(?:(?:and|of|for)\s+)?[A-Z][A-Za-z&\-]+){0,6}|Department\s+of\s+[A-Z][A-Za-z&\-]+(?:\s+(?:(?:and|of|for)\s+)?[A-Z][A-Za-z&\-]+){0,6}|NHAI|CPWD|MoRTH|MoRD|NRIDA|MES|BRO|Railways|IRCON|RVNL|NHIDCL|BSNL|MTNL|NTPC|NHPC|ONGC|IOCL|BPCL|HPCL|GAIL|SAIL|BHEL|CIL|NLC|AAI|NBCC|HUDCO|NPCC|WAPCOS|PFC|REC|PGCIL|ESIC|EPFO)\b";

static AGENCY_MENTION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(AGENCY_PATTERN).expect("valid AGENCY_MENTION_RE"));

static AUDIT_TABLE_ENTITY_COLUMN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:name of (?:the )?(?:ministry|department|cpse|psu|agency|entity|company)|(?:company|agency|entity) name|audited entity)\b")
        .expect("valid")
});
static AUDIT_TABLE_OBSERVATION_COLUMN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\baudit (?:observations?|findings?)\b").expect("valid"));
static CONTINUED_TABLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:annexure|appendix|table)[\s-]+.{0,45}\b(?P<marker>continued|contd)\b\.?")
        .expect("valid")
});
static CONTINUATION_MARKER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:\((?:continued|contd)\.?\)|(?:continued|contd)\.?)$").expect("valid")
});
static TABLE_TITLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(annexure|appendix|table)[\s-]+((?:\d+(?:\.\d+)*[a-z]?|[a-z]\d+|[ivxlcdm]+|[a-z])(?:[-–][a-z0-9]+|\([a-z0-9]+\))?)")
        .expect("valid")
});
static ANNEXURE_BOUNDARY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:annexure|appendix)\b").expect("valid"));
static TABLE_MONEY_CELL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|\s)\d[\d,]*\.\d{2}\s*$").expect("valid"));
static PARAGRAPH_ITEM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\((?:[ivxlcdm]+|[a-z]|\d+)\)\s+").expect("valid"));
static STANDALONE_ROMAN_ITEM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:i{1,3}|iv|v|vi{1,3}|ix|x)$").expect("valid"));

const LEGAL_ENTITY_PATTERN: &str = r"[A-Z][\w&.’'/-]*(?:\s+(?:[A-Z][\w&.’'/-]*|of|and|for|the)){0,7}\s+(?:Limited|Ltd\.?|Corporation|Authority|Board)";

static LEGAL_ENTITY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"\b{LEGAL_ENTITY_PATTERN}")).expect("valid LEGAL_ENTITY_RE")
});
static NAMED_PAYER_FULL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"^(?:{LEGAL_ENTITY_PATTERN}|{AGENCY_PATTERN})$"))
        .expect("valid NAMED_PAYER_FULL_RE")
});
static PAYMENT_ACTOR_RE: LazyLock<Regex> = LazyLock::new(|| {
    let possible = format!(r"(?:{LEGAL_ENTITY_PATTERN}|{AGENCY_PATTERN}|[A-Z][A-Z0-9&-]{{2,11}})");
    let related = r"(?i:(?:its|their|the)\s+(?:[a-z-]+\s+){0,2}(?:subsidiary|office|agency|department|contractor))";
    let pat = format!(
        r"^(?:(?i:audit (?:observed|noticed|found) that|accordingly,|however,)\s+)?(?:(?i:the)\s+)?(?P<actor>{possible})(?P<others>(?:\s+(?:(?i:and|or|as well as)|&)\s+(?:{possible}|{related}))*)(?:\s+(?:had|has|have|also)){{0,2}}\s+(?:paid|billed|reimbursed|made\s+(?:(?:an?|the|another|irregular|duplicate|double|additional|excess)\s+){{0,4}}payments?)\b"
    );
    Regex::new(&pat).expect("valid PAYMENT_ACTOR_RE")
});
static PAYMENT_BY_RE: LazyLock<Regex> = LazyLock::new(|| {
    let amt = r"(?:₹|INR|Rs\.?)\s*[\d,]+(?:\.\d+)?\s*(?:crores?|crs?\.?|lakhs?|lacs?|thousands?)(?:[0-9]{1,3}|[⁰¹²³⁴⁵⁶⁷⁸⁹]{1,3})?";
    let pat = format!(
        r"(?i)\b(?:paid|billed|reimbursed|(?:duplicate|double)\s+payments?|payments?(?:\s+of\s+{amt})?\s+(?:was|were|had been|has been|have been)\s+made)(?:\s+(?:twice|again))?(?:\s+to\s+[^.!?;]{{1,80}}?)?\s+by\s+"
    );
    Regex::new(&pat).expect("valid PAYMENT_BY_RE")
});
static PASSIVE_PAYMENT_ACTOR_RE: LazyLock<Regex> = LazyLock::new(|| {
    let pat = format!(r"^(?:(?i:the)\s+)?(?P<actor>{LEGAL_ENTITY_PATTERN}|{AGENCY_PATTERN})");
    Regex::new(&pat).expect("valid PASSIVE_PAYMENT_ACTOR_RE")
});
static AUDITEE_CONTEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    let pat =
        format!(r"\b(?i:in the case of|audit of)\s+(?:(?i:the)\s+)?(?P<auditee>{AGENCY_PATTERN})");
    Regex::new(&pat).expect("valid AUDITEE_CONTEXT_RE")
});
static ADDITIONAL_PAYMENT_ACTOR_RE: LazyLock<Regex> = LazyLock::new(|| {
    let possible = format!(r"(?:{LEGAL_ENTITY_PATTERN}|{AGENCY_PATTERN}|[A-Z][A-Z0-9&-]{{2,11}})");
    let pat = format!(
        r"^(?:\s*,\s*(?:(?i:and|or|as well as)\s+)?|\s+(?:(?i:and|or|as well as)|&)\s+)(?:(?i:its|their|the(?:\s+[a-z]+){{0,3}}\s+(?:office|agency|department|contractor))\b|(?:(?i:the)\s+)?{possible})"
    );
    Regex::new(&pat).expect("valid ADDITIONAL_PAYMENT_ACTOR_RE")
});
static ACTOR_CONJUNCTION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\s+(?:and|or|as well as|&)\s+").expect("valid"));
static ACTOR_KEY_SUFFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\s+(?:limited|ltd\.?)$").expect("valid"));
static RECOVERY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:recovered|recovery|recoveries)\b").expect("valid"));
static UNRECOVERED_RECOVERY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:no\s+(?:such\s+|further\s+)?recover(?:y|ies)|without\s+(?:any\s+)?recover(?:y|ies)|not\s+(?:yet\s+)?(?:been\s+)?recovered|yet\s+to\s+be\s+recovered|remained\s+unrecovered|unrecovered|pending\s+recover(?:y|ies)|failed\s+to\s+recover|recover(?:y|ies)\s+(?:was|were|is|are|remained|had\s+not\s+been|has\s+not\s+been|have\s+not\s+been)\s+(?:not\s+(?:yet\s+)?(?:effected|made|done|completed)|pending|awaited|outstanding)|recover(?:y|ies)\s+had\s+not\s+been\s+(?:effected|made|done|completed)|no\s+action\s+(?:was\s+taken\s+)?(?:for|towards)\s+recover(?:y|ies))\b",
    )
    .expect("valid")
});
static MIXED_EXPOSURE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:premature payments?|without (?:ensuring )?(?:the )?completion of work|(?:before|prior to) (?:the )?completion of work)\b")
        .expect("valid")
});
static CLAUSE_SKIP_AFTER_COMMA_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:resulting in|leading to|causing|thereby|amounting|which resulted in)\b")
        .expect("valid")
});
static PAYMENT_CLAUSE_BREAK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?P<comma>,)?\s+(?P<conjunction>and|but|whereas|while)\s+|[;—]\s*|,\s+")
        .expect("valid")
});
static INDEPENDENT_SUBJECT_EXCL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:the\s+)?(?:resulting|consequent)\s+").expect("valid"));
static INDEPENDENT_SUBJECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:(?:the|one|a|an|another|each|both|these|those)\s+|audit\s+)(?:(?:[a-z][a-z-]*|Rs\.|[\d,.]+|₹[\d,.]*)\s+){0,8}(?:was|were|had|has|have|paid|billed|claimed|cost|observed|noticed|found)\b")
        .expect("valid")
});
static OVERPAYMENT_AMOUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    let amt = r"(?:₹|INR|Rs\.?)\s*[\d,]+(?:\.\d+)?\s*(?:crores?|crs?\.?|lakhs?|lacs?|thousands?)(?:[0-9]{1,3}|[⁰¹²³⁴⁵⁶⁷⁸⁹]{1,3})?";
    Regex::new(&format!(
        r"(?i)^the\s+overpayment\s+(?:was|amounted\s+to)\s+{amt}\s*[.!?]?$"
    ))
    .expect("valid")
});
static FOLLOWUP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:(?:this|that|these)\s+(?:resulted in|led to|accounted for|amounted to)|thus|hence|therefore|consequently)\b")
        .expect("valid")
});
static FOLLOWUP_CONTEXT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:also|resulting in|led to|same)\b").expect("valid"));
static SCHEME_CODE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Z][A-Z0-9-]{3,}\b").expect("valid"));

const BENIGN_EXPLANATIONS: &[&str] = &[
    "Action Taken Notes (ATNs), departmental reconciliations, or Public Accounts Committee (PAC) reviews tabled after the audit report may record recoveries, adjustments, or final settlement.",
    "Apparent overlapping vouchers or multiple agency entries can reflect sequential phases, distinct sub-components, or accounting reclassifications documented in underlying Measurement Books.",
    "Legitimate cost-sharing or convergence guidelines sometimes route counterpart contributions through separate executing agencies without duplicate expenditure on the same physical work.",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct PageSentence {
    paragraph_start: usize,
    line: usize,
    column: usize,
    text: String,
}

#[derive(Debug, Clone, Copy)]
enum SignalKind {
    StrongDuplicate,
    ExplicitDoubleFunding,
    DualAgencyOverlap,
}

fn find_signal_matches(text: &str, kind: SignalKind) -> Vec<(usize, usize)> {
    let rx = match kind {
        SignalKind::StrongDuplicate => &*STRONG_DUPLICATE_BILLING_RE,
        SignalKind::ExplicitDoubleFunding => &*EXPLICIT_DOUBLE_FUNDING_RE,
        SignalKind::DualAgencyOverlap => &*DUAL_AGENCY_OVERLAP_RE,
    };
    let mut out = Vec::new();
    for m in rx.find_iter(text) {
        if matches!(kind, SignalKind::StrongDuplicate) {
            if text[..m.start()].ends_with('-') {
                continue;
            }
            if m.as_str().to_ascii_lowercase().ends_with("twice")
                && TWICE_FREQ_SUFFIX_RE.is_match(&text[m.end()..])
            {
                continue;
            }
        }
        out.push((m.start(), m.end()));
    }
    out
}

pub fn neutral_text(text: &str) -> String {
    sanitize_external_neutrality_text(&scrub_pii(text))
}

fn is_roman_page(s: &str) -> bool {
    !s.is_empty() && ROMAN_PAGE_RE.is_match(s)
}

fn is_legal_entity_full(s: &str) -> bool {
    LEGAL_ENTITY_RE
        .find(s)
        .is_some_and(|m| m.start() == 0 && m.end() == s.len())
}

fn find_legal_entities(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for m in LEGAL_ENTITY_RE.find_iter(text) {
        let next_is_word = text[m.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if !next_is_word {
            out.push(m.as_str());
        }
    }
    out
}

fn paragraph_sentences(parts: &[String], paragraph_start: usize) -> Vec<PageSentence> {
    let paragraph = parts.join("\n");
    let abbrevs: HashSet<usize> = ABBREV_DOT_RE
        .captures_iter(&paragraph)
        .filter_map(|c| c.get(1).map(|m| m.end() + 1))
        .collect();

    let mut breaks: Vec<(usize, usize)> = Vec::new();
    let bytes = paragraph.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if matches!(bytes[i], b'.' | b'!' | b'?') {
            let after_punct = i + 1;
            if after_punct < bytes.len() && !abbrevs.contains(&after_punct) {
                let mut ws_end = after_punct;
                while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
                    ws_end += 1;
                }
                if ws_end > after_punct {
                    breaks.push((after_punct, ws_end));
                    i = ws_end;
                    continue;
                }
            }
        }
        i += 1;
    }
    breaks.push((paragraph.len(), paragraph.len()));

    let mut out = Vec::with_capacity(breaks.len());
    let mut start = 0usize;
    let mut line = paragraph_start;
    for (end, next_start) in breaks {
        let last_nl = paragraph[..start].rfind('\n').map(|p| p + 1).unwrap_or(0);
        let column = start.saturating_sub(last_nl);
        let raw_sent = paragraph[start..end].replace('\n', " ");
        let sentence = ABBREV_DOT_RE.replace_all(&raw_sent, "$1. ").into_owned();
        out.push(PageSentence {
            paragraph_start,
            line,
            column,
            text: sentence,
        });
        line += paragraph[start..next_start]
            .bytes()
            .filter(|&b| b == b'\n')
            .count();
        start = next_start;
    }
    out
}

fn page_prefix(lines: &[&str]) -> (usize, bool) {
    let mut has_page_number = false;
    let mut is_summary = false;
    let limit = lines.len().min(5);
    for (index, raw) in lines.iter().take(limit).enumerate() {
        let line = raw.trim();
        if line.is_empty() || REPORT_HEADER_RE.is_match(line) {
            continue;
        }
        if let Some(caps) = NUMBERED_HEADING_RE.captures(line) {
            if caps.get(3).is_some() {
                continue;
            }
        }
        if EXECUTIVE_SUMMARY_RE.is_match(line) {
            is_summary = true;
            continue;
        }
        let roman = is_roman_page(line);
        if !has_page_number && (roman || PAGE_NUMBER_ONLY_RE.is_match(line)) {
            has_page_number = true;
            is_summary = is_summary || roman;
            continue;
        }
        return (index, is_summary);
    }
    (limit, is_summary)
}

fn table_title_match(line: &str) -> Option<(String, String, usize)> {
    let caps = TABLE_TITLE_RE.captures(line)?;
    let full = caps.get(0)?;
    let next_ch = line[full.end()..].chars().next();
    if next_ch.is_some_and(|c| !c.is_whitespace() && c != ':') {
        return None;
    }
    Some((
        caps.get(1)?.as_str().to_lowercase(),
        caps.get(2)?.as_str().to_lowercase(),
        full.end(),
    ))
}

fn table_heading(lines: &[&str], index: usize) -> (Option<(String, String, usize)>, bool) {
    let line = lines[index].trim();
    let continuation = CONTINUED_TABLE_RE.captures(line);
    let title_src = match &continuation {
        Some(c) => {
            let marker_start = c.name("marker").map(|m| m.start()).unwrap_or(line.len());
            line[..marker_start].trim_end_matches(&[' ', '(', '-', '–', '—'][..])
        }
        None => line,
    };
    let title = table_title_match(title_src);
    if continuation.is_none() {
        if let Some((_, _, end_pos)) = &title {
            let tail = line[*end_pos..].trim_start();
            let mut chars = tail.chars();
            let first = chars.next();
            let second = chars.next();
            let is_caption = first == Some(':')
                || (matches!(first, Some('-' | '–' | '—'))
                    && second.is_some_and(char::is_whitespace));
            if tail.is_empty() || is_caption {
                let following = lines[index + 1..]
                    .iter()
                    .map(|r| r.trim())
                    .find(|s| !s.is_empty())
                    .unwrap_or("");
                return (title, CONTINUATION_MARKER_RE.is_match(following));
            }
        }
    }
    (title, continuation.is_some())
}

fn window_sentences(
    lines: &[&str],
    line_start: usize,
    prefix_end: usize,
    preceding_line: &str,
) -> Vec<PageSentence> {
    let mut paragraphs: Vec<(usize, Vec<String>)> = Vec::new();
    let mut parts: Vec<String> = Vec::new();
    let mut start = line_start;
    let mut prev_heading_has_g1 = NUMBERED_HEADING_RE
        .captures(preceding_line)
        .and_then(|c| c.get(1))
        .is_some();

    for (offset, raw) in lines.iter().enumerate() {
        let index = line_start + offset;
        let line = raw.trim();
        let continued_title = CONTINUED_TABLE_RE.find(line);
        let full_table_title = table_title_match(line).is_some_and(|(_, _, end)| end == line.len());
        let table_heading_flag = full_table_title
            || CONTINUATION_MARKER_RE.is_match(line)
            || continued_title.is_some_and(|m| {
                line[m.end()..]
                    .trim_matches(&[' ', ')', ':', '.', '–', '-'][..])
                    .is_empty()
            });
        let next_starts_upper = lines
            .get(offset + 1)
            .and_then(|l| l.trim().chars().next())
            .is_some_and(char::is_uppercase);
        let item_marker =
            prev_heading_has_g1 && STANDALONE_ROMAN_ITEM_RE.is_match(line) && next_starts_upper;
        let cur_heading = NUMBERED_HEADING_RE.captures(line);
        prev_heading_has_g1 = cur_heading.as_ref().and_then(|c| c.get(1)).is_some();
        let heading = index < prefix_end
            || table_heading_flag
            || item_marker
            || cur_heading.is_some()
            || is_legal_entity_full(line);

        if (line.is_empty() || heading || PARAGRAPH_ITEM_RE.is_match(line)) && !parts.is_empty() {
            paragraphs.push((start, std::mem::take(&mut parts)));
        }
        if !line.is_empty() && !heading {
            if parts.is_empty() {
                start = index;
            }
            parts.push(line.to_string());
        }
    }
    if !parts.is_empty() {
        paragraphs.push((start, parts));
    }
    paragraphs
        .into_iter()
        .flat_map(|(st, p)| paragraph_sentences(&p, st))
        .collect()
}

fn extract_amounts_inr(text: &str) -> Vec<f64> {
    let mut amounts = Vec::new();
    for caps in RUPEE_AMOUNT_RE.captures_iter(text) {
        let Some(full) = caps.get(0) else { continue };
        let next_ch = text[full.end()..].chars().next();
        if next_ch.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let Some(num_str) = caps.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let Some(unit_str) = caps.get(2).map(|m| m.as_str().to_ascii_lowercase()) else {
            continue;
        };
        let Ok(num) = num_str.replace(',', "").parse::<f64>() else {
            continue;
        };
        if !num.is_finite() || num <= 0.0 {
            continue;
        }
        let mult = if unit_str.starts_with("cr") {
            INR_CRORE
        } else if unit_str.starts_with("lakh") || unit_str.starts_with("lac") {
            INR_LAKH
        } else {
            INR_THOUSAND
        };
        let inr = ((num * mult) * 100.0).round() / 100.0;
        if inr.is_finite() && inr > 0.0 {
            amounts.push(inr);
        }
    }
    amounts
}

fn is_independent_subject(s: &str) -> bool {
    !INDEPENDENT_SUBJECT_EXCL_RE.is_match(s) && INDEPENDENT_SUBJECT_RE.is_match(s)
}

fn payment_clauses(sentence: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for caps in PAYMENT_CLAUSE_BREAK_RE.captures_iter(sentence) {
        let Some(marker) = caps.get(0) else { continue };
        if marker.start() < start {
            continue;
        }
        let mut next_start = marker.end();
        let right = &sentence[marker.end()..];
        if let Some(conj) = caps.name("conjunction") {
            if PAYMENT_ACTOR_RE.is_match(right) || is_independent_subject(right) {
                let remainder = &sentence[start..];
                let trimmed = remainder.trim_start();
                let stripped = PARAGRAPH_ITEM_RE.replace(trimmed, "");
                let actor_offset = remainder.len() - stripped.len();
                if let Some(actor) = PAYMENT_ACTOR_RE.find(&stripped) {
                    if marker.start().saturating_sub(start) < actor_offset + actor.end() {
                        continue;
                    }
                }
            } else if caps.name("comma").is_some() {
                if CLAUSE_SKIP_AFTER_COMMA_RE.is_match(right) {
                    continue;
                }
                next_start = conj.start();
            } else {
                continue;
            }
        } else if marker.as_str().starts_with(',') && CLAUSE_SKIP_AFTER_COMMA_RE.is_match(right) {
            continue;
        }
        out.push((start, &sentence[start..marker.start()]));
        start = next_start;
    }
    out.push((start, &sentence[start..]));
    out
}

fn affirmative_signal_matches_in_clause(clause: &str, kind: SignalKind) -> Vec<(usize, usize)> {
    if NEGATED_PAYMENT_VERB_RE.is_match(clause) {
        return Vec::new();
    }
    find_signal_matches(clause, kind)
        .into_iter()
        .filter(|&(m_start, _)| !NEGATED_SIGNAL_PREFIX_RE.is_match(&clause[..m_start]))
        .collect()
}

fn has_affirmative_signal(sentence: &str, kind: SignalKind) -> bool {
    payment_clauses(sentence)
        .into_iter()
        .any(|(_, clause)| !affirmative_signal_matches_in_clause(clause, kind).is_empty())
}

fn has_actual_recovery(sentence: &str) -> bool {
    if !RECOVERY_RE.is_match(sentence) {
        return false;
    }
    let unrec_spans: Vec<(usize, usize)> = UNRECOVERED_RECOVERY_RE
        .find_iter(sentence)
        .map(|m| (m.start(), m.end()))
        .collect();
    RECOVERY_RE.find_iter(sentence).any(|m| {
        !unrec_spans
            .iter()
            .any(|&(us, ue)| m.start() < ue && m.end() > us)
    })
}

fn exposure_amount(sentence: &str, kind: SignalKind) -> Option<f64> {
    if has_actual_recovery(sentence) || MIXED_EXPOSURE_RE.is_match(sentence) {
        return None;
    }
    let mut unique_amounts: Vec<f64> = Vec::new();
    let mut preceding_signal = false;
    for (_, clause) in payment_clauses(sentence) {
        let has_sig = !affirmative_signal_matches_in_clause(clause, kind).is_empty();
        if has_sig || (preceding_signal && OVERPAYMENT_AMOUNT_RE.is_match(clause.trim())) {
            for amt in extract_amounts_inr(clause) {
                if !unique_amounts.iter().any(|&x| (x - amt).abs() < 1e-6) {
                    unique_amounts.push(amt);
                }
            }
        }
        preceding_signal = has_sig;
    }
    (unique_amounts.len() == 1).then(|| unique_amounts[0])
}

fn followup_exposure_amount(sentence: &str, kind: SignalKind) -> Option<f64> {
    if has_actual_recovery(sentence) || MIXED_EXPOSURE_RE.is_match(sentence) {
        return None;
    }
    if has_affirmative_signal(sentence, kind) {
        return exposure_amount(sentence, kind);
    }
    let mut unique_amounts: Vec<f64> = Vec::new();
    for (_, clause) in payment_clauses(sentence) {
        if NEGATED_PAYMENT_VERB_RE.is_match(clause) {
            continue;
        }
        for amt in extract_amounts_inr(clause) {
            if !unique_amounts.iter().any(|&x| (x - amt).abs() < 1e-6) {
                unique_amounts.push(amt);
            }
        }
    }
    (unique_amounts.len() == 1).then(|| unique_amounts[0])
}

fn continues_observation(first: &str, second: &str) -> bool {
    if FOLLOWUP_RE.is_match(second) {
        return true;
    }
    if !FOLLOWUP_CONTEXT_RE.is_match(second) {
        return false;
    }
    let s1: HashSet<&str> = SCHEME_CODE_RE
        .find_iter(first)
        .map(|m| m.as_str())
        .collect();
    SCHEME_CODE_RE
        .find_iter(second)
        .any(|m| s1.contains(m.as_str()))
}

fn has_audit_table_headers(text: &str) -> bool {
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    AUDIT_TABLE_ENTITY_COLUMN_RE.is_match(&normalized)
        && AUDIT_TABLE_OBSERVATION_COLUMN_RE.is_match(&normalized)
}

fn chapter_label(caps: &regex::Captures<'_>) -> (String, String) {
    let num = caps
        .get(3)
        .map(|m| {
            m.as_str()
                .to_lowercase()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let sub = caps
        .get(4)
        .map(|m| {
            m.as_str()
                .to_lowercase()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    (num, sub)
}

fn same_chapter(current: &(String, String), previous: &(String, String)) -> bool {
    current.0 == previous.0
        && (current.1.is_empty() || previous.1.is_empty() || current.1 == previous.1)
}

fn has_consecutive_chapter_pagination(
    lines: &[&str],
    prior_lines: &[&str],
    chapter: &(String, String),
) -> bool {
    let prior_chapter = prior_lines.iter().take(4).find_map(|raw| {
        let caps = NUMBERED_HEADING_RE.captures(raw.trim())?;
        caps.get(3)?;
        Some(chapter_label(&caps))
    });
    let Some(pch) = prior_chapter else {
        return false;
    };
    if !same_chapter(chapter, &pch) {
        return false;
    }
    let page_num = |ls: &[&str]| -> Option<i64> {
        ls.iter().take(4).find_map(|l| {
            PAGE_NUMBER_ONLY_RE
                .captures(l)?
                .get(1)?
                .as_str()
                .parse::<i64>()
                .ok()
        })
    };
    match (page_num(prior_lines), page_num(lines)) {
        (Some(p), Some(c)) => c == p + 1,
        _ => false,
    }
}

fn is_running_table_prefix(
    lines: &[&str],
    index: usize,
    title: &Option<(String, String, usize)>,
    heading: &Option<regex::Captures<'_>>,
    prior_lines: &[&str],
) -> bool {
    if let Some(h) = heading {
        if h.get(3).is_some() {
            let prior_chapter = prior_lines.iter().rev().find_map(|raw| {
                let caps = NUMBERED_HEADING_RE.captures(raw.trim())?;
                caps.get(3)?;
                Some(chapter_label(&caps))
            });
            return match prior_chapter {
                None => true,
                Some(pch) => same_chapter(&chapter_label(h), &pch),
            };
        }
    }
    let Some((t_kind, t_id, _)) = title else {
        return false;
    };
    let following = lines[index + 1..]
        .iter()
        .enumerate()
        .find_map(|(off, raw)| {
            let l = raw.trim();
            if l.is_empty()
                || PAGE_NUMBER_ONLY_RE.is_match(l)
                || is_roman_page(l)
                || REPORT_HEADER_RE.is_match(l)
            {
                None
            } else {
                Some(index + 1 + off)
            }
        });
    let Some(fidx) = following else {
        return false;
    };
    let (cont_title, cont) = table_heading(lines, fidx);
    cont && cont_title.is_some_and(|(ck, cid, _)| ck == *t_kind && cid == *t_id)
}

fn is_flattened_audit_table(
    pages: &BTreeMap<i64, String>,
    page: i64,
    evidence_line: usize,
    window_start: usize,
    window_end: usize,
) -> bool {
    let mut table_label: Option<(String, String)> = None;
    for table_page in (1..=page).rev() {
        let cur_text = pages.get(&table_page).map(String::as_str).unwrap_or("");
        let prior_text = pages
            .get(&(table_page - 1))
            .map(String::as_str)
            .unwrap_or("");
        let lines: Vec<&str> = cur_text.lines().collect();
        let prior_lines: Vec<&str> = prior_text.lines().collect();
        let anchor = if table_page == page {
            evidence_line
        } else {
            lines.len().saturating_sub(1)
        };
        let mut start = 0usize;
        let mut end = lines.len();
        let mut label: Option<(String, String)> = None;
        let mut new_section = false;
        let mut continued = false;
        let mut running_chapter: Option<(String, String)> = None;

        for (index, raw) in lines.iter().enumerate() {
            let line = raw.trim();
            let (title, cont) = table_heading(&lines, index);
            let heading = NUMBERED_HEADING_RE.captures(line);
            if title.is_some() || cont || heading.is_some() || ANNEXURE_BOUNDARY_RE.is_match(line) {
                if index > anchor {
                    end = index;
                    break;
                }
                if index < 4
                    && !cont
                    && is_running_table_prefix(&lines, index, &title, &heading, &prior_lines)
                {
                    if let Some(h) = &heading {
                        if h.get(3).is_some() {
                            running_chapter = Some(chapter_label(h));
                        }
                    }
                    continue;
                }
                start = index + 1;
                label = title.map(|(k, id, _)| (k, id));
                continued = cont;
                new_section = new_section || !continued;
            }
        }
        if let (Some(l), Some(tl)) = (&label, &table_label) {
            if l != tl {
                return false;
            }
        }
        if label.is_some() {
            table_label = label;
        }
        let section_start = start.min(lines.len());
        let section_end = end.min(lines.len()).max(section_start);
        let section = &lines[section_start..section_end];
        if has_audit_table_headers(&section.join("\n")) {
            return true;
        }
        if new_section {
            return false;
        }
        let row_lines = if table_page == page {
            let rs = section_start.max(window_start).min(lines.len());
            let re = section_end.min(window_end).max(rs);
            &lines[rs..re]
        } else {
            section
        };
        let row_count = row_lines
            .iter()
            .filter(|ln| TABLE_MONEY_CELL_RE.is_match(ln))
            .count();
        if !continued && row_count < 2 {
            let single_corroborated = row_count == 1
                && running_chapter.as_ref().is_some_and(|ch| {
                    (table_page != page
                        || lines
                            .get(evidence_line)
                            .is_some_and(|l| TABLE_MONEY_CELL_RE.is_match(l)))
                        && has_consecutive_chapter_pagination(&lines, &prior_lines, ch)
                });
            if !single_corroborated {
                return false;
            }
        }
    }
    false
}

fn is_boilerplate_block(text: &str) -> bool {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return true;
    }
    if lines
        .iter()
        .all(|ln| TOC_LINE_RE.is_match(ln) || PAGE_NUMBER_ONLY_RE.is_match(ln))
    {
        return true;
    }
    let toc_cnt = lines.iter().filter(|ln| TOC_LINE_RE.is_match(ln)).count();
    (toc_cnt as f64) / (lines.len() as f64) >= 0.5
}

fn find_enclosing_section(
    pages: &BTreeMap<i64, String>,
    page: i64,
    line_start: usize,
) -> Option<(String, String, i64, usize)> {
    for section_page in [page, page - 1] {
        let Some(raw) = pages.get(&section_page) else {
            continue;
        };
        let lines: Vec<&str> = raw.lines().collect();
        let upper = if section_page == page {
            (line_start + 1).min(lines.len())
        } else {
            lines.len()
        };
        for index in (0..upper).rev() {
            let line = lines[index].trim();
            if let Some(caps) = NUMBERED_HEADING_RE.captures(line) {
                let para = caps
                    .get(1)
                    .or_else(|| caps.get(3))
                    .map(|m| m.as_str().trim())
                    .unwrap_or("");
                let body = caps
                    .get(2)
                    .or_else(|| caps.get(4))
                    .map(|m| m.as_str().trim())
                    .unwrap_or("");
                let heading = if body.is_empty() {
                    para.to_string()
                } else {
                    format!("{para} {body}")
                };
                return Some((para.to_string(), heading, section_page, index));
            }
            if is_legal_entity_full(line)
                || ANNEXURE_BOUNDARY_RE.is_match(line)
                || table_title_match(line).is_some_and(|(_, _, e)| e == line.len())
            {
                return None;
            }
        }
    }
    None
}

fn actor_key(name: &str) -> String {
    ACTOR_KEY_SUFFIX_RE
        .replace(&name.to_lowercase(), "")
        .into_owned()
}

fn single_payment_actor(actor: &str) -> Option<String> {
    if !NAMED_PAYER_FULL_RE.is_match(actor) {
        return None;
    }
    for m in ACTOR_CONJUNCTION_RE.find_iter(actor) {
        if is_legal_entity_full(&actor[..m.start()]) && is_legal_entity_full(&actor[m.end()..]) {
            return None;
        }
    }
    Some(neutral_text(actor))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ActorResolution {
    Named(String),
    NoneFound,
    Unresolved,
}

fn payment_actor(sentence: &str, kind: Option<SignalKind>, opener: &str) -> ActorResolution {
    let mut unresolved = false;
    for (clause_start, clause) in payment_clauses(sentence) {
        if let Some(k) = kind {
            if find_signal_matches(clause, k).is_empty() {
                continue;
            }
        }
        let stripped = PARAGRAPH_ITEM_RE.replace(clause.trim(), "");
        if let Some(caps) = PAYMENT_ACTOR_RE.captures(&stripped) {
            if caps.name("others").is_some_and(|m| !m.as_str().is_empty()) {
                return ActorResolution::Unresolved;
            }
            let actor = caps.name("actor").map(|m| m.as_str()).unwrap_or("");
            if !opener.is_empty() && actor_key(actor) == actor_key(opener) {
                return ActorResolution::Named(opener.to_string());
            }
            return match single_payment_actor(actor) {
                Some(a) => ActorResolution::Named(a),
                None => ActorResolution::Unresolved,
            };
        }
        if let Some(passive) = PAYMENT_BY_RE.find(clause) {
            let tail = &clause[passive.end()..];
            if let Some(payer_caps) = PASSIVE_PAYMENT_ACTOR_RE.captures(tail) {
                if let Some(full) = payer_caps.get(0) {
                    let next_bad = tail[full.end()..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '&' | '-'));
                    let sentence_pos = clause_start + passive.end() + full.end();
                    let has_additional = sentence
                        .get(sentence_pos..)
                        .is_some_and(|rest| ADDITIONAL_PAYMENT_ACTOR_RE.is_match(rest));
                    if !next_bad && !has_additional {
                        let actor = payer_caps.name("actor").map(|m| m.as_str()).unwrap_or("");
                        return match single_payment_actor(actor) {
                            Some(a) => ActorResolution::Named(a),
                            None => ActorResolution::Unresolved,
                        };
                    }
                }
            }
            unresolved = true;
        }
    }
    if unresolved {
        ActorResolution::Unresolved
    } else {
        ActorResolution::NoneFound
    }
}

fn section_payment_actor(
    pages: &BTreeMap<i64, String>,
    section_page: i64,
    heading_line: usize,
    page: i64,
    evidence: &PageSentence,
) -> Option<(String, String)> {
    let page_raw = pages.get(&page)?;
    let mut preceding: Vec<String> = page_raw
        .lines()
        .take(evidence.line + 1)
        .map(ToString::to_string)
        .collect();
    if let Some(last) = preceding.last_mut() {
        let trimmed = last.trim();
        let col = evidence.column.min(trimmed.len());
        let cut = trimmed
            .char_indices()
            .map(|(i, _)| i)
            .take_while(|&i| i <= col)
            .last()
            .unwrap_or(0);
        *last = trimmed[..cut].to_string();
    }
    let owned_lines: Vec<String> = if section_page == page {
        preceding.clone()
    } else {
        pages
            .get(&section_page)?
            .lines()
            .map(ToString::to_string)
            .collect()
    };
    let end = owned_lines.len().min(heading_line + 5);
    let mut found_idx: Option<usize> = None;
    let mut excerpt = String::new();
    let mut actor = String::new();

    for index in (heading_line + 1)..end {
        let line = owned_lines[index].trim();
        if NUMBERED_HEADING_RE.is_match(line) {
            return None;
        }
        if line.is_empty() || !line.chars().next().is_some_and(char::is_uppercase) {
            continue;
        }
        let mut continuation = owned_lines.get(index + 1).map(|s| s.trim()).unwrap_or("");
        if NUMBERED_HEADING_RE.is_match(continuation) {
            continuation = "";
        }
        excerpt = if continuation.is_empty() {
            line.to_string()
        } else {
            format!("{line} {continuation}")
        };
        match payment_actor(&excerpt, None, "") {
            ActorResolution::Named(a) => {
                actor = a;
                found_idx = Some(index);
            }
            _ => return None,
        }
        break;
    }
    let idx = found_idx?;
    if actor.is_empty() || PAYMENT_BY_RE.is_match(&evidence.text) {
        return None;
    }
    let key = actor_key(&actor);
    if find_legal_entities(&evidence.text)
        .into_iter()
        .any(|name| actor_key(name) != key)
    {
        return None;
    }
    if AUDITEE_CONTEXT_RE
        .captures_iter(&evidence.text)
        .filter_map(|c| c.name("auditee"))
        .any(|m| actor_key(m.as_str()) != key)
    {
        return None;
    }
    let slice_refs: Vec<&str> = owned_lines[idx..].iter().map(String::as_str).collect();
    let mut context = window_sentences(&slice_refs, idx, 0, "");
    if section_page != page {
        let prec_refs: Vec<&str> = preceding.iter().map(String::as_str).collect();
        let (pref_end, _) = page_prefix(&prec_refs);
        context.extend(window_sentences(&prec_refs, 0, pref_end, ""));
    }
    for sent in &context {
        match payment_actor(&sent.text, None, &actor) {
            ActorResolution::Unresolved => return None,
            ActorResolution::Named(other) if actor_key(&other) != key => return None,
            _ => {}
        }
    }
    Some((actor, neutral_text(&excerpt)))
}

fn is_recommendation_sentence(text: &str) -> bool {
    let words: Vec<&str> = text.split_whitespace().collect();
    const REPORT_VERBS: &[&str] = &[
        "that", "is", "are", "was", "were", "said", "reported", "stated", "observed", "found",
        "noted", "showed", "revealed",
    ];
    for (idx, &word) in words.iter().take(13).enumerate() {
        let low = word
            .trim_matches(|c: char| !c.is_alphanumeric())
            .to_ascii_lowercase();
        if idx > 0 && matches!(low.as_str(), "may" | "should" | "must" | "shall") {
            let next = words.get(idx + 1).map(|w| {
                w.trim_matches(|c: char| !c.is_alphanumeric())
                    .to_ascii_lowercase()
            });
            let next2 = words.get(idx + 2).map(|w| {
                w.trim_matches(|c: char| !c.is_alphanumeric())
                    .to_ascii_lowercase()
            });
            if next.as_deref() == Some("have")
                && !matches!(next2.as_deref(), Some("a" | "an" | "the" | "to"))
            {
                return false;
            }
            return true;
        }
        if REPORT_VERBS.contains(&low.as_str()) {
            return false;
        }
    }
    false
}

fn summary_reference(lines: &[&str], window_end: usize, observation: &PageSentence) -> String {
    let Some(first_line) = lines.get(observation.line) else {
        return String::new();
    };
    let trimmed = first_line.trim();
    let col = observation.column.min(trimmed.len());
    let start_col = trimmed
        .char_indices()
        .map(|(i, _)| i)
        .take_while(|&i| i <= col)
        .last()
        .unwrap_or(0);
    let mut nearby_parts = vec![&trimmed[start_col..]];
    let end = (window_end + 10).min(lines.len());
    if observation.line + 1 < end {
        nearby_parts.extend(&lines[observation.line + 1..end]);
    }
    let nearby = nearby_parts.join("\n");
    let words: Vec<&str> = observation.text.split_whitespace().collect();
    if words.is_empty() {
        return String::new();
    }
    if !nearby.starts_with(words[0]) {
        return String::new();
    }
    let mut pos = words[0].len();
    for word in &words[1..] {
        let ws_start = pos;
        while let Some(ch) = nearby[pos..].chars().next() {
            if ch.is_whitespace() {
                pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if pos == ws_start || !nearby[pos..].starts_with(word) {
            return String::new();
        }
        pos += word.len();
    }
    let rest = nearby[pos..].trim_start();
    let mut following = rest.lines();
    let first = following.next().unwrap_or("").trim();
    if let Some(caps) = SUMMARY_REFERENCE_RE.captures(first) {
        return caps
            .get(1)
            .map(|x| x.as_str().to_string())
            .unwrap_or_default();
    }
    let Some(heading_caps) = RECOMMENDATION_HEADING_RE.captures(first) else {
        return String::new();
    };
    let mut parts: Vec<String> = heading_caps
        .get(1)
        .map(|x| x.as_str().trim())
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.to_string()])
        .unwrap_or_default();
    for raw in following {
        let line = raw.trim();
        if let Some(caps) = SUMMARY_REFERENCE_RE.captures(line) {
            if !parts.is_empty()
                && paragraph_sentences(&parts, 0)
                    .iter()
                    .all(|s| is_recommendation_sentence(&s.text))
            {
                return caps
                    .get(1)
                    .map(|x| x.as_str().to_string())
                    .unwrap_or_default();
            }
            break;
        }
        if NUMBERED_HEADING_RE.is_match(line)
            || RECOMMENDATION_HEADING_RE.is_match(line)
            || (line.is_empty() && !parts.is_empty())
        {
            break;
        }
        if !line.is_empty() {
            parts.push(line.to_string());
        }
    }
    String::new()
}

fn extract_agencies(text: &str) -> Vec<String> {
    let mut seen = Vec::new();
    for m in AGENCY_MENTION_RE.find_iter(text) {
        let collapsed = m.as_str().split_whitespace().collect::<Vec<_>>().join(" ");
        let trimmed = collapsed.trim_matches(&[' ', ',', '.', ';', ':', '-'][..]);
        let cleaned = neutral_text(trimmed);
        if !cleaned.is_empty() && !seen.contains(&cleaned) {
            seen.push(cleaned);
        }
        if seen.len() >= 6 {
            break;
        }
    }
    seen
}

fn non_empty_sha_lower(raw: Option<&Value>) -> Option<String> {
    let s = raw.and_then(Value::as_str)?.trim().to_lowercase();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn parse_strict_i64(raw: Option<&Value>) -> Option<i64> {
    match raw {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn safe_url(raw: Option<&Value>) -> String {
    raw.and_then(Value::as_str)
        .and_then(validate_safe_citation_url)
        .unwrap_or_default()
}

fn severity_for(amount_inr: f64, signal_category: &str) -> Severity {
    if amount_inr >= INR_CRORE {
        Severity::High
    } else if amount_inr >= 10.0 * INR_LAKH || signal_category == "duplicate_payment_or_billing" {
        Severity::Medium
    } else {
        Severity::Low
    }
}

fn entity_label(actor: &str, report_title: &str, sector: &str, para_number: &str) -> String {
    let base_raw = if !actor.is_empty() {
        actor.to_string()
    } else if !sector.is_empty() {
        format!("Union Government ({sector})")
    } else if !report_title.is_empty() {
        report_title.to_string()
    } else {
        "Union Government".to_string()
    };
    let base = neutral_text(&base_raw.split_whitespace().collect::<Vec<_>>().join(" "));
    let suffix = if para_number.is_empty() {
        String::new()
    } else {
        format!(" ({para_number})")
    };
    let full = format!("{base}{suffix}");
    if full.chars().count() <= MAX_ENTITY_LENGTH {
        return full;
    }
    let room = MAX_ENTITY_LENGTH
        .saturating_sub(suffix.chars().count() + 1)
        .max(20);
    let prefix = truncate_scrubbed_then_neutralize(&base, room, false);
    truncate_scrubbed_then_neutralize(
        &format!("{}…{suffix}", prefix.trim_end()),
        MAX_ENTITY_LENGTH,
        false,
    )
}

fn format_commas(value: f64, decimals: usize) -> String {
    let formatted = format!("{:.decimals$}", value.abs());
    let (int_part, frac_opt) = match formatted.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (formatted.as_str(), None),
    };
    let mut rev = String::with_capacity(int_part.len() + int_part.len() / 3);
    for (idx, ch) in int_part.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            rev.push(',');
        }
        rev.push(ch);
    }
    let grouped: String = rev.chars().rev().collect();
    match frac_opt {
        Some(f) => format!("{grouped}.{f}"),
        None => grouped,
    }
}

fn format_inr(amount_inr: f64) -> String {
    if amount_inr >= INR_CRORE {
        format!("Rs {} crore", format_commas(amount_inr / INR_CRORE, 2))
    } else if amount_inr >= INR_LAKH {
        format!("Rs {} lakh", format_commas(amount_inr / INR_LAKH, 2))
    } else {
        format!("Rs {}", format_commas(amount_inr, 0))
    }
}

fn amount_to_cents_i128(amt: f64) -> Option<i128> {
    if !amt.is_finite() || amt <= 0.0 {
        return None;
    }
    let scaled = amt * 100.0;
    if !scaled.is_finite() || scaled >= 1e36 {
        return None;
    }
    let rounded = scaled.round();
    if !rounded.is_finite() || rounded >= 1e36 {
        return None;
    }
    Some(rounded as i128)
}

fn aggregate_exposure_inr(leads: &[AuditLead]) -> f64 {
    let mut amounts_cents: Vec<i128> = Vec::new();
    let mut detailed: HashSet<(String, i128)> = HashSet::new();
    let mut summaries: Vec<(String, i128)> = Vec::new();
    let mut seen_summaries: HashSet<(String, i128)> = HashSet::new();

    for lead in leads {
        let Some(cents) = amount_to_cents_i128(lead.monetary_exposure_inr) else {
            continue;
        };
        let key = lead
            .anomaly_metrics
            .get("exposure_reference_key")
            .and_then(Value::as_str);
        let kind = lead
            .anomaly_metrics
            .get("exposure_reference_kind")
            .and_then(Value::as_str);
        if let Some(k) = key.filter(|k| SHA256_RE.is_match(k)) {
            if kind == Some("summary") {
                if seen_summaries.insert((k.to_string(), cents)) {
                    summaries.push((k.to_string(), cents));
                }
                continue;
            }
            if kind == Some("detail") {
                detailed.insert((k.to_string(), cents));
            }
        }
        amounts_cents.push(cents);
    }
    let mut total_cents: i128 = 0;
    for cents in amounts_cents {
        total_cents = total_cents.saturating_add(cents);
    }
    for (k, cents) in summaries {
        if !detailed.contains(&(k, cents)) {
            total_cents = total_cents.saturating_add(cents);
        }
    }
    clamp_nonneg_finite((total_cents as f64) / 100.0)
}

enum WindowOutcome {
    Unevaluable {
        key: String,
        reason: String,
    },
    Cleared {
        key: String,
        excluded_cofunding: bool,
        reason: String,
    },
    Lead(Box<WindowLead>),
}

struct WindowLead {
    key: String,
    page: i64,
    block_index: i64,
    para_number: String,
    heading: String,
    signal_category: &'static str,
    matched_signals: Vec<String>,
    agencies_mentioned: Vec<String>,
    actor: String,
    actor_source: Option<(i64, String)>,
    amount_disclosed: bool,
    amount_inr: f64,
    reference_kind: &'static str,
    reference_section: String,
    excerpt: String,
}

fn evaluate_window(
    pages: &BTreeMap<i64, String>,
    win: &Map<String, Value>,
    min_amount_inr: f64,
) -> WindowOutcome {
    let key = win
        .get("key")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("window")
        .to_string();
    let page_opt = parse_strict_i64(win.get("page"));
    let line_start_opt = parse_strict_i64(win.get("line_start"));
    let line_end_opt = parse_strict_i64(win.get("line_end"));
    let block_index = parse_strict_i64(win.get("block_index")).unwrap_or(0).max(0);

    let (Some(page), Some(ls_i64), Some(le_i64)) = (page_opt, line_start_opt, line_end_opt) else {
        return WindowOutcome::Unevaluable {
            key,
            reason: "invalid window coordinates".into(),
        };
    };
    if page < 1 {
        return WindowOutcome::Unevaluable {
            key,
            reason: "invalid window coordinates".into(),
        };
    }
    let Some(page_raw) = pages.get(&page) else {
        return WindowOutcome::Unevaluable {
            key,
            reason: format!("page {page} is missing from the PDF"),
        };
    };
    let page_lines: Vec<&str> = page_raw.lines().collect();
    if ls_i64 < 0 || le_i64 <= ls_i64 || (ls_i64 as usize) >= page_lines.len() {
        return WindowOutcome::Unevaluable {
            key,
            reason: format!("lines {ls_i64}..{le_i64} are out of range on page {page}"),
        };
    }
    let line_start = ls_i64 as usize;
    let line_end = (le_i64 as usize).min(page_lines.len());
    let core_lines = &page_lines[line_start..line_end];
    let core_text = core_lines.join("\n");
    if core_text.trim().is_empty() || is_boilerplate_block(&core_text) {
        return WindowOutcome::Cleared {
            key,
            excluded_cofunding: false,
            reason: "non_finding_boilerplate".into(),
        };
    }

    let ctx_before = &page_lines[line_start.saturating_sub(2)..line_start];
    let ctx_after = &page_lines[line_end..(line_end + 2).min(page_lines.len())];
    let mut scan_parts: Vec<&str> =
        Vec::with_capacity(ctx_before.len() + core_lines.len() + ctx_after.len());
    scan_parts.extend_from_slice(ctx_before);
    scan_parts.extend_from_slice(core_lines);
    scan_parts.extend_from_slice(ctx_after);
    let scan_text = scan_parts.join("\n");

    let (prefix_end, mut is_summary) = page_prefix(&page_lines);
    let preceding_line = if line_start > 0 {
        page_lines[line_start - 1].trim()
    } else {
        ""
    };
    let substantive_sentences: Vec<PageSentence> =
        window_sentences(core_lines, line_start, prefix_end, preceding_line)
            .into_iter()
            .filter(|s| {
                !METHODOLOGY_BOILERPLATE_RE.is_match(&s.text)
                    && !FIGURE_CHART_RE.is_match(&s.text)
                    && !TOC_LINE_RE.is_match(&s.text)
            })
            .collect();
    if substantive_sentences.is_empty() {
        return WindowOutcome::Cleared {
            key,
            excluded_cofunding: false,
            reason: "methodology_or_toc".into(),
        };
    }

    let substantive_text = substantive_sentences
        .iter()
        .map(|s| s.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let has_cofunding = LEGITIMATE_COFUNDING_RE.is_match(&substantive_text);
    let strong_indices: Vec<usize> = substantive_sentences
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            has_affirmative_signal(&s.text, SignalKind::StrongDuplicate).then_some(i)
        })
        .collect();
    // R4-MED-35: Check explicit double funding / claimed from both BEFORE co-funding exclusion!
    let explicit_double_funding_indices: Vec<usize> = substantive_sentences
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            has_affirmative_signal(&s.text, SignalKind::ExplicitDoubleFunding).then_some(i)
        })
        .collect();

    if has_cofunding && strong_indices.is_empty() && explicit_double_funding_indices.is_empty() {
        return WindowOutcome::Cleared {
            key,
            excluded_cofunding: true,
            reason: "legitimate_cofunding".into(),
        };
    }

    if !PROJECT_SPENDING_CONTEXT_RE.is_match(&scan_text) {
        return WindowOutcome::Cleared {
            key,
            excluded_cofunding: false,
            reason: "no_project_context".into(),
        };
    }

    let (signal_category, signal_kind, matching_indices): (&'static str, SignalKind, Vec<usize>) =
        if !strong_indices.is_empty() {
            if TAX_EWB_ONLY_RE.is_match(&substantive_text)
                && !GOV_DISBURSEMENT_RE.is_match(&substantive_text)
            {
                return WindowOutcome::Cleared {
                    key,
                    excluded_cofunding: false,
                    reason: "taxpayer_ewb_only".into(),
                };
            }
            (
                "duplicate_payment_or_billing",
                SignalKind::StrongDuplicate,
                strong_indices,
            )
        } else if !explicit_double_funding_indices.is_empty() {
            let scoped: Vec<usize> = explicit_double_funding_indices
                .iter()
                .copied()
                .filter(|&i| PROJECT_SPENDING_CONTEXT_RE.is_match(&substantive_sentences[i].text))
                .collect();
            let chosen = if scoped.is_empty() {
                explicit_double_funding_indices
            } else {
                scoped
            };
            (
                "dual_agency_or_scheme_overlap",
                SignalKind::ExplicitDoubleFunding,
                chosen,
            )
        } else if IRREGULARITY_INDICATOR_RE.is_match(&substantive_text) {
            let m = substantive_sentences
                .iter()
                .enumerate()
                .filter_map(|(i, s)| {
                    (has_affirmative_signal(&s.text, SignalKind::DualAgencyOverlap)
                        && PROJECT_SPENDING_CONTEXT_RE.is_match(&s.text))
                    .then_some(i)
                })
                .collect();
            (
                "dual_agency_or_scheme_overlap",
                SignalKind::DualAgencyOverlap,
                m,
            )
        } else {
            (
                "dual_agency_or_scheme_overlap",
                SignalKind::DualAgencyOverlap,
                Vec::new(),
            )
        };

    if matching_indices.is_empty() {
        return WindowOutcome::Cleared {
            key,
            excluded_cofunding: false,
            reason: "no_duplicate_billing_signal".into(),
        };
    }

    let obs_idx = matching_indices[0];
    let mut observation = &substantive_sentences[obs_idx];
    if is_flattened_audit_table(pages, page, observation.line, line_start, line_end) {
        return WindowOutcome::Unevaluable {
            key,
            reason: "ambiguous_audit_table_attribution".into(),
        };
    }

    let mut followup_sentence: Option<&PageSentence> = None;
    let mut amount = exposure_amount(&observation.text, signal_kind);
    if amount.is_none()
        && !has_actual_recovery(&observation.text)
        && !MIXED_EXPOSURE_RE.is_match(&observation.text)
    {
        let next_idx = obs_idx + 1;
        if next_idx < substantive_sentences.len() {
            let next_sent = &substantive_sentences[next_idx];
            if next_sent.paragraph_start == observation.paragraph_start
                && !is_flattened_audit_table(pages, page, next_sent.line, line_start, line_end)
                && continues_observation(&observation.text, &next_sent.text)
            {
                if let Some(f_amt) = followup_exposure_amount(&next_sent.text, signal_kind) {
                    followup_sentence = Some(next_sent);
                    amount = Some(f_amt);
                }
            }
        }
    }
    if amount.is_none() {
        for &cand_idx in matching_indices.iter().skip(1) {
            let cand = &substantive_sentences[cand_idx];
            if is_flattened_audit_table(pages, page, cand.line, line_start, line_end) {
                continue;
            }
            if let Some(f_amt) = exposure_amount(&cand.text, signal_kind) {
                observation = cand;
                followup_sentence = None;
                amount = Some(f_amt);
                break;
            }
        }
    }

    let evidence = match followup_sentence {
        Some(f) => format!("{} {}", observation.text, f.text),
        None => observation.text.clone(),
    };
    let mut matched_signals = Vec::new();
    for (_, clause) in payment_clauses(&evidence) {
        for (ms, me) in affirmative_signal_matches_in_clause(clause, signal_kind) {
            let phrase = neutral_text(
                &clause[ms..me]
                    .to_lowercase()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            if !matched_signals.contains(&phrase) {
                matched_signals.push(phrase);
            }
            if matched_signals.len() >= 6 {
                break;
            }
        }
        if matched_signals.len() >= 6 {
            break;
        }
    }

    let amount_disclosed = amount.is_some();
    let amount_inr = amount.unwrap_or(0.0);
    if min_amount_inr > 0.0 && !amount_disclosed {
        return WindowOutcome::Unevaluable {
            key,
            reason: "unattributed_amount".into(),
        };
    }
    if amount_inr < min_amount_inr {
        return WindowOutcome::Cleared {
            key,
            excluded_cofunding: false,
            reason: "below_threshold".into(),
        };
    }

    let section = find_enclosing_section(pages, page, observation.line);
    let (para_number, heading) = match &section {
        Some((p, h, _, _)) => (p.clone(), h.clone()),
        None => (String::new(), String::new()),
    };
    if is_summary
        && section.as_ref().is_some_and(|(_, _, sp, _)| *sp == page)
        && SECTION_NUMBER_RE.is_match(&para_number)
    {
        is_summary = page_lines
            .iter()
            .take(prefix_end)
            .any(|l| EXECUTIVE_SUMMARY_RE.is_match(l.trim()));
    }

    let mut actor = String::new();
    let mut actor_source: Option<(i64, String)> = None;
    match payment_actor(&evidence, Some(signal_kind), "") {
        ActorResolution::Named(a) => actor = a,
        ActorResolution::NoneFound => {
            if let Some((p, _, sp, hl)) = &section {
                if p.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                    if let Some((sec_actor, sec_excerpt)) =
                        section_payment_actor(pages, *sp, *hl, page, observation)
                    {
                        actor = sec_actor;
                        actor_source = Some((*sp, sec_excerpt));
                    }
                }
            }
        }
        ActorResolution::Unresolved => {}
    }

    let scrubbed_evidence = scrub_pii(&evidence);
    let excerpt = if scrubbed_evidence.chars().count() > MAX_EXCERPT_CHARS {
        let total_chars = scrubbed_evidence.chars().count();
        let trigger_end_char = find_signal_matches(&scrubbed_evidence, signal_kind)
            .first()
            .map(|&(_, end_b)| scrubbed_evidence[..end_b].chars().count())
            .unwrap_or(0);
        let start_c = trigger_end_char.saturating_sub(MAX_EXCERPT_CHARS / 2);
        let end_c = (start_c + MAX_EXCERPT_CHARS - 2).min(total_chars);
        slice_scrubbed_char_window(&scrubbed_evidence, start_c, end_c)
    } else {
        sanitize_external_neutrality_text(&scrubbed_evidence)
    };

    let ref_section = if is_summary {
        summary_reference(
            &page_lines,
            line_end,
            followup_sentence.unwrap_or(observation),
        )
    } else {
        para_number.clone()
    };

    WindowOutcome::Lead(Box::new(WindowLead {
        key,
        page,
        block_index,
        para_number: if para_number.is_empty() {
            format!("p.{page}")
        } else {
            para_number
        },
        heading: neutral_text(&heading),
        signal_category,
        matched_signals,
        agencies_mentioned: extract_agencies(&evidence),
        actor,
        actor_source,
        amount_disclosed,
        amount_inr: {
            let scaled = amount_inr * 100.0;
            if amount_inr.is_finite() && amount_inr >= 0.0 && scaled.is_finite() {
                clamp_nonneg_finite(scaled.round() / 100.0)
            } else {
                0.0
            }
        },
        reference_kind: if is_summary { "summary" } else { "detail" },
        reference_section: ref_section,
        excerpt,
    }))
}

/// Run the OR1 deterministic duplicate-billing & dual-agency claim detector.
pub fn run_or1(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    let spec = ctx
        .get("one_road_two_bills")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let report = spec
        .get("report")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let raw_windows: Vec<&Map<String, Value>> = spec
        .get("windows")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();
    let truncated_windows = raw_windows.len().saturating_sub(MAX_WINDOWS_PER_TASK);
    let windows: Vec<&Map<String, Value>> =
        raw_windows.into_iter().take(MAX_WINDOWS_PER_TASK).collect();
    let min_amount_inr = spec
        .get("thresholds")
        .and_then(Value::as_object)
        .and_then(|t| t.get("min_amount_inr"))
        .and_then(|v| if v.is_boolean() { None } else { v.as_f64() })
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0);

    let cag_id = report
        .get("cag_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let report_no = neutral_text(
        report
            .get("report_no")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("CAG Union Audit Report"),
    );
    let report_year = report
        .get("year")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let report_title = neutral_text(
        report
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or(""),
    );
    let sector = neutral_text(
        report
            .get("sector")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or(""),
    );

    let validated_retrieval_url = safe_url(first_non_blank_value(
        ctx,
        &["retrieval_url", "dataset_url"],
    ));
    let has_retrieval_url = !validated_retrieval_url.is_empty();
    let source_url = if has_retrieval_url {
        validated_retrieval_url
    } else {
        "https://cag.gov.in/en/audit-report".to_string()
    };
    let mut landing_url = safe_url(first_non_blank_value(
        ctx,
        &["source_landing_page", "source_url"],
    ));
    if landing_url.is_empty() {
        landing_url = "https://cag.gov.in/en/audit-report".to_string();
    }
    let expected_sha256 = non_empty_sha_lower(ctx.get("expected_sha256")).unwrap_or_default();
    let observed_sha256 = non_empty_sha_lower(ctx.get("observed_sha256")).unwrap_or_default();

    if let Some(reason) = digest_gate_failure_reason(records, ctx) {
        let uneval = windows.len().max(1);
        let mut meta = Map::new();
        meta.insert("verdict".into(), json!("unevaluable"));
        meta.insert("reason".into(), json!(reason));
        meta.insert("unevaluable_count".into(), json!(uneval));
        meta.insert(
            "amount_type".into(),
            Value::String("cag_report_monetary_figures".into()),
        );
        meta.insert("excluded_legitimate_cofunding".into(), json!(0));
        meta.insert(
            "summary".into(),
            Value::String(format!(
                "OR1 unevaluable: artifact SHA-256 verification failed ({reason})."
            )),
        );
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: uneval,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "cag_report_monetary_figures".into(),
            engine_meta: meta,
        });
    }

    let sha256_str = if !expected_sha256.is_empty() {
        expected_sha256
    } else {
        observed_sha256
    };
    let bound_sha256 = (has_retrieval_url && !sha256_str.is_empty()).then(|| sha256_str.clone());
    let jurisdiction = neutral_text(
        ctx.get("jurisdiction")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Union of India"),
    );

    if windows.is_empty() || !YEAR_RE.is_match(&report_year) {
        let uneval = windows.len().max(1);
        let win_list: Vec<Value> = windows
            .iter()
            .map(|w| {
                json!({
                    "key": w.get("key").and_then(Value::as_str).unwrap_or(""),
                    "status": "unevaluable",
                    "reason": "invalid task spec"
                })
            })
            .collect();
        let mut meta = Map::new();
        meta.insert("unevaluable_count".into(), json!(uneval));
        meta.insert(
            "amount_type".into(),
            Value::String("cag_report_monetary_figures".into()),
        );
        meta.insert("excluded_legitimate_cofunding".into(), json!(0));
        meta.insert("windows".into(), Value::Array(win_list));
        meta.insert(
            "summary".into(),
            Value::String(
                "OR1 read 0 windows: task specification missing report year or windows.".into(),
            ),
        );
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: uneval,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "cag_report_monetary_figures".into(),
            engine_meta: meta,
        });
    }

    let mut pages: BTreeMap<i64, String> = BTreeMap::new();
    for rec in records {
        if record_is_secondary(rec) {
            continue;
        }
        if let Some(pg) = parse_strict_i64(rec.get("page")) {
            let txt = first_non_blank_value(rec, &["raw_text", "text"])
                .and_then(Value::as_str)
                .unwrap_or("");
            pages
                .entry(pg)
                .and_modify(|existing| {
                    if !txt.is_empty() {
                        if !existing.is_empty() && !existing.ends_with('\n') {
                            existing.push('\n');
                        }
                        existing.push_str(txt);
                    }
                })
                .or_insert_with(|| txt.to_string());
        }
    }

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut window_results: Vec<Value> = Vec::new();
    let mut cleared = 0usize;
    let mut unevaluable = truncated_windows;
    let mut excluded_cofunding = 0usize;
    if truncated_windows > 0 {
        window_results.push(json!({
            "key": "__truncated_windows__",
            "status": "unevaluable",
            "reason": format!("exceeded MAX_WINDOWS_PER_TASK ({MAX_WINDOWS_PER_TASK}); {truncated_windows} window(s) omitted")
        }));
    }

    for win in &windows {
        match evaluate_window(&pages, win, min_amount_inr) {
            WindowOutcome::Unevaluable { key, reason } => {
                unevaluable += 1;
                window_results.push(json!({"key": key, "status": "unevaluable", "reason": reason}));
            }
            WindowOutcome::Cleared {
                key,
                excluded_cofunding: ex_cf,
                reason,
            } => {
                if ex_cf {
                    excluded_cofunding += 1;
                }
                cleared += 1;
                window_results.push(json!({"key": key, "status": "cleared", "reason": reason}));
            }
            WindowOutcome::Lead(wl) => {
                window_results.push(json!({"key": wl.key, "status": "lead"}));
                let entity = entity_label(&wl.actor, &report_title, &sector, &wl.para_number);
                let signal_label = if wl.signal_category == "duplicate_payment_or_billing" {
                    "duplicate billing / double payment indicator"
                } else {
                    "dual-agency / overlapping work claim indicator"
                };
                let amt_clause = if wl.amount_disclosed && wl.amount_inr > 0.0 {
                    format!(" ({} cited)", format_inr(wl.amount_inr))
                } else {
                    String::new()
                };
                let title = truncate_scrubbed_then_neutralize(
                    &format!(
                        "{entity}: CAG {report_no} p.{} records {signal_label}{amt_clause}",
                        wl.page
                    ),
                    190,
                    false,
                );

                let agencies_text = if wl.agencies_mentioned.is_empty() {
                    String::new()
                } else {
                    format!(
                        " Agencies/bodies referenced: {}.",
                        wl.agencies_mentioned.join(", ")
                    )
                };
                let heading_text = if wl.heading.is_empty() {
                    String::new()
                } else {
                    format!(" under section '{}'", wl.heading)
                };
                let summary = neutral_text(&format!(
                    "CAG {report_no} ({report_title}, p.{}, {}{heading_text}) records a {signal_label} \
                     (matched phrases: {}){amt_clause}.{agencies_text} Excerpt: \"{}\" \
                     This is a neutral extraction from an official published CAG audit report for public review, \
                     separate from legitimate cost-sharing arrangements.",
                    wl.page,
                    wl.para_number,
                    wl.matched_signals.join(", "),
                    wl.excerpt
                ));

                let mut extra = Map::new();
                extra.insert(
                    "source_landing_page".into(),
                    Value::String(landing_url.clone()),
                );
                extra.insert("para_number".into(), Value::String(wl.para_number.clone()));
                extra.insert("report_no".into(), Value::String(report_no.clone()));
                let primary_cite = Citation {
                    source_url: Some(source_url.clone()),
                    source_sha256: bound_sha256.clone(),
                    page: u32::try_from(wl.page).ok(),
                    excerpt: Some(wl.excerpt.clone()),
                    extra: extra.clone(),
                    ..Default::default()
                };
                let mut citations = vec![primary_cite];
                if let Some((actor_page, actor_excerpt)) = wl.actor_source {
                    citations.push(Citation {
                        source_url: Some(source_url.clone()),
                        source_sha256: bound_sha256.clone(),
                        page: u32::try_from(actor_page).ok(),
                        excerpt: Some(actor_excerpt),
                        extra,
                        ..Default::default()
                    });
                }

                let mut metrics = Map::new();
                metrics.insert("window_key".into(), Value::String(neutral_text(&wl.key)));
                metrics.insert("report_cag_id".into(), Value::String(neutral_text(&cag_id)));
                metrics.insert("report_no".into(), Value::String(report_no.clone()));
                metrics.insert("report_year".into(), Value::String(report_year.clone()));
                metrics.insert("page".into(), json!(wl.page));
                metrics.insert("block_index".into(), json!(wl.block_index));
                metrics.insert("para_number".into(), Value::String(wl.para_number.clone()));
                metrics.insert(
                    "signal_category".into(),
                    Value::String(wl.signal_category.into()),
                );
                metrics.insert("matched_signals".into(), json!(wl.matched_signals));
                metrics.insert("agencies_mentioned".into(), json!(wl.agencies_mentioned));
                metrics.insert("amount_disclosed".into(), json!(wl.amount_disclosed));
                metrics.insert("amount_inr".into(), json!(wl.amount_inr));
                metrics.insert("legitimate_cofunding_excluded".into(), json!(false));

                if wl.amount_disclosed
                    && SHA256_RE.is_match(&sha256_str)
                    && SECTION_NUMBER_RE.is_match(&wl.reference_section)
                {
                    let ident = format!(
                        "{}\n{}\n{}\n{:.2}",
                        sha256_str, wl.reference_section, wl.signal_category, wl.amount_inr
                    );
                    metrics.insert(
                        "exposure_reference_key".into(),
                        Value::String(compute_sha256(ident.as_bytes())),
                    );
                    metrics.insert(
                        "exposure_reference_kind".into(),
                        Value::String(wl.reference_kind.into()),
                    );
                    metrics.insert(
                        "exposure_reference_section".into(),
                        Value::String(wl.reference_section),
                    );
                }

                let rule_triggered = if wl.signal_category == "duplicate_payment_or_billing" {
                    "OR1-DUPLICATE-BILLING"
                } else {
                    "OR1-DUAL-AGENCY-OVERLAP"
                };

                leads.push(AuditLead {
                    title,
                    summary,
                    methodology_code: ONE_ROAD_TWO_BILLS_METHODOLOGY.into(),
                    entity_name: entity,
                    jurisdiction: jurisdiction.clone(),
                    fiscal_year: format!("FY{report_year}"),
                    monetary_exposure_inr: wl.amount_inr,
                    severity: severity_for(wl.amount_inr, wl.signal_category),
                    rule_triggered: rule_triggered.into(),
                    anomaly_metrics: metrics,
                    citations,
                    benign_explanations: BENIGN_EXPLANATIONS
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    suggested_authority: if wl.actor.is_empty() {
                        "Comptroller and Auditor General of India / PAC".to_string()
                    } else {
                        wl.actor
                    },
                    source_url: Some(source_url.clone()),
                    artifact_sha256: bound_sha256.clone(),
                    source_locator: Some(format!("p.{} ({})", wl.page, wl.para_number)),
                    amount_type: Some("cag_report_monetary_figures".into()),
                    ..Default::default()
                });
            }
        }
    }

    leads.sort_by(|a, b| {
        b.monetary_exposure_inr
            .total_cmp(&a.monetary_exposure_inr)
            .then_with(|| a.title.cmp(&b.title))
    });

    let audited_inr = aggregate_exposure_inr(&leads);
    let summary = format!(
        "OR1 scanned {} window(s) in {report_no} ({report_year}): {} duplicate-billing/dual-claim lead(s), {cleared} cleared ({excluded_cofunding} legitimate co-funding excluded), {unevaluable} unevaluable.",
        windows.len(),
        leads.len()
    );
    let mut meta = Map::new();
    meta.insert("unevaluable_count".into(), json!(unevaluable));
    meta.insert(
        "amount_type".into(),
        Value::String("cag_report_monetary_figures".into()),
    );
    meta.insert(
        "excluded_legitimate_cofunding".into(),
        json!(excluded_cofunding),
    );
    if truncated_windows > 0 {
        meta.insert("truncated_windows".into(), json!(truncated_windows));
    }
    meta.insert("windows".into(), Value::Array(window_results));
    meta.insert("summary".into(), Value::String(summary));

    Ok(EngineOutput {
        leads,
        cleared_count: cleared,
        unevaluable_count: unevaluable,
        monetary_audited_inr: audited_inr,
        omitted_leads: 0,
        amount_type: "cag_report_monetary_figures".into(),
        engine_meta: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base_ctx(page: i64, line_end: i64) -> Context {
        serde_json::from_value(json!({
            "retrieval_url": "https://d1jmc0u14z2tmp.cloudfront.net/uploads/download_audit_report/2025/test.pdf",
            "expected_sha256": "a".repeat(64),
            "source_landing_page": "https://cag.gov.in/en/audit-report/details/999999",
            "jurisdiction": "Union of India",
            "one_road_two_bills": {
                "report": {
                    "cag_id": "999999",
                    "report_no": "Report No. 17 of 2025",
                    "year": "2025",
                    "title": "Performance Audit Report on Rural Works",
                    "sector": "Social Infrastructure"
                },
                "windows": [
                    {"key": "w1", "page": page, "block_index": 0, "line_start": 0, "line_end": line_end}
                ],
                "thresholds": {"min_amount_inr": 0}
            }
        }))
        .expect("ctx")
    }

    #[test]
    fn explicit_double_funding_overrides_cofunding_exclusion_r4_med_35() {
        for phrase in [
            "double funding of Rs. 4.20 crore for the same road work",
            "Rs. 4.20 crore was claimed from both agencies for the same road work",
            "the same rural road project was funded twice amounting to Rs. 4.20 crore",
            "Rs. 4.20 crore was sanctioned twice for the same road stretch",
            "duplicate billing of Rs. 4.20 crore for the same road work",
        ] {
            let rec: Record = serde_json::from_value(json!({
                "page": 10,
                "raw_text": format!(
                    "4.2 Road work overlap under co-funded scheme\nAlthough the scheme follows a 60:40 cost-sharing pattern, Audit observed {phrase}."
                )
            }))
            .expect("rec");
            let out = run_or1(&[rec], &base_ctx(10, 2)).expect("run_or1");
            assert_eq!(
                out.leads.len(),
                1,
                "explicit double funding MUST override co-funding exclusion for phrase: {phrase}"
            );
            assert!((out.leads[0].monetary_exposure_inr - 4.2e7).abs() < 1.0);
        }
    }

    #[test]
    fn legitimate_cofunding_without_duplicate_is_cleared() {
        let rec: Record = serde_json::from_value(json!({
            "page": 10,
            "raw_text": "3.1.2 Co-funded highway corridor\nThe highway project was jointly funded on a 60:40 cost-sharing ratio between two agencies with Rs. 12.00 crore central share."
        }))
        .expect("rec");
        let out = run_or1(&[rec], &base_ctx(10, 2)).expect("run_or1");
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 1);
        assert_eq!(out.engine_meta["excluded_legitimate_cofunding"], json!(1));
    }

    #[test]
    fn detects_canonical_duplicate_payment_with_amount() {
        let rec: Record = serde_json::from_value(json!({
            "page": 42,
            "raw_text": "6.3.1.2 Duplicate claim for rural electrification connections\nDespite getting the required grant under DDUGJY, grant of Rs. 7.53 crore from REC was also claimed under SAUBHAGYA, resulting in double payment to DISCOMs for the same work."
        }))
        .expect("rec");
        let out = run_or1(&[rec], &base_ctx(42, 2)).expect("run_or1");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].rule_triggered, "OR1-DUPLICATE-BILLING");
        assert!((out.leads[0].monetary_exposure_inr - 75_300_000.0).abs() < 1.0);
    }

    #[test]
    fn ei02_cofunding_override_selects_explicit_double_funding_sentence_not_benign_cofunding() {
        let rec: Record = serde_json::from_value(json!({
            "page": 12,
            "raw_text": "4.2 Co-funded highway stretch\nUnder the 60:40 cost-sharing pattern, two agencies executed the road project costing Rs. 50.00 crore.\nAudit observed that Rs. 4.20 crore was claimed from both agencies for the same road work."
        }))
        .expect("rec");
        let out = run_or1(&[rec], &base_ctx(12, 3)).expect("run_or1 ei02");
        assert_eq!(out.leads.len(), 1);
        assert!(
            (out.leads[0].monetary_exposure_inr - 42_000_000.0).abs() < 1.0,
            "must attribute Rs 4.20 Cr from explicit double-funding sentence, not Rs 50 Cr co-funding total"
        );
        assert!(out.leads[0].citations[0]
            .excerpt
            .as_deref()
            .unwrap_or("")
            .contains("4.20 crore"));
    }

    #[test]
    fn ei05_digest_verified_false_and_sha_mismatch_fail_closed() {
        let rec: Record = serde_json::from_value(json!({
            "page": 42,
            "raw_text": "6.3.1 Duplicate payment\nGrant of Rs. 7.53 crore was paid twice for the same work."
        }))
        .expect("rec");
        let mut ctx_false = base_ctx(42, 2);
        ctx_false.insert("digest_verified".into(), json!(false));
        let out_false = run_or1(std::slice::from_ref(&rec), &ctx_false).expect("or1 digest false");
        assert!(out_false.leads.is_empty());
        assert_eq!(out_false.unevaluable_count, 1);

        let mut ctx_mismatch = base_ctx(42, 2);
        ctx_mismatch.insert("observed_sha256".into(), json!("b".repeat(64)));
        let out_mm = run_or1(&[rec], &ctx_mismatch).expect("or1 sha mismatch");
        assert!(out_mm.leads.is_empty());
        assert_eq!(out_mm.unevaluable_count, 1);
        assert_eq!(
            out_mm.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );
    }

    #[test]
    fn ei11_clause_negation_and_unrecovered_recovery_phrases_handled_correctly() {
        // 1. Negated clause amount must NOT be attributed or poison affirmative clause amount
        let rec_neg: Record = serde_json::from_value(json!({
            "page": 15,
            "raw_text": "5.1 Road payments\nAlthough Rs. 10.00 crore was not paid twice for Phase I, Phase II road work was billed twice amounting to Rs. 4.20 crore."
        }))
        .expect("rec_neg");
        let out_neg = run_or1(&[rec_neg], &base_ctx(15, 2)).expect("or1 ei11 neg");
        assert_eq!(out_neg.leads.len(), 1);
        assert!((out_neg.leads[0].monetary_exposure_inr - 42_000_000.0).abs() < 1.0);

        // 2. "no recovery had been effected" / "yet to be recovered" must NOT zero exposure
        for phrase in [
            "double payment of Rs. 5.40 crore was made for road works and no recovery had been effected",
            "double payment of Rs. 5.40 crore was made for road works and Rs. 5.40 crore is yet to be recovered",
        ] {
            let rec_unrec: Record = serde_json::from_value(json!({
                "page": 16,
                "raw_text": format!("5.2 Unrecovered double payment\nAudit observed {phrase}.")
            }))
            .expect("rec_unrec");
            let out_unrec = run_or1(&[rec_unrec], &base_ctx(16, 2)).expect("or1 ei11 unrec");
            assert_eq!(out_unrec.leads.len(), 1);
            assert!(
                (out_unrec.leads[0].monetary_exposure_inr - 54_000_000.0).abs() < 1.0,
                "unrecovered finding must keep exposure for phrase: {phrase}"
            );
        }

        // 3. Actual recovery MUST still suppress exposure
        let rec_recov: Record = serde_json::from_value(json!({
            "page": 17,
            "raw_text": "5.3 Recovered double payment\nAudit observed double payment of Rs. 5.40 crore for road works, of which Rs. 2.00 crore was recovered."
        }))
        .expect("rec_recov");
        let out_recov = run_or1(&[rec_recov], &base_ctx(17, 2)).expect("or1 ei11 recov");
        assert_eq!(out_recov.leads.len(), 1);
        assert_eq!(out_recov.leads[0].monetary_exposure_inr, 0.0);
    }

    #[test]
    fn ei16_summary_vs_detail_dedup_across_different_wording_and_multi_para_amount() {
        let recs: Vec<Record> = vec![
            serde_json::from_value(json!({
                "page": 2,
                "raw_text": "Executive Summary\nDouble payment of Rs. 8.50 crore occurred in rural road construction.\n(Para 4.2.1)"
            }))
            .expect("summary"),
            serde_json::from_value(json!({
                "page": 20,
                "raw_text": "4.2.1 Duplicate Billing in Rural Roads\nAudit observed duplicate billing across road divisions.\n\nDivision X paid twice amounting to Rs. 8.50 crore for the same road work."
            }))
            .expect("detail"),
        ];
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://d1jmc0u14z2tmp.cloudfront.net/uploads/download_audit_report/2025/test.pdf",
            "expected_sha256": "a".repeat(64),
            "source_landing_page": "https://cag.gov.in/en/audit-report/details/999999",
            "jurisdiction": "Union of India",
            "one_road_two_bills": {
                "report": {
                    "cag_id": "999999",
                    "report_no": "Report No. 17 of 2025",
                    "year": "2025",
                    "title": "Performance Audit Report on Rural Works",
                    "sector": "Social Infrastructure"
                },
                "windows": [
                    {"key": "w-sum", "page": 2, "block_index": 0, "line_start": 1, "line_end": 3},
                    {"key": "w-det", "page": 20, "block_index": 0, "line_start": 0, "line_end": 4}
                ],
                "thresholds": {"min_amount_inr": 0}
            }
        }))
        .expect("ctx");
        let out = run_or1(&recs, &ctx).expect("or1 ei16");
        assert_eq!(out.leads.len(), 2);
        // Both leads have Rs 8.50 Cr (detail picked Para 2!) and summary deduplicates against detail
        assert!(
            (out.monetary_audited_inr - 85_000_000.0).abs() < 1.0,
            "summary + detail for Para 4.2.1 with different prose must deduplicate to 8.50 Cr, got {}",
            out.monetary_audited_inr
        );
    }

    #[test]
    fn ei27_reports_truncated_windows_and_accepts_text_fallback_key() {
        let rec: Record = serde_json::from_value(json!({
            "page": 5,
            "text": "2.1 Road work\nAudit observed double payment of Rs. 2.00 crore for the same road."
        }))
        .expect("rec");
        let windows: Vec<Value> = (0..22)
            .map(|i| json!({"key": format!("w{i}"), "page": 5, "block_index": i, "line_start": 0, "line_end": 2}))
            .collect();
        let mut ctx = base_ctx(5, 2);
        ctx.get_mut("one_road_two_bills")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("windows".into(), Value::Array(windows));
        let out = run_or1(&[rec], &ctx).expect("or1 ei27");
        assert_eq!(out.leads.len(), 20);
        assert_eq!(out.unevaluable_count, 2);
        assert_eq!(out.engine_meta.get("truncated_windows"), Some(&json!(2)));
    }

    #[test]
    fn audit13_null_alias_chains_preserve_page_text_and_urls() {
        let rec: Record = serde_json::from_value(json!({
            "page": 5,
            "raw_text": null,
            "text": "2.1 Road work\nAudit observed double payment of Rs. 2.00 crore for the same road."
        }))
        .expect("rec");
        let mut ctx = base_ctx(5, 2);
        ctx.insert("retrieval_url".into(), Value::Null);
        ctx.insert(
            "dataset_url".into(),
            json!("https://d1jmc0u14z2tmp.cloudfront.net/uploads/download_audit_report/2025/fallback.pdf"),
        );
        ctx.insert("source_landing_page".into(), Value::Null);
        ctx.insert(
            "source_url".into(),
            json!("https://cag.gov.in/en/audit-report/details/777777"),
        );
        let out = run_or1(&[rec], &ctx).expect("or1 null fallback");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].source_url.as_deref(),
            Some("https://d1jmc0u14z2tmp.cloudfront.net/uploads/download_audit_report/2025/fallback.pdf")
        );
        assert!(out.leads[0].artifact_sha256.is_some());
        assert_eq!(
            out.leads[0].citations[0].extra.get("source_landing_page"),
            Some(&json!("https://cag.gov.in/en/audit-report/details/777777"))
        );
    }

    #[test]
    fn audit45_followup_sentence_attributes_amount_without_repeating_signal_and_respects_table_guard(
    ) {
        // Two-sentence paragraph: sentence 1 states double payment without amount; sentence 2 gives amount via "This resulted in..."
        let rec: Record = serde_json::from_value(json!({
            "page": 14,
            "raw_text": "4.3 Rural road duplication\nAudit observed double payment to contractors for the same rural road stretch. This resulted in an avoidable loss of Rs. 4.20 crore."
        }))
        .expect("rec");
        let mut ctx = base_ctx(14, 2);
        ctx.get_mut("one_road_two_bills")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("thresholds".into(), json!({"min_amount_inr": 1_000_000.0}));
        let out = run_or1(&[rec], &ctx).expect("or1 followup");
        assert_eq!(
            out.leads.len(),
            1,
            "must attribute amount from follow-up sentence"
        );
        assert!((out.leads[0].monetary_exposure_inr - 42_000_000.0).abs() < 1.0);
        assert_eq!(out.leads[0].severity, Severity::High);
        assert!(
            !out.leads[0].anomaly_metrics["matched_signals"]
                .as_array()
                .unwrap()
                .is_empty(),
            "matched_signals must remain populated"
        );

        // Flattened audit table follow-up line must NOT bypass is_flattened_audit_table
        let table_rec: Record = serde_json::from_value(json!({
            "page": 15,
            "raw_text": "4.4 Narrative lead-in\nAudit observed double payment to contractors for road works.\nTable 1.1\nName of the Agency | Audit Observation\nThis resulted in double payment of Rs. 4.20 crore."
        }))
        .expect("table_rec");
        let out_table = run_or1(&[table_rec], &base_ctx(15, 5)).expect("or1 table guard");
        assert_eq!(out_table.leads.len(), 1);
        assert_eq!(
            out_table.leads[0].monetary_exposure_inr, 0.0,
            "flattened audit table sentence must not supply exposure amount"
        );
    }

    #[test]
    fn audit48_extract_amounts_inr_rejects_post_multiplication_overflow() {
        let huge = format!(
            "Audit observed double payment of Rs. {} crore for road works.",
            "9".repeat(305)
        );
        assert!(
            extract_amounts_inr(&huge).is_empty(),
            "post-multiplication infinity must be rejected"
        );
        let rec: Record = serde_json::from_value(json!({
            "page": 18,
            "raw_text": format!("5.1 Huge OCR glitch\n{huge}")
        }))
        .expect("rec");
        let out = run_or1(&[rec], &base_ctx(18, 2)).expect("or1 overflow");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].monetary_exposure_inr, 0.0);
        assert!(!out.leads[0].title.contains("inf"));
    }

    #[test]
    fn audit12_registry_neutrality_lint_survives_forbidden_external_fields() {
        let rec: Record = serde_json::from_value(json!({
            "page": 19,
            "raw_text": "6.1 Road contract\nAudit observed payment was billed for anti-corruption fraud monitoring works twice amounting to Rs. 3.00 crore."
        }))
        .expect("rec");
        let mut ctx = base_ctx(19, 2);
        let or1 = ctx
            .get_mut("one_road_two_bills")
            .and_then(Value::as_object_mut)
            .unwrap();
        or1.get_mut("report")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("cag_id".into(), json!("fraud-cag-999"));
        or1.insert(
            "windows".into(),
            json!([{"key": "theft-window-1", "page": 19, "block_index": 0, "line_start": 0, "line_end": 2}]),
        );
        let res = crate::registry::run_engine("OR1", &[rec], &ctx)
            .expect("OR1 via registry::run_engine must pass neutrality lint");
        assert_eq!(res.leads.len(), 1);
    }

    #[test]
    fn stack02_or1_digest_gate_linear_summary_ref_concat_pages_i128_exposure_and_statutory_preservation(
    ) {
        // 1. VB-L70: exempt statutory phrase is preserved verbatim by neutral_text.
        assert_eq!(
            neutral_text(
                "Inquiry under Prevention of Corruption Act, 1988 and Anti-Corruption Bureau"
            ),
            "Inquiry under Prevention of Corruption Act, 1988 and Anti-Corruption Bureau"
        );

        // 2. VB-H59 (AW-012) & VB-M108: single-doc secondary_digest_verified: false succeeds,
        //    duplicate page records concatenate instead of overwriting, and long summary sentence
        //    matches linearly without dynamic Regex::new.
        let long_prefix = "rural road construction contract ".repeat(120);
        let recs: Vec<Record> = vec![
            serde_json::from_value(json!({
                "page": 2,
                "raw_text": "Executive Summary"
            }))
            .expect("sum1"),
            serde_json::from_value(json!({
                "page": 2,
                "raw_text": format!("Double payment of Rs. 8.50 crore occurred in {long_prefix}works.\n(Para 4.2.1)")
            }))
            .expect("sum2"),
            serde_json::from_value(json!({
                "page": 20,
                "raw_text": "4.2.1 Duplicate Billing in Rural Roads\nAudit observed double payment of Rs. 8.50 crore for the same road work."
            }))
            .expect("det"),
        ];
        let mut ctx = base_ctx(2, 4);
        ctx.insert("digest_verified".into(), json!(true));
        ctx.insert("secondary_digest_verified".into(), json!(false));
        ctx.get_mut("one_road_two_bills")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert(
                "windows".into(),
                json!([
                    {"key": "w-sum", "page": 2, "block_index": 0, "line_start": 1, "line_end": 4},
                    {"key": "w-det", "page": 20, "block_index": 0, "line_start": 0, "line_end": 3}
                ]),
            );
        let out = run_or1(&recs, &ctx).expect("or1 aw012 + concat + linear summary_ref");
        assert_eq!(out.leads.len(), 2);
        assert!(
            (out.monetary_audited_inr - 85_000_000.0).abs() < 1.0,
            "linear summary_reference must deduplicate long summary vs detail to 8.50 Cr, got {}",
            out.monetary_audited_inr
        );

        // 3. VB-M108: aggregate_exposure_inr uses i128 cents without i64 saturation or Inf overflow.
        let mut l1 = AuditLead {
            monetary_exposure_inr: 1.0e18,
            ..Default::default()
        };
        l1.anomaly_metrics
            .insert("exposure_reference_key".into(), json!("a".repeat(64)));
        l1.anomaly_metrics
            .insert("exposure_reference_kind".into(), json!("detail"));
        let mut l2 = AuditLead {
            monetary_exposure_inr: 2.0e18,
            ..Default::default()
        };
        l2.anomaly_metrics
            .insert("exposure_reference_key".into(), json!("a".repeat(64)));
        l2.anomaly_metrics
            .insert("exposure_reference_kind".into(), json!("summary"));
        let l_overflow = AuditLead {
            monetary_exposure_inr: 1.0e307,
            ..Default::default()
        };
        let agg = aggregate_exposure_inr(&[l1, l2, l_overflow]);
        assert!(agg.is_finite());
        assert!((agg - 3.0e18).abs() < 1.0e10, "expected 3e18, got {agg}");
    }

    #[test]
    fn vb2_h27_h28_or1_scrubs_pii_before_window_slicing_and_neutralizes_after() {
        // Left-edge PII anchor (Bank A/c No.) and right-edge Aadhaar + split "Prevention of Corruption Act"
        let prefix = "Background audit note for highway project. ".repeat(6);
        let suffix =
            "Additional compliance details regarding public infrastructure expenditure. ".repeat(5);
        let page_text = format!(
            "2.1 Road Works Audit\n{prefix}Bank A/c No. 123456789012 paid twice via duplicate payment of Rs. 2.50 crore to contractor under Prevention of Corruption Act 1988, Aadhaar 2345 6789 0124 and stealth review. {suffix}"
        );
        let rec: Record = serde_json::from_value(json!({
            "page": 5,
            "raw_text": page_text
        }))
        .unwrap();
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://cag.gov.in/report.pdf",
            "expected_sha256": "a".repeat(64),
            "one_road_two_bills": {
                "report": {
                    "cag_id": "CAG-TEST",
                    "report_no": "Report No. 1 of 2024",
                    "year": "2024",
                    "title": "Performance Audit of Highway Works",
                    "sector": "Roads"
                },
                "windows": [{"key": "w1", "page": 5, "block_index": 0, "line_start": 0, "line_end": 5}]
            }
        }))
        .unwrap();
        let res = crate::registry::run_engine("OR1", &[rec], &ctx)
            .expect("OR1 must pass registry PII and neutrality lints");
        assert_eq!(res.leads.len(), 1);
        let exc = res.leads[0].citations[0].excerpt.as_deref().unwrap_or("");
        assert!(!exc.contains("123456789012"), "bank account leaked: {exc}");
        assert!(!exc.contains("2345 6789"), "Aadhaar prefix leaked: {exc}");
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(exc).is_empty());
    }
}
