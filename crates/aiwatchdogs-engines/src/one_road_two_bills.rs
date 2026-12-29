//! OR1: One Road, Two Bills — duplicate billing & dual-agency claim detection on Union CAG audit reports.
//!
//! Evaluates non-overlapping paragraph/section windows of pinned CAG Union audit reports,
//! explicitly checking double-funding / claimed-from-both overrides BEFORE legitimate
//! co-funding exclusion (R4-MED-35), excluding negated signals, flattened audit tables,
//! and taxpayer-only E-Way Bill observations.

use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

use aiwatchdogs_core::models::{clamp_nonneg_finite, AuditLead, Citation, Severity};
use aiwatchdogs_core::numbers::parse_decimal;
use aiwatchdogs_core::road_exposure::{amount_to_paise, RoadExposure};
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
const RUPEE_AMOUNT: &str = r"(?:₹|\b(?:INR|Rs\.?))\s*([0-9](?:[0-9,]*[0-9])?(?:\.[0-9]+)?)(?:\s*(crs?\.(?:[0-9]{1,3}\b|[⁰¹²³⁴⁵⁶⁷⁸⁹]{1,3})?|(?:crores?|crs?|lakhs?|lacs?|thousands?|millions?|billions?)(?:[0-9]{1,3}\b|\b(?:[⁰¹²³⁴⁵⁶⁷⁸⁹]{1,3})?)))?";
static RUPEE_AMOUNT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("(?i){RUPEE_AMOUNT}")).expect("valid"));
static AMOUNT_SPACE_OR_UNIT_SUFFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:[%0-9]|per\s*cent\b|(?:crore|lakh|thousand|million|billion|trillion|hundred)\w*|lacs?\b|lacs\w*|lac[0-9]\w*)").expect("valid")
});
static AMOUNT_RANGE_SEP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*(to\b|[-–—])\s*").expect("valid"));
static CURRENCY_RANGE_HEAD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:₹|(?:rs\.?|inr)\b)\s*[0-9]").expect("valid"));
static FISCAL_YEAR_HEAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:19|20)[0-9]{2}\s*[-–—/]\s*(?:(?:19|20)?[0-9]{2})\b").expect("valid")
});
static NUMBER_HEAD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9](?:[0-9,]*[0-9])?(?:\.[0-9]+)?").expect("valid"));
static SCALE_WORD_HEAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:crores?|crs?\.?|lakhs?|lacs?|thousands?|millions?|billions?)\b")
        .expect("valid")
});
static COUNT_NOUN_HEAD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s+[a-z][a-z-]*\b").expect("valid"));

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
    Regex::new(&format!(
        r"(?i)\b(?:double\s+payments?|duplicate\s+payments?|paid\s+twice|billed\s+twice|(?:paid|billed|reimbursed|claimed|drawn)\s+(?:(?:[^\n.;,]{{1,45}}\s+)?{RUPEE_AMOUNT}(?:\s+[^\n.;,]{{1,60}})?\s+|[^\n.;,]{{1,60}}\s+)twice|double\s+billing|duplicate\s+billing|duplicate\s+bills?|double\s+bills?|double\s+booking|booked\s+twice|twice\s+for\s+the\s+same|two\s+bills|two\s+vouchers|two\s+receipts|duplicate\s+vouchers?|double\s+vouchers?|duplicate\s+invoices?|same\s+invoice|same\s+bill|same\s+voucher|reimbursed\s+twice|claimed\s+twice|drawn\s+twice|double\s+drawal|duplicate\s+claims?|double\s+claims?|double\s+reimbursement|double\s+disbursement|paid\s+again|re[\s-]?billed|already\s+paid\b[^\n.]{{0,60}}\bagain)\b",
    ))
    .expect("valid")
});

static TWICE_FREQ_SUFFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:\s+(?:(?:a|per|every|each)\s+(?:year|month|week|day|quarter)|annually|monthly|weekly|daily|quarterly)\b|-)").expect("valid")
});

static NEGATED_SIGNAL_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(?:did|does|do|could|would|should)\s+not\s+(?:find|notice|observe|detect|reveal|indicate|report|show|come\s+across|make|pay|bill|reimburse|claim|draw|book)\b(?:\s+(?:any|such|cases?\s+of|instances?\s+of|evidence\s+of|a|an|the|further|apparent|alleged|duplicate|double|excess|avoidable|irregular|infructuous|wasteful|undue|additional|extra|inadmissible|billing|payment|payments|or|nor)){0,6}|(?:was|were|is|are|had\s+been|has\s+been|have\s+been|had|has|have)\s+not\b(?:\s+(?:been|any|such|made|found|noticed|observed|detected|reported|the|a|an|avoidable|excess|irregular|duplicate|double)){0,4}|(?:no|neither|never|without)\b(?:\s+(?:any|such|further|apparent|alleged|cases?\s+of|instances?\s+of|evidence\s+of|duplicate|double|excess|avoidable|irregular|infructuous|wasteful|undue|additional|extra|inadmissible|billing|payment|payments|or|nor)){0,6}|not\b(?:\s+(?:been|any|such|the|a|an|made|found|noticed|observed|detected|reported|avoidable|excess|irregular|duplicate|double)){0,4})\s*$",
    )
    .expect("valid")
});

static PREVENTIVE_OR_CONDITIONAL_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:preventing|prevention\s+of|avoidance\s+of|avoiding|to\s+(?:detect|identify|rule\s+out)|(?:may|might|could|would|should|must)\s+(?:be|have\s+been))\s+(?:(?:a|any|further|possible)\s+)*$").expect("valid")
});
static REJECTED_PAYMENT_SUFFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    let prep_phrase =
        r"(?:to|for|from|under|in|on|by)\s+(?:[A-Za-z0-9.&-]+\s+){0,4}[A-Za-z0-9.&-]+";
    Regex::new(&format!(
        r"(?i)^(?P<lead>(?:\s+of\s+{RUPEE_AMOUNT}|\s+{prep_phrase}){{0,2}}\s+)(?P<neg>(?:(?:(?:was|were|is|are|did|does|do|could|has|have|had)\s+not|never)\s+(?:(?:be|been)\s+)?(?:found|observed|established|confirmed|substantiated|made|admitted|approved|paid|disbursed|released|sanctioned|proved|occur|take\s+place|arise)|(?:was|were|is|are)\s+ruled\s+out))\b"
    ))
    .expect("valid")
});

static NEGATED_PAYMENT_VERB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(?:was|were|is|are|had\s+been|has\s+been|have\s+been|did|does|do)\s+not|never)\s+(?:been\s+)?(?:paid|pay|billed|bill|reimbursed|reimburse|claimed|claim|drawn|draw|booked|book|funded|fund|sanctioned|sanction)\b|\bno\s+(?:invoice|bill|voucher|work|works|contractor|claim|amount|payment)\s+(?:was|were|had\s+been|has\s+been)\s+(?:paid|billed|reimbursed|claimed|drawn|booked|funded|sanctioned)\b",
    )
    .expect("valid")
});
static SUBORDINATE_NEG_INTRO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:that|which|who|whom)\s+(?:(?:was|were|is|are|had|has|have)\s+(?:been\s+)?)?(?:(?:actually|initially|originally|formally|duly|properly|earlier|previously|subsequently|separately|independently)\s+)?|\b(?:(?:for|in|on|under|to|by|from|of|with)\s+which|whose|where|when|because|since|although|though|even\s+though|unless|until)\s+(?:[a-z0-9.&/-]+\s+){0,5})$",
    )
    .expect("valid")
});
static OBJECT_REL_ACTIVE_NEG_INTRO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:that|which|whom)\s+(?:[a-z0-9.&/-]+\s+){1,5}$").expect("valid")
});
static ACTIVE_NEG_AUX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:did|does|do)\s+not\b").expect("valid"));
static REL_PRONOUN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:that|which|who|whom|whose)\b").expect("valid"));
static REPORTING_VERB_END_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:observed|found|noticed|noted|reported|stated|confirmed|verified|revealed|showed|indicated|established|concluded|held|replied|informed|clarified|explained|contended|submitted|maintained|ensured|pointed\s+out)\s*$").expect("valid")
});
static FINITE_VERB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:was|were|is|are|had|has|have|did|does|do|paid|billed|reimbursed|claimed|drawn|booked|funded|sanctioned|made)\b").expect("valid")
});

static EXPLICIT_DOUBLE_FUNDING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:double\s+funding|duplicate\s+funding|(?:claimed|billed|paid|drawn|reimbursed|funded|sanctioned)\s+(?:from|under|by)\s+both|funded\s+twice|sanctioned\s+twice)\b",
    )
    .expect("valid")
});

static INHERENT_DUAL_OVERLAP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(?:claimed|billed|paid|funded|sanctioned|disbursed|drawn|reimbursed)\s+(?:from|under|by|to)\s+another\s+(?:(?:funding|implementing|executing|nodal|central|state|government)\s+)?(?:agency|department|ministry|scheme)|overlapping\s+(?:works?|funding|claims?|sanctions?|schemes?|grants?)|duplicate\s+works?|already\s+(?:executed|constructed|completed)\b[^\n.]{0,60}\b(?:again|another|same)|double\s+funding|duplicate\s+funding|(?:claimed|billed|paid|drawn|reimbursed|funded|sanctioned)\s+(?:from|under|by)\s+both|funded\s+twice|sanctioned\s+twice)\b",
    )
    .expect("valid")
});

static DUAL_AGENCY_OVERLAP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(?:two|both)\s+(?:(?:funding|implementing|executing|nodal|central|state|government)\s+)?(?:agencies|departments|ministries|schemes)|(?:claimed|billed|paid|funded|sanctioned|disbursed|drawn|reimbursed)\s+(?:from|under|by|to)\s+another\s+(?:(?:funding|implementing|executing|nodal|central|state|government)\s+)?(?:agency|department|ministry|scheme)|overlapping\s+(?:works?|funding|claims?|sanctions?|schemes?|grants?)|duplicate\s+works?|already\s+(?:executed|constructed|completed)\b[^\n.]{0,60}\b(?:again|another|same)|double\s+funding|duplicate\s+funding|(?:claimed|billed|paid|drawn|reimbursed|funded|sanctioned)\s+(?:from|under|by)\s+both|funded\s+twice|sanctioned\s+twice)\b",
    )
    .expect("valid")
});

static TAX_EWB_ONLY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:ewb|ewbs|e[\s-]*way\s+bills?)\b").expect("valid"));
static GOV_DISBURSEMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:disburs(?:e|ed|ement)|reimburs(?:e|ed|ement)|drawback|grant|subsidy|subsidies|refund|contractor|work|works|bill\s+paid|paid\s+twice|double\s+payment)\b")
        .expect("valid")
});
static IRREGULARITY_INDICATOR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:irregular(?:ly|ity|ities)?|excess\s+(?:payment|subsidy|refund|expenditure|claim|grant|disbursement|drawal)|overpayment|avoidable|infructuous|unfruitful|wasteful|undue\s+benefit|loss\s+to|recoverable|overlapping\s+(?:works?|funding|claims?|sanctions?|schemes?|grants?)|lack\s+of\s+reconciliation|without\s+verifying|inadmissible|duplicate\s+(?:works?|claims?|sanctions?|refunds?|subsidies?))\b")
        .expect("valid")
});
// Distinguish a project or payment from a reference to the participants alone.
static SPENDING_SUBJECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:works?|projects?|roads?|bridges?|highways?|buildings?|railways?|construction|constructed|executed|contracts?|vouchers?|bills?|invoices?|receipts?|claims?|grants?|subsid(?:y|ies)|refunds?|rebates?|drawbacks?|assistance|allocations?|outlay|funds?|funding|benefits?|allowances?|pensions?|scholarships?|procurement|reimbursements?|disbursements?|disbursed|payments?|overpayments?|expenditure|paid|funded|sanctioned|claimed|billed)\b").expect("valid")
});
static PROJECT_SPENDING_CONTEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:work|works|project|projects|road|roads|bridge|highway|building|railways?|construction|contract|contractor|voucher|vouchers|bill|bills|invoice|invoices|receipt|receipts|claim|claims|grant|grants|subsid(?:y|ies)|refunds?|rebates?|drawbacks?|funds?|funding|assistance|benefits?|procurement|scheme|schemes|reimbursement|disbursement|disbursed|payment|payments|expenditure|agency|agencies|division|ministry|department|authority|board|corporation|cpse|psu)\b")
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
    let pat = format!(
        r"(?i)\b(?:paid|billed|reimbursed|(?:duplicate|double)\s+payments?|payments?(?:\s+of\s+{RUPEE_AMOUNT})?\s+(?:was|were|had been|has been|have been)\s+made)(?:\s+(?:twice|again))?(?:\s+to\s+[^.!?;]{{1,80}}?)?\s+by\s+"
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
    Regex::new(
        r"(?ix)\b(?:
        premature\s+payments?|without\s+(?:ensuring\s+)?(?:the\s+)?completion\s+of\s+work|
        (?:before|prior\s+to)\s+(?:the\s+)?completion\s+of\s+work|
        (?:and|plus|along\s+with)\s+(?:irregular|inadmissible|unadjusted|excess)\s+advances?
    )\b",
    )
    .expect("valid")
});
// A contract value describes the scope of a review, even when a duplicate
// payment is reported in the same clause. Bind branches 1–2 to an explicit
// amount so phrases like "double payment of Rs. 2.50 crore beyond the contract
// value" are not over-blocked.
static PROJECT_VALUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?ix)(?:
        \b(?:project|scheme|contract|road|bridge|works?|tender)\s+
            (?:cost(?:ing)?|worth|value|budget|outlay|estimated\s+(?:at|to\s+cost))
            (?:\s+(?:of|at|was|were|is|are|amounted\s+to|estimated\s+at|stood\s+at))?[\s:]+{RUPEE_AMOUNT}|
        \b(?:cost|value|budget|outlay)\s+of\s+(?:the\s+)?(?:project|contract|scheme|road|bridge|works?|tender)
            (?:\s+(?:of|at|was|were|is|are|amounted\s+to|estimated\s+at|stood\s+at))?[\s:]+{RUPEE_AMOUNT}|
        {RUPEE_AMOUNT}\s+(?:(?:road|bridge|construction|highway|railway)\s+){{0,3}}(?:project|contract|scheme)\b
    )")).expect("valid")
});
static FOLLOWUP_EXPOSURE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?ix)\b(?:
        (?:amounted\s+to|accounted\s+for)|
        (?:loss(?:\s+to\s+(?:the\s+)?(?:public\s+)?(?:exchequer|government|state|railways?))?|
           overpayment|excess\s+payment|
           (?:avoidable|irregular|infructuous|unfruitful|wasteful|extra|inadmissible|duplicate|double)\s+(?:expenditure|payments?|loss)|
           undue\s+benefit)
            \s+(?:of|was|were|amounted\s+to|amounting\s+to)
    )\s+{RUPEE_AMOUNT}"
    ))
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
    Regex::new(&format!(
        r"(?i)^the\s+overpayment\s+(?:was|amounted\s+to)\s+{RUPEE_AMOUNT}\s*[.!?]?$"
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

fn has_unresolved_amount_suffix(suffix: &str, has_unit: bool) -> bool {
    if suffix.starts_with(|c: char| c.is_alphanumeric() || c == '_')
        || (suffix.starts_with(['.', ','])
            && suffix
                .trim_start_matches(['.', ','])
                .trim_start()
                .starts_with(|c: char| c.is_ascii_digit()))
        || AMOUNT_SPACE_OR_UNIT_SUFFIX_RE.is_match(suffix)
    {
        return true;
    }
    if let Some(sep_caps) = AMOUNT_RANGE_SEP_RE.captures(suffix) {
        let sep_full = sep_caps.get(0).map_or(0, |m| m.end());
        let sep = sep_caps.get(1).map_or("", |m| m.as_str());
        let after_sep = &suffix[sep_full..];
        if CURRENCY_RANGE_HEAD_RE.is_match(after_sep) {
            return true;
        }
        if let Some(num_m) = NUMBER_HEAD_RE.find(after_sep) {
            if FISCAL_YEAR_HEAD_RE.is_match(after_sep) {
                return false;
            }
            let after_num = &after_sep[num_m.end()..];
            if SCALE_WORD_HEAD_RE.is_match(after_num) {
                return true;
            }
            if has_unit {
                return false;
            }
            if sep.eq_ignore_ascii_case("to")
                && !num_m.as_str().contains([',', '.'])
                && COUNT_NOUN_HEAD_RE.is_match(after_num)
            {
                return false;
            }
            return true;
        }
    }
    false
}

fn has_non_project_value_amount(text: &str) -> bool {
    let pv_spans: Vec<(usize, usize)> = PROJECT_VALUE_RE
        .find_iter(text)
        .map(|m| (m.start(), m.end()))
        .collect();
    RUPEE_AMOUNT_RE.find_iter(text).any(|m| {
        !pv_spans
            .iter()
            .any(|&(ps, pe)| m.start() >= ps && m.end() <= pe)
    })
}

// None means a currency figure was present but ambiguous. A second readable
// amount in the same claim must not be treated as the only amount in that case.
fn extract_amounts_inr(text: &str) -> Option<Vec<f64>> {
    let mut amounts = Vec::new();
    for caps in RUPEE_AMOUNT_RE.captures_iter(text) {
        let full = caps.get(0)?;
        let before = &text[..full.start()];
        let suffix = &text[full.end()..];
        let unit = caps.get(2).map(|m| m.as_str().to_ascii_lowercase());
        let is_negative_prefix =
            before.ends_with(['-', '−']) && !before.ends_with(":-") && !before.ends_with(":−");
        if is_negative_prefix || has_unresolved_amount_suffix(suffix, unit.is_some()) {
            return None;
        }
        let number = caps.get(1)?.as_str();
        let mult = match unit.as_deref() {
            Some(u) if u.starts_with("cr") => INR_CRORE,
            Some(u) if u.starts_with("la") => INR_LAKH,
            Some(u) if u.starts_with("thousand") => INR_THOUSAND,
            Some(u) if u.starts_with("million") => 1_000_000.0,
            Some(u) if u.starts_with("billion") => 1_000_000_000.0,
            None => {
                if number
                    .split_once('.')
                    .is_some_and(|(_, frac)| frac.len() > 2)
                {
                    return None;
                }
                1.0
            }
            _ => return None,
        };
        let paise = amount_to_paise(parse_decimal(number)? * mult)?;
        if paise <= 0 {
            return None;
        }
        amounts.push(paise as f64 / 100.0);
    }
    Some(amounts)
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
        // Keep broken OCR grouping such as "2, 50 crore" in one clause so
        // the parser cannot treat the first digits as a complete rupee figure,
        // without blocking legitimate conjunction splits such as ", and 3 contractors".
        if caps.name("conjunction").is_none()
            && marker.as_str().starts_with(',')
            && right.starts_with(|c: char| c.is_ascii_digit())
            && sentence[..marker.start()].ends_with(|c: char| c.is_ascii_digit())
        {
            continue;
        }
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

fn asserted_in_clause(clause: &str, start: usize, end: usize) -> bool {
    if NEGATED_SIGNAL_PREFIX_RE.is_match(&clause[..start])
        || PREVENTIVE_OR_CONDITIONAL_PREFIX_RE.is_match(&clause[..start])
    {
        return false;
    }
    let rejected_suffix = REJECTED_PAYMENT_SUFFIX_RE
        .captures(&clause[end..])
        .is_some_and(|caps| {
            let lead = caps.name("lead").map_or("", |m| m.as_str());
            let neg = caps.name("neg").map_or("", |m| m.as_str());
            let is_subordinate = SUBORDINATE_NEG_INTRO_RE.is_match(lead)
                || (ACTIVE_NEG_AUX_RE.is_match(neg)
                    && OBJECT_REL_ACTIVE_NEG_INTRO_RE
                        .find(lead)
                        .is_some_and(|m| !FINITE_VERB_RE.is_match(m.as_str())));
            !is_subordinate
        });
    !rejected_suffix
}

fn negated_by_payment_verb_in_clause(clause: &str, sig_start: usize, sig_end: usize) -> bool {
    for neg in NEGATED_PAYMENT_VERB_RE.find_iter(clause) {
        if neg.start() < sig_end && neg.end() > sig_start {
            return true;
        }
        if neg.start() >= sig_end {
            let between = &clause[sig_end..neg.start()];
            let is_subordinate = SUBORDINATE_NEG_INTRO_RE.is_match(between)
                || (ACTIVE_NEG_AUX_RE.is_match(neg.as_str())
                    && OBJECT_REL_ACTIVE_NEG_INTRO_RE
                        .find(between)
                        .is_some_and(|m| !FINITE_VERB_RE.is_match(m.as_str())));
            if !is_subordinate {
                return true;
            }
        } else {
            let before_neg = &clause[..neg.start()];
            let between = &clause[neg.end()..sig_start];
            let in_subject_rel_clause =
                REL_PRONOUN_RE
                    .find_iter(before_neg)
                    .last()
                    .is_some_and(|m| {
                        let after_rel = before_neg[m.end()..].trim();
                        let short_rel_tail = after_rel.split_whitespace().count() <= 3
                            && !FINITE_VERB_RE.is_match(after_rel);
                        let preceded_by_reporting =
                            REPORTING_VERB_END_RE.is_match(&before_neg[..m.start()]);
                        short_rel_tail && !preceded_by_reporting
                    })
                    && FINITE_VERB_RE.is_match(between);
            if !in_subject_rel_clause {
                return true;
            }
        }
    }
    false
}

fn affirmative_signal_matches_in_clause(clause: &str, kind: SignalKind) -> Vec<(usize, usize)> {
    let matches: Vec<(usize, usize)> = find_signal_matches(clause, kind)
        .into_iter()
        .filter(|&(start, end)| {
            asserted_in_clause(clause, start, end)
                && !negated_by_payment_verb_in_clause(clause, start, end)
        })
        .collect();
    if matches.is_empty() {
        return matches;
    }
    // Two departments can legitimately coordinate. Inherent overlap phrases
    // ("already constructed ... sanctioned again", "claimed from another agency",
    // "overlapping works") assert duplication directly; generic participant pairs
    // ("two agencies", "both departments") require an affirmative irregularity in
    // the same claim alongside a spending subject.
    if matches!(kind, SignalKind::DualAgencyOverlap) {
        if !SPENDING_SUBJECT_RE.is_match(clause) {
            return Vec::new();
        }
        let has_inherent = matches
            .iter()
            .any(|&(s, e)| INHERENT_DUAL_OVERLAP_RE.is_match(&clause[s..e]));
        let has_irregularity = IRREGULARITY_INDICATOR_RE.find_iter(clause).any(|m| {
            asserted_in_clause(clause, m.start(), m.end())
                && !negated_by_payment_verb_in_clause(clause, m.start(), m.end())
        });
        if !has_inherent && !has_irregularity {
            return Vec::new();
        }
    }
    matches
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
            if PROJECT_VALUE_RE.is_match(clause) {
                return None;
            }
            for amt in extract_amounts_inr(clause)? {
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
    // A connective like "thus" is not by itself an attribution of money.
    if PROJECT_VALUE_RE.is_match(sentence) {
        return None;
    }
    let mut unique_amounts: Vec<f64> = Vec::new();
    let mut saw_affirmative_followup = false;
    for (_, clause) in payment_clauses(sentence) {
        let has_followup = FOLLOWUP_EXPOSURE_RE.find_iter(clause).any(|m| {
            asserted_in_clause(clause, m.start(), m.end())
                && !negated_by_payment_verb_in_clause(clause, m.start(), m.end())
        });
        if !has_followup {
            continue;
        }
        saw_affirmative_followup = true;
        for amt in extract_amounts_inr(clause)? {
            if !unique_amounts.iter().any(|&x| (x - amt).abs() < 1e-6) {
                unique_amounts.push(amt);
            }
        }
    }
    (saw_affirmative_followup && unique_amounts.len() == 1).then(|| unique_amounts[0])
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

fn aggregate_exposure_inr(leads: &[AuditLead]) -> f64 {
    let mut exposure = RoadExposure::default();
    for lead in leads {
        exposure.record(lead.monetary_exposure_inr, Some(&lead.anomaly_metrics));
    }
    exposure.total_inr()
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

// Inputs arriving directly through protocol-exec can bypass the project schema.
// Only complete spans reserve a key and a range on the page.
#[derive(Default)]
struct ReadWindows {
    keys: HashSet<String>,
    lines: BTreeMap<i64, Vec<std::ops::Range<usize>>>,
}

fn evaluate_window(
    pages: &BTreeMap<i64, String>,
    win: &Value,
    min_amount_inr: f64,
    read: &mut ReadWindows,
) -> WindowOutcome {
    let key = win
        .get("key")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    if key.is_empty() {
        return WindowOutcome::Unevaluable {
            key,
            reason: "invalid window or missing key".into(),
        };
    }
    let page_opt = parse_strict_i64(win.get("page"));
    let line_start_opt =
        parse_strict_i64(win.get("line_start")).and_then(|v| usize::try_from(v).ok());
    let line_end_opt = parse_strict_i64(win.get("line_end")).and_then(|v| usize::try_from(v).ok());
    let block_index = parse_strict_i64(win.get("block_index")).unwrap_or(0).max(0);

    let (Some(page), Some(line_start), Some(line_end)) = (page_opt, line_start_opt, line_end_opt)
    else {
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
    if line_start >= line_end || line_end > page_lines.len() {
        return WindowOutcome::Unevaluable {
            key,
            reason: format!("lines {line_start}..{line_end} are out of range on page {page}"),
        };
    }
    let core_lines = &page_lines[line_start..line_end];
    let core_text = core_lines.join("\n");
    if core_text.trim().is_empty() {
        return WindowOutcome::Unevaluable {
            key,
            reason: "no extracted text in the requested lines".into(),
        };
    }
    let spans = read.lines.entry(page).or_default();
    if spans
        .iter()
        .any(|r| r.start < line_end && line_start < r.end)
        || !read.keys.insert(key.clone())
    {
        return WindowOutcome::Unevaluable {
            key,
            reason: "duplicate key or overlapping window".into(),
        };
    }
    spans.push(line_start..line_end);
    if is_boilerplate_block(&core_text) {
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
        } else {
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
        && !has_non_project_value_amount(&observation.text)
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
    let raw_windows = spec
        .get("windows")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let truncated_windows = raw_windows.len().saturating_sub(MAX_WINDOWS_PER_TASK);
    let windows = &raw_windows[..raw_windows.len().min(MAX_WINDOWS_PER_TASK)];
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
        let uneval = raw_windows.len().max(1);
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
        let uneval = raw_windows.len().max(1);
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

    let mut read = ReadWindows::default();
    for win in windows {
        match evaluate_window(&pages, win, min_amount_inr, &mut read) {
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

    fn road_leads(sentence: &str) -> Vec<AuditLead> {
        let rec = serde_json::from_value(json!({
            "page": 42, "text": format!("6.3 Rural road works\n{sentence}")
        }))
        .unwrap();
        run_or1(&[rec], &base_ctx(42, 2)).unwrap().leads
    }

    #[test]
    fn duplicate_checks_ignore_rejected_preventive_and_recurring_payments() {
        for sentence in [
            "Duplicate payment was not found on the road project.",
            "Double billing of Rs. 8 lakh could not be established.",
            "Duplicate payments did not occur during the works.",
            "The contractor was paid twice every month under the agreed schedule.",
            "The department installed checks for preventing duplicate payments on works.",
            "The same contractor could be paid twice if the control failed.",
        ] {
            assert!(road_leads(sentence).is_empty(), "{sentence}");
        }
        for sentence in [
            "The duplicate payment of Rs. 5 lakh was not recovered.",
            "Audit found that the contractor was paid twice for the same bill.",
            "Duplicate payment was not found on Phase I. The contractor was billed twice for Phase II.",
        ] {
            assert_eq!(road_leads(sentence).len(), 1, "{sentence}");
        }
    }

    #[test]
    fn coordinating_agencies_require_an_affirmative_irregularity_in_the_same_claim() {
        for sentence in [
            "Audit observed that two agencies jointly inspected the road project.",
            "Two agencies inspected the road twice.",
            "Audit noted irregular attendance by two agencies at the meeting.",
            "Both departments reviewed the contract. Audit noticed excess payment in a different district.",
            "Audit observed no excess payment by the two agencies for the road works.",
            "Both departments supervised the double lane road works.",
        ] {
            assert!(road_leads(sentence).is_empty(), "{sentence}");
        }
        for sentence in [
            "Audit observed irregular expenditure by two agencies on the same road works.",
            "Audit observed excess payment under two schemes for the same road works.",
            "Audit observed overlapping works on the same road under both schemes.",
        ] {
            assert_eq!(road_leads(sentence).len(), 1, "{sentence}");
        }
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
    fn incomplete_or_blank_windows_are_never_cleared_or_billed() {
        for text in [
            "4.1 Rural roads\nAudit reviewed the construction works.",
            "4.1 Rural roads\nAudit found double payment of Rs. 5 crore on this work.",
            "4.1 Rural roads\n     \n   ",
        ] {
            let mut ctx = base_ctx(5, 3);
            ctx["one_road_two_bills"]["windows"][0]["line_start"] = json!(1);
            let rec = serde_json::from_value(json!({"page": 5, "text": text})).unwrap();
            let out = run_or1(&[rec], &ctx).unwrap();
            assert_eq!((out.cleared_count, out.unevaluable_count), (0, 1), "{text}");
            assert!(out.leads.is_empty());
            assert_eq!(out.monetary_audited_inr, 0.0);
        }
    }

    #[test]
    fn each_road_window_has_one_identity_and_one_disjoint_span() {
        let mut ctx = base_ctx(5, 2);
        ctx["one_road_two_bills"]["windows"] = json!([
            {"key":"a", "page":5, "line_start":0, "line_end":2},
            {"key":"b", "page":5, "line_start":1, "line_end":2},
            {"key":"a", "page":5, "line_start":2, "line_end":3},
            {"key":"c", "page":5, "line_start":2, "line_end":3},
            null
        ]);
        let rec = serde_json::from_value(json!({"page":5,
            "text":"4.1 Rural roads\nAudit observed double payment of Rs. 2.00 crore for the same road.\nConstruction was completed on time."
        })).unwrap();
        let out = run_or1(&[rec], &ctx).unwrap();
        assert_eq!(
            (out.leads.len(), out.cleared_count, out.unevaluable_count),
            (1, 1, 3)
        );
        assert_eq!(out.monetary_audited_inr, 20_000_000.0);
        assert_eq!(out.engine_meta["windows"].as_array().unwrap().len(), 5);
    }

    #[test]
    fn road_limits_count_every_entry_even_at_the_digest_gate() {
        let mut ctx = base_ctx(5, 2);
        let mut windows = vec![Value::Null; MAX_WINDOWS_PER_TASK];
        windows.push(ctx["one_road_two_bills"]["windows"][0].clone());
        ctx["one_road_two_bills"]["windows"] = json!(windows);
        let rec = serde_json::from_value(json!({"page":5,
            "text":"4.1 Rural roads\nAudit observed double payment of Rs. 2.00 crore for the same road."
        })).unwrap();
        for verified in [false, true] {
            ctx.insert("digest_verified".into(), json!(verified));
            let out = run_or1(std::slice::from_ref(&rec), &ctx).unwrap();
            assert!(out.leads.is_empty());
            assert_eq!(out.unevaluable_count, MAX_WINDOWS_PER_TASK + 1);
        }
    }

    #[test]
    fn ei27_reports_truncated_windows_and_accepts_text_fallback_key() {
        let rec: Record = serde_json::from_value(json!({
            "page": 5,
            "text": "2.1 Road work\nAudit observed double payment of Rs. 2.00 crore for the same road."
        }))
        .expect("rec");
        let records: Vec<Record> = (5..27)
            .map(|page| {
                let mut page_record = rec.clone();
                page_record.insert("page".into(), json!(page));
                page_record
            })
            .collect();
        let windows: Vec<Value> = (5..27)
            .map(|page| json!({"key": format!("w{page}"), "page": page, "block_index": 0, "line_start": 0, "line_end": 2}))
            .collect();
        let mut ctx = base_ctx(5, 2);
        ctx.get_mut("one_road_two_bills")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("windows".into(), Value::Array(windows));
        let out = run_or1(&records, &ctx).expect("or1 ei27");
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
    fn a_contract_value_or_other_budget_is_not_the_duplicate_amount() {
        for text in [
            "Audit observed double payment on a road project costing Rs. 80 crore.",
            "Audit observed duplicate billing on a contract worth Rs. 50 crore.",
            "Audit observed duplicate payment in the Rs. 40 crore road project.",
            "Audit noted double billing of road works. This resulted in a revised allocation of Rs. 15 crore.",
            "Audit noted double billing on the road. Thus the sanctioned project cost was Rs. 80 crore.",
            "Audit noticed double payment for road works. Consequently the department spent Rs. 6 lakh on a separate review.",
            "Audit noted duplicate payment and irregular advances totalling Rs. 9 crore.",
            "Audit noted duplicate payment of Rs. 5 lakh and Rs. 9 lakh. This amounted to Rs. 14 lakh.",
        ] {
            let leads = road_leads(text);
            assert_eq!(leads.len(), 1, "{text}");
            assert_eq!(leads[0].monetary_exposure_inr, 0.0, "{text}");
            assert_eq!(leads[0].anomaly_metrics["amount_disclosed"], false, "{text}");
        }
    }

    #[test]
    fn a_linked_duplicate_amount_can_be_distinguished_from_other_sentences() {
        for text in [
            "The road cost Rs. 50 crore. Audit found double payment of Rs. 4 lakh.",
            "Audit noted duplicate payment for road works. This amounted to Rs. 4 lakh.",
            "Audit noted duplicate payment for road works. Thus the excess payment was Rs. 4 lakh.",
            "Audit found a bill for Rs. 4 lakh was paid twice for the road works.",
            "Audit found that the department paid the contractor Rs. 4 lakh twice for the same work.",
            "The contractor was paid Rs. 4 lakh twice.",
            "The contractor billed ₹ 4 lakh twice.",
        ] {
            let leads = road_leads(text);
            assert_eq!(leads.len(), 1, "{text}");
            assert_eq!(leads[0].monetary_exposure_inr,400_000.0,"{text}");
            assert!(leads[0].citations[0].excerpt.as_deref().unwrap().contains("4 lakh"));
        }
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
    fn road_amounts_require_currency_and_valid_grouping() {
        for text in [
            "Rs. 1,2 crore",
            "INR 1,,000 lakh",
            "₹ 1,23,45.70 crore",
            "contractors 5 crore",
            "Rs. 4.20 percent",
            "₹ 4.30%",
            "Rs. 0.125",
            "₹ 12.30.40 lakh",
            "Rs 1.2 to 2.4 crore",
            "Rs. 1,23,456 lakhsworth",
            "INR 2 000 millionths",
        ] {
            assert!(
                extract_amounts_inr(text).is_none_or(|v| v.is_empty()),
                "{text}"
            );
        }
        for (text, expected) in [
            ("Rs. 1,23,456.50 was paid twice", 123_456.50),
            ("The same bill for ₹2,450/- was paid twice", 2450.0),
            ("duplicate billing of INR 120000.", 120_000.0),
            ("Rs 1,250.25 lakh", 125_025_000.0),
            ("₹ 1,00,000.125 crore", 1_000_001_250_000.0),
            ("Rs. 5.21 crore²", 52_100_000.0),
            ("Rs 2 million", 2_000_000.0),
        ] {
            assert_eq!(extract_amounts_inr(text), Some(vec![expected]), "{text}");
        }
    }

    #[test]
    fn malformed_or_competing_road_amounts_do_not_establish_exposure() {
        for text in [
            "Audit noted duplicate payment of Rs. 2,50 crore.",
            "Audit noted duplicate payment of Rs. 2, 50 crore.",
            "Audit noted duplicate payment of Rs. 5,00,000 and Rs. 2.50 crore.",
            "Audit noted duplicate payment of Rs. 7,,05 lakh and Rs. 2.50 crore.",
        ] {
            let rec =
                serde_json::from_value(json!({"page":42,"text":format!("6.3 Roads\n{text}")}))
                    .unwrap();
            let out = run_or1(&[rec], &base_ctx(42, 2)).unwrap();
            assert_eq!(out.leads.len(), 1);
            assert_eq!(out.monetary_audited_inr, 0.0, "{text}");
            assert_eq!(out.leads[0].anomaly_metrics["amount_disclosed"], false);
        }
    }

    #[test]
    fn unscaled_rupees_reach_the_road_threshold_and_citation() {
        let rec = serde_json::from_value(json!({
            "page":42,"text":"6.3 Roads\nAudit observed duplicate payment of ₹ 10,00,000 to the contractor."
        })).unwrap();
        let mut ctx = base_ctx(42, 2);
        ctx["one_road_two_bills"]["thresholds"]["min_amount_inr"] = json!(1_000_000);
        let out = run_or1(&[rec], &ctx).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.monetary_audited_inr, 1_000_000.0);
        assert!(out.leads[0].citations[0]
            .excerpt
            .as_deref()
            .unwrap()
            .contains("10,00,000"));
    }

    #[test]
    fn audit48_extract_amounts_inr_rejects_post_multiplication_overflow() {
        let huge = format!(
            "Audit observed double payment of Rs. {} crore for road works.",
            "9".repeat(305)
        );
        assert!(
            extract_amounts_inr(&huge).is_none(),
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
                    {"key": "w-sum", "page": 2, "block_index": 0, "line_start": 1, "line_end": 3},
                    {"key": "w-det", "page": 20, "block_index": 0, "line_start": 0, "line_end": 2}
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
                "windows": [{"key": "w1", "page": 5, "block_index": 0, "line_start": 0, "line_end": 2}]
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

    #[test]
    fn pr354_355_356_or1_audit_regressions() {
        // PR #355 CRITICAL: management/audit failure to detect/report a confirmed duplicate
        // payment must NOT be false-rejected, while real denials with prepositional phrases are rejected.
        for confirmed in [
            "The duplicate payment of Rs. 2.50 crore was not detected by the division.",
            "The duplicate payment of Rs. 2.50 crore was not reported to the Ministry.",
        ] {
            let leads = road_leads(confirmed);
            assert_eq!(leads.len(), 1, "{confirmed}");
            assert!((leads[0].monetary_exposure_inr - 25_000_000.0).abs() < 1.0);
        }
        for denied in [
            "The duplicate payment of Rs. 2.50 crore was not paid to the contractor.",
            "The duplicate claim of Rs. 2.50 crore was not admitted by the department.",
            "Duplicate payment to the contractor was not found.",
        ] {
            assert!(road_leads(denied).is_empty(), "{denied}");
        }

        // PR #355 HIGH: DualAgencyOverlap across 17 sectors (already constructed ... sanctioned again,
        // claimed from another agency, Indian Railways, subsidies, refunds, funding agencies).
        for overlap in [
            "The road was already constructed by PWD and sanctioned again by NHAI for Rs. 2.50 crore.",
            "Audit observed that Rs. 2.50 crore was claimed from another agency for the same subsidy.",
            "Audit observed irregular refund of Rs. 1.50 crore by two departments on Indian Railways.",
            "Audit observed excess subsidy of Rs. 3.00 crore disbursed by two funding agencies.",
        ] {
            let leads = road_leads(overlap);
            assert_eq!(leads.len(), 1, "{overlap}");
            assert!(leads[0].monetary_exposure_inr > 0.0, "{overlap}");
        }

        // PR #354 HIGH+MEDIUM: whitespace-separated dashes, colon-dash, "to RSRDC", "to 3 contractors",
        // "- 2024-25", ", and 3" clause split, and PAYMENT_BY_RE with unscaled RUPEE_AMOUNT.
        for (text, expected) in [
            (
                "Double payment - Rs. 2.50 crore for road works.",
                25_000_000.0,
            ),
            (
                "Double payment :- Rs. 2.50 crore for road works.",
                25_000_000.0,
            ),
            (
                "Double payment of Rs. 2.50 crore to RSRDC for road works.",
                25_000_000.0,
            ),
            (
                "Double payment of Rs. 2.50 crore to 3 contractors for road works.",
                25_000_000.0,
            ),
            (
                "Double payment of Rs. 2.50 crore - 2024-25 for road works.",
                25_000_000.0,
            ),
            (
                "Phase I had 2 works, and 3 contractors were billed twice for Rs. 5 lakh.",
                500_000.0,
            ),
        ] {
            let leads = road_leads(text);
            assert_eq!(leads.len(), 1, "{text}");
            assert!(
                (leads[0].monetary_exposure_inr - expected).abs() < 1.0,
                "{text}: got {}",
                leads[0].monetary_exposure_inr
            );
        }
        assert!(PAYMENT_BY_RE.is_match("payment of Rs. 10,00,000 was made by NHAI"));

        // PR #356 HIGH x2: "paid Rs. X to the contractor twice", bound PROJECT_VALUE_RE,
        // broadened FOLLOWUP_EXPOSURE_RE, negated follow-ups, and sentence 1 PROJECT_VALUE_RE
        // not blocking sentence 2 follow-up exposure.
        for (text, expected) in [
            ("Audit found that the division paid Rs. 4 lakh to the contractor twice.", 400_000.0),
            ("Audit observed double payment of Rs. 2.50 crore beyond the contract value.", 25_000_000.0),
            ("Audit observed duplicate payment on a road project costing Rs. 80 crore. This resulted in a loss to the exchequer of Rs. 4.20 crore.", 42_000_000.0),
            ("Audit observed double billing for road works. This resulted in avoidable expenditure of Rs. 3.10 crore.", 31_000_000.0),
            ("Audit observed double billing for road works. Consequently, irregular expenditure amounted to Rs. 2.75 crore.", 27_500_000.0),
        ] {
            let leads = road_leads(text);
            assert_eq!(leads.len(), 1, "{text}");
            assert!(
                (leads[0].monetary_exposure_inr - expected).abs() < 1.0,
                "{text}: got {}",
                leads[0].monetary_exposure_inr
            );
        }
        // Negated follow-up exposure must NOT attribute amount.
        for neg_fu in [
            "Audit noticed double billing on Phase I. Thus there was no excess payment of Rs. 4.20 crore.",
            "Audit noticed double billing on Phase I. Thus there was no duplicate payment of Rs. 4.20 crore.",
        ] {
            let leads = road_leads(neg_fu);
            assert_eq!(leads.len(), 1, "{neg_fu}");
            assert_eq!(leads[0].monetary_exposure_inr, 0.0, "{neg_fu}");
        }
    }

    #[test]
    fn eng06_rupee_amount_word_boundaries_allow_credited_and_lacking_words() {
        for (sentence, expected) in [
            (
                "Audit observed duplicate payment of Rs. 2,50,000 credited to the contractor.",
                250_000.0,
            ),
            (
                "Audit observed double payment of Rs. 2,50,000 credit to the contractor.",
                250_000.0,
            ),
            (
                "Audit observed double payment of Rs. 2,50,000 lacking supporting vouchers.",
                250_000.0,
            ),
            (
                "Audit observed duplicate payment of Rs. 2,50,000 crop compensation twice.",
                250_000.0,
            ),
            (
                "Audit observed double payment of Rs. 2,50,000 crane hire charges.",
                250_000.0,
            ),
            (
                "Audit observed double payment of Rs. 2.50 cr. to the contractor.",
                25_000_000.0,
            ),
            (
                "Audit observed double payment of Rs. 2.50 cr.2 to the contractor.",
                25_000_000.0,
            ),
            (
                "Audit observed double payment of Rs. 5.21 crore12 to the contractor.",
                52_100_000.0,
            ),
        ] {
            let leads = road_leads(sentence);
            assert_eq!(leads.len(), 1, "{sentence}");
            assert!(
                (leads[0].monetary_exposure_inr - expected).abs() < 1.0,
                "{sentence}: expected {expected}, got {}",
                leads[0].monetary_exposure_inr
            );
        }
        // Double unit or malformed footnote suffix must still fail closed (amount = 0 / None).
        assert!(extract_amounts_inr("Rs. 2.50 crore lacs").is_none());
        assert!(extract_amounts_inr("Rs. 2.50 crore12a").is_none());
        assert!(extract_amounts_inr("Rs. 2.50 cr.12a").is_none());
    }

    #[test]
    fn eng39_relative_clause_negation_does_not_suppress_confirmed_duplicate_payment() {
        for confirmed in [
            "Audit observed double payment of Rs. 4.20 crore for road works that were not sanctioned by the competent authority.",
            "Audit observed duplicate billing of Rs. 3.00 crore for bills which were never funded under the scheme.",
            "Audit observed double payment of Rs. 4.20 crore for road works whose estimates were not sanctioned.",
            "Audit observed double payment of Rs. 4.20 crore for road works that the authority did not sanction.",
            "The road works that were not sanctioned were billed twice for Rs. 4.20 crore.",
        ] {
            let leads = road_leads(confirmed);
            assert_eq!(leads.len(), 1, "{confirmed}");
            assert!(leads[0].monetary_exposure_inr > 0.0, "{confirmed}");
        }
        // True main-predicate negations must remain suppressed.
        for denied in [
            "The duplicate payment of Rs. 4.20 crore was not paid to the contractor.",
            "The duplicate claim that was submitted by the contractor was not paid.",
            "Audit observed that the contractor was not paid for the same bill.",
            "No invoice was paid twice for the road work.",
        ] {
            assert!(road_leads(denied).is_empty(), "{denied}");
        }
    }
}
