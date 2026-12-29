//! P10: Innocent But Locked Up — deterministic audit engine for post-acquittal detention overruns & contempt.
//!
//! Tracks the 4-stage custody chain across checksummed official court orders, prison/jail records,
//! police/ICJS records, NHRC/SHRC orders, NALSA/SLSA/UTRC reports, parliamentary records, ministry
//! advisories, and CAG reports:
//! - Stage 1: Acquittal / Discharge / Release Order
//! - Stage 2: Continued Prison Detention / Non-Release
//! - Stage 3: Contempt of Court / Habeas Corpus Contempt Action
//! - Stage 4: Subsequent Release & Remedial Outcome
//!
//! Hardened guarantees:
//! - Fails closed on `digest_verified == false`, `secondary_digest_verified == false`, or primary/
//!   secondary SHA-256 mismatch (context-level and record-level).
//! - Filters `secondary_records` by `archive_member` independently even when `primary_records` is
//!   not an archive, and handles `secondary_archive_member` explicitly.
//! - Contradiction guard prevents `overrun_mechanism == "timely_release_or_compliant"` from clearing
//!   whenever `overrun_days > 1`, `stage_2_continued_detention_verified`, or
//!   `stage_3_contempt_verified` is set.
//! - Enforces chronology consistency, NFKC + invisible Cf/Cc stripping, word-boundary evidence
//!   token matching, and BNS Sec 356 legal phrase neutralization.

use std::collections::HashSet;
use std::sync::LazyLock;

use aiwatchdogs_core::models::{clamp_nonneg_finite, AuditLead, Citation, Severity};
use aiwatchdogs_core::numbers::parse_decimal;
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

pub const INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG: &str = "innocent-but-locked-up";
pub const INNOCENT_BUT_LOCKED_UP_METHODOLOGY: &str = "P10";

pub const MIN_YEAR: i64 = 2021;
pub const MAX_YEAR: i64 = 2026;
pub const MIN_READABLE_DOC_CHARS: usize = 40;
pub const MIN_EVIDENCE_TOKENS: usize = 2;
pub const MAX_EVIDENCE_TOKENS: usize = 10;
pub const LONG_OVERRUN_DAYS: i64 = 7;
pub const SEVERE_OVERRUN_DAYS: i64 = 30;
pub const EXTREME_OVERRUN_DAYS: i64 = 90;
pub const MAX_OVERRUN_DAYS: i64 = 36_500;
pub const HIGH_COMPENSATION_INR: f64 = 100_000.0;
pub const MAJOR_COMPENSATION_INR: f64 = 500_000.0;
pub const MAX_COMPENSATION_INR: f64 = 1e13;

const VALID_PORTAL_CATEGORIES: &[&str] = &[
    "court_portal",
    "prison_portal",
    "police_portal",
    "nhrc_shrc",
    "nalsa_slsa",
    "parliament",
    "govt_ministry",
    "cag_audit",
];

const VALID_COURT_TIERS: &[&str] = &[
    "supreme_court",
    "high_court",
    "district_court",
    "statutory_body",
];

const VALID_OVERRUN_MECHANISMS: &[&str] = &[
    "post_acquittal_contempt_overrun",
    "bail_or_release_order_contempt",
    "warrant_or_faster_transmission_delay",
    "statutory_commission_detention_finding",
    "institutional_compliance_gap",
    "timely_release_or_compliant",
];

const VALID_ACQUITTAL_ORDER_TYPES: &[&str] = &[
    "acquittal",
    "discharge",
    "detention_quashed",
    "bail_release_order",
    "conviction_set_aside",
    "institutional_compliance_review",
];

const VALID_SECONDARY_ROLES: &[&str] = &[
    "",
    "contempt_order_document",
    "acquittal_order_document",
    "release_or_compliance_record",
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
    "archive_member",
    "jurisdiction",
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
    "archive_member",
    "jurisdiction",
    "sha256",
    "observed_sha256",
];

const BENIGN_EXPLANATIONS: &[&str] = &[
    "Continued custody after an acquittal or release order in one criminal case can lawfully occur when the prisoner is simultaneously remanded, convicted, or subject to a valid production warrant in another pending case.",
    "Physical release delays may reflect bona fide administrative verification of identity, surety bonds, certified-copy receipt, or court-to-prison registry transmission gaps prior to full FASTER electronic rollout.",
    "Clerical mismatches in statutory section numbers, party spellings, or warrant particulars in judicial release orders (parwanas) may cause prison superintendents to seek clarification from the issuing court before release.",
];

static ISO_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").expect("valid static regex"));
static CTRL_CHARS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f]+").expect("valid static regex"));
static MULTI_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("valid static regex"));
static DASH_VARIANTS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{2010}-\u{2015}\u{2212}]").expect("valid static regex"));
static QUOTE_SINGLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\u{2018}\u{2019}\u{201a}\u{201b}]").expect("valid static regex")
});
static QUOTE_DOUBLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\u{201c}\u{201d}\u{201e}\u{201f}]").expect("valid static regex")
});

static HELD_GUILTY_CONTEMPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:held|found)[\s_]+guilty[\s_]+of[\s_]+contempt").expect("valid static regex")
});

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

#[derive(Debug, Clone)]
struct StagePassageEvidence {
    stage: u8,
    claimed: bool,
    verified: bool,
    locator: Option<String>,
    excerpt: Option<String>,
    matched_cue: Option<String>,
}

static STAGE_1_PASSAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:acquit(?:ted|tal)|released?\s+forthwith|direct(?:ed|s|ing)?\s+(?:the\s+)?(?:prisoner|petitioner|appellant|accused|detenu|detenue|convict|applicant|he|she|him|her)\s+(?:to\s+)?be\s+released|enlarged?\s+on\s+bail|grant(?:ed|ing)?\s+(?:anticipatory\s+|interim\s+|regular\s+)?bail|bail\s+order|release\s+(?:order|warrant)|quash(?:ed|es)\s+(?:the\s+)?detention|detention\s+order(?:[^.\n]|\.\d|\b(?:no|nos|dt|dtd)\.){0,80}quashed|set\s+at\s+liberty|premature\s+release|completed\s+(?:the\s+)?(?:actual\s+)?(?:imprisonment|sentence)|sentence\s+completed|remission\s+(?:order|register|granted)|discharge(?:d)?\s+from\s+custody)\b",
    )
    .expect("valid STAGE_1_PASSAGE_RE")
});

static STAGE_1_PRAYER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:pray(?:s|ed|ing)?|prayer|seeks?|seeking|sought(?:\s+to)?|plead(?:s|ed|ing)?|urges?|urged|request(?:s|ed|ing)?|petitioner\s+(?:contends?|submits?|argues?|claims?|requests?)|learned\s+(?:senior\s+)?counsel(?:\s+for\s+the\s+petitioner)?\s+(?:contends?|contended|submits?|submitted|argues?|argued|urges?|urged|prays?|prayed)|(?:writ\s+)?petition\s+(?:is\s+|has\s+been\s+)?filed\s+(?:for|to|seeking|praying|challenging)|filed\s+(?:this|the)\s+(?:present\s+)?(?:writ\s+)?petition\s+(?:for|to|seeking|praying|challenging)|for\s+(?:issuance\s+of\s+(?:a\s+)?writs?|setting\s+aside\s*/\s*quashing|quashing)|by\s+quashing|to\s+quash)\b",
    )
    .expect("valid STAGE_1_PRAYER_RE")
});

static PLEADED_GUILT_PLEA_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bplead(?:s|ed|ing)?\s+(?:not\s+)?guilty\b")
        .expect("valid PLEADED_GUILT_PLEA_RE")
});

static STAGE_1_NEGATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:not\s+(?:amount\s+to\s+(?:an?\s+)?|mean\s+|liable\s+to\s+be\s+|deserve\s+to\s+be\s+|entitled\s+to\s+|been\s+|be\s+)?|does\s+not\s+mean|did\s+not|cannot\s+be|can\s+not\s+be|could\s+not\s+be|shall\s+not\s+be|will\s+not\s+be|would\s+not\s+be|refus(?:ed|es|ing)\s+to|declin(?:ed|es|ing)\s+to|dismiss(?:ed|es|ing)|reject(?:ed|s|ing)|deni(?:ed|es)|no\s+ground\s+to|whether\s+(?:a|the)\s+[^.;\n]{0,40}can\s+be)\b",
    )
    .expect("valid STAGE_1_NEGATION_RE")
});

static STAGE_1_INTERNAL_DISQUALIFIER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:not|cannot|can\s+not|never|no\s+ground|refus(?:ed|es)|declin(?:ed|es)|unable|whether|sought\s+to|seeks?\s+to|seeking\s+to|pray(?:s|ed|ing)?)\b")
        .expect("valid STAGE_1_INTERNAL_DISQUALIFIER_RE")
});

static STAGE_2_PASSAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:delayed?\s+(?:in\s+)?releas(?:e|ing)|delay\s+in\s+releas(?:e|ing)|continued\s+(?:detention|incarceration|custody|confinement)|remained\s+(?:in\s+|under\s+)?(?:illegal\s+|unlawful\s+)?(?:jail|prison|custody|confinement|detention)|illegal\s+(?:confinement|detention|custody)|unlawful\s+(?:detention|custody|confinement)|wrongful\s+(?:confinement|detention)|custody\s+overrun|over[\s-]*detention|not\s+released|failed\s+to\s+release|non[\s-]*release|detained\s+(?:beyond|despite|illegally|unlawfully|till|until)|held\s+beyond|kept\s+in\s+(?:jail|prison|custody)|(?:willful|wilful)\s+disobedience|gross\s+violation\s+of\s+(?:the\s+)?(?:court|supreme\s+court|high\s+court)?\s*order|violation\s+of\s+(?:the\s+)?(?:bail|release|court)\s+order|contempt\s+of\s+(?:the\s+)?order|in\s+custody\s+despite|overstay(?:ed)?\s+in\s+(?:jail|prison|custody))\b",
    )
    .expect("valid STAGE_2_PASSAGE_RE")
});

static STAGE_3_PASSAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:contempt(?:\s+of\s+court|\s+petition|\s+case|\s+proceeding|\s+notice|\s+action|\s+jurisdiction)?|contemnor|cocp|cont\.?\s*cas|article\s*215|art\.?\s*215|habeas\s+corpus|compensation|exemplary\s+costs|show[\s-]*cause\s+notice|judicial\s+inquiry|departmental\s+enquir(?:y|ies)|disciplinary\s+action)\b|\bccp\s*\(|\bcosts\s+of\s+(?:rs\.?|inr|₹)\s*[0-9])",
    )
    .expect("valid STAGE_3_PASSAGE_RE")
});

static STAGE_4_PASSAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)\b(?:actually\s+released|actual\s+release\s+(?:was\s+)?(?:confirmed|recorded)|has\s+been\s+released|was\s+(?:subsequently\s+|finally\s+|eventually\s+|duly\s+)?released|been\s+released|released\s+from\s+{RELEASE_LOCATION_CLAUSE}|released\s+on\s+(?:(?:(?:regular|interim|default|statutory|anticipatory|temporary|short[\s-]?term)\s+)?bail|\d{{1,2}}[./-]\d{{1,2}}[./-]\d{{2,4}}|\d{{4}}-\d{{2}}-\d{{2}})|released\s+(?:the\s+)?(?:petitioner|appellant|prisoner|detenu|detenue|accused|convict)|set\s+at\s+liberty|handed\s+over\s+to\s+(?:(?:his|her|the)\s+)?(?:parents|family(?:\s+members)?|relatives|legal\s+heirs)|release\s+(?:confirmed|complied)|discharged\s+from\s+{RELEASE_LOCATION_CLAUSE}|complied\s+with\s+(?:the\s+)?(?:release|bail|acquittal)\s+order)\b"
    ))
    .expect("valid STAGE_4_PASSAGE_RE")
});

// A remedial order can support Stage 4, but its date alone does not
// establish the day the prisoner left custody.
static RELEASE_REMEDY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)\b(?:(?:issued|served|received|passed|sent)\s+(?:(?:the|a)\s+)?release\s+order|release\s+order\s+(?:dated\s+{EVENT_DATE}\s+)?(?:(?:was|has\s+been)\s+)?(?:issued|served|received|passed|sent)(?:\s+(?:on|dated)\s+{EVENT_DATE})?|until\s+(?:the\s+)?release\s+order(?:\s+(?:dated|of|issued\s+on)\s+{EVENT_DATE})?)\b"
    ))
    .expect("valid remedial order")
});

static RELEASE_REMEDY_PREFIX_NEG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:no|not|never|cannot|can\s+not|fail(?:ed|s|ing)?\s+to|refus(?:ed|es|ing)?\s+to|yet\s+to(?:\s+be)?|shall(?:\s+be)?|will(?:\s+be)?|must(?:\s+be)?|should(?:\s+be)?|to\s+be)\s*$")
        .expect("valid release remedy prefix negation")
});

static RELEASE_REMEDY_TRAIL_NEG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:(?:was|is|has\s+been)\s+)?(?:not|never)\s+(?:issued|passed|served|received|sent)\b")
        .expect("valid release remedy trail negation")
});

static PROSPECTIVE_RELEASE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:be|shall|will|must|should|may|would|could|can|pending|await(?:s|ed|ing)?|(?:to|should|would|could|must)\s+have(?:\s+been)?|(?:if|unless)\s+(?:he|she|(?:the\s+)?(?:detenue?|prisoner|accused|appellant|petitioner))\s+(?:is|was|has\s+been))\s+(?:(?:immediately|actually|forthwith|promptly|duly)\s+)?$")
        .expect("valid prospective release")
});

static CUSTODIAL_ORDER_ADJUNCT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)\b(?:pursuant\s+to|in\s+(?:pursuance|compliance|terms|execution|obedience)\s+(?:of|with|to)|(?:after|upon|on)\s+(?:receipt\s+of|production\s+of|furnishing|executing|execution\s+of|the\s+strength\s+of)|by\s+virtue\s+of|following|vide|under)\s+(?:(?:the|a|an|this|said|court(?:'s)?|hon'?ble|bail|release|acquittal|quashment|personal|surety)\s+){{0,4}}(?:orders?|warrants?|parwanas?|bonds?|directions?|judgments?|copies|copy)(?:\s+dated\s+{EVENT_DATE})?\b"
    ))
    .expect("valid custodial order adjunct")
});

static NON_CUSTODIAL_SUBJECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:orders?|warrants?|funds?|money|amounts?|payments?|cheques?|compensation|grants?|awards?|deposits?|bonds?|sums?|salar(?:y|ies)|reports?|records?|copies|copy|documents?|vehicles?|cars?|goods|property|articles?|passports?|belongings?|bodies|body|press\s+notes?)\b(?:\s+(?:was|were|has|have|had|been|already|subsequently|finally|also|only|duly))*\s*$")
        .expect("valid non-custodial subject")
});

static STAGE_4_NEGATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:not|never|cannot|can\s+not|couldn't|didn't|hasn't|haven't|hadn't|wasn't|weren't|won't|wouldn't|shouldn't|mustn't|unable|fail(?:ed|s|ing)?\s+to|refus(?:ed|es|ing)?\s+to|declin(?:ed|es|ing)?\s+to|deni(?:ed|es)|without(?:\s+being)?|yet\s+to(?:\s+be)?|neither|nor|likely\s+to\s+be|unlikely\s+to\s+be|possibility\s+of|chance\s+of|before\s+(?:he|she|the\s+\w+)\s+(?:was|has\s+been|could\s+be)|unless\s+(?:already|he|she)|if\s+not|would\s+be|may\s+be|might\s+be|ought\s+to\s+have\s+been|should\s+have\s+been)\b|n't\b)",
    )
    .expect("valid STAGE_4_NEGATION_RE")
});

static STAGE_4_DATED_NEGATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:not|never|cannot|can\s+not|couldn't|didn't|hasn't|haven't|hadn't|wasn't|weren't|won't|wouldn't|shouldn't|mustn't|unable|fail(?:ed|s|ing)?\s+to|refus(?:ed|es|ing)?\s+to|declin(?:ed|es|ing)?\s+to|deni(?:ed|es)|without(?:\s+being)?|yet\s+to(?:\s+be)?|neither|nor|likely\s+to\s+be|unlikely\s+to\s+be|possibility\s+of|chance\s+of|before\s+(?:he|she|the\s+\w+)\s+(?:has\s+been|could\s+be)|unless\s+(?:already|he|she)|if\s+not|would\s+be|may\s+be|might\s+be|ought\s+to\s+have\s+been|should\s+have\s+been)\b|n't\b)",
    )
    .expect("valid STAGE_4_DATED_NEGATION_RE")
});

static STAGE_4_CONDITIONAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(?:if|in\s+case|provided(?:\s+that)?|unless)\s*,?\s*(?:(?:he|she|the\s+(?:detenue?|prisoner|petitioner|accused|applicant|appellant|convict))\s+)?(?:is\s+|are\s+|be\s+)?(?:otherwise\s*,?\s*)?not\s+(?:required|wanted)|if\s+not\s+(?:otherwise\s*,?\s*)?(?:required|wanted)|if\s+not\s+already\s+released)\b",
    )
    .expect("valid STAGE_4_CONDITIONAL_RE")
});

static CURRENCY_AMOUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:(?:\b(?:rs\.?|inr|rupees)|₹)\s*([0-9](?:[0-9,]*[0-9])?(?:\.[0-9]+)?)(?:\s*(crores?|crs?|lakhs?|lacs?|thousands?))?\b|\b([0-9](?:[0-9,]*[0-9])?(?:\.[0-9]+)?)\s*(crores?|crs?|lakhs?|lacs?|thousands?)\b)",
    )
    .expect("valid CURRENCY_AMOUNT_RE")
});

static COMPENSATION_CONTEXT_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:compensation|damages|ex[\s-]?gratia|monetary\s+relief|interim\s+relief|solatium|reparation|restitution|recompense|exemplary\s+costs?)\b",
    )
    .expect("valid COMPENSATION_CONTEXT_CUE_RE")
});

static COMPENSATION_ACTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:award(?:s|ed|ing)?|order(?:s|ed|ing)|direct(?:s|ed|ing)|grant(?:s|ed|ing)|recommend(?:s|ed|ing)?|impos(?:e|es|ed|ing)|sanctioned|paid|payable|disbursed|reduced|enhanced|(?:shall|must|will|to|should|may)\s+(?:pay|receive|be\s+paid|be\s+disbursed))\b")
        .expect("valid compensation action")
});
static OBJECTION_REJECTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:(?:state(?:'s)?|respondents?(?:'s|')?|government(?:'s)?|authorities(?:'s|')?|counsel(?:'s)?|preliminary)\s+){0,2}(?:objections?|contentions?|pleas?|submissions?|defen[cs]es?|arguments?|stands?)\s+(?:(?:is|are|was|were|stands?)\s+)?(?:hereby\s+)?(?:rejected|dismissed|refused|declined|denied|disallowed|overruled|negatived)\b")
        .expect("valid opposing objection rejection")
});
static REQUEST_OR_DENIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:sought|seek(?:s|ing)?|request(?:s|ed|ing)?|ask(?:s|ed|ing)?|pray(?:s|ed|ing|er)?|claim(?:ed|s|ing)?|proposed|demand(?:ed)?|whether|no\s+(?:award|direction|grant|payment)|(?:would|could|might)\s+(?:be|pay|receive)|refused|declined|denied|rejected|dismissed|disallowed|(?:compensation|award|direction|grant|monetary\s+relief|exemplary\s+costs?)\b[^;\n]{0,60}\bset\s+aside|set\s+aside\s+(?:the\s+)?(?:award|order|direction|grant)\s+(?:of|for)\s+(?:compensation|damages|monetary\s+relief|exemplary\s+costs?)|not\s+(?:to\s+|be\s+|been\s+)?(?:award|order|grant|pay|paid|entitled)\w*)\b")
        .expect("valid compensation request or denial")
});
static DECISION_BREAK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:but|however|instead|whereas|although|while)\b")
        .expect("valid decision boundary")
});
static OTHER_AMOUNT_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:(?:[$€£]|\b(?:usd|eur|gbp|aud|cad|from))\s*|\b(?:twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety)[\s-]+|\b(?:hundred|crores?|crs?\.?|lakhs?|lacs?)(?:\s+and)?\s+)$",
    )
    .expect("valid foreign, previous or compound amount")
});
static HUNDRED_MULTIPLIER_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:[0-9]+|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen)[\s-]+$",
    )
    .expect("valid hundred multiplier prefix")
});
static OTHER_AMOUNT_SUFFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:[.,][0-9]|\s*(?:%|usd\b|eur\b|gbp\b))").expect("valid non-INR suffix")
});
static COMPOUND_SUBUNIT_SUFFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:and\s+)?(?:[0-9]+|one|two|three|four|five|six|seven|eight|nine|ten|twenty|twenty[- ]five|thirty|forty|fifty)\s*(lakhs?|lacs?|thousands?|hundred)\b")
        .expect("valid compound sub-unit suffix")
});

static NON_COMPENSATION_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:costs?|personal\s+bond|bail\s+bond|suret(?:y|ies)|bond\s+(?:of|amount|for)|fine\s+(?:of|amount)?|sentence(?:d)?\s+to\s+(?:pay\s+)?(?:a\s+)?fine|penalty\s+of|cheque\s+(?:amount|of)|loan\s+of|theft\s+of|embezzlement\s+of|ransom\s+of|dowry\s+of|salary\s+of|budget\s+of|allocation\s+of)\b",
    )
    .expect("valid NON_COMPENSATION_PREFIX_RE")
});

static NON_COMPENSATION_SUFFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:\s*/-)?\s*(?:only\s*)?(?:\([^)]{0,40}\)\s*)?(?:as\s+(?:a\s+)?(?:fine|bail\s+bond|personal\s+bond|surety)|(?:undertrial|prisoner|inmate|convict|detenue?|case|petition|appeal|application|person|citizen|people|candidate|student|employee|worker|policeman|officer|guard|warder|bed|cell|jail|prison|day|month|year)s?\b)",
    )
    .expect("valid NON_COMPENSATION_SUFFIX_RE")
});

static TIME_SPAN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b\d{1,2}:\d{2}(?::\d{2})?(?:\s*(?:a\.?m\.?|p\.?m\.?))?\b")
        .expect("valid TIME_SPAN_RE")
});

static OVERRUN_NUM_TO_UNIT_GAP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:\s*\(\s*[a-z]+(?:[\s-]+[a-z]+){0,3}\s*\))?(?:\s+|-)+(?:(?:extra|more|additional|further|consecutive|continuous|calendar|working|full|whole|clear|long|odd|complete|total|excess|overdue|delayed|illegal|unlawful|wrongful|unauthori[sz]ed|unjustified|unwarranted|approx(?:imate(?:ly)?)?)(?:\s+|-)){0,2}$",
    )
    .expect("valid OVERRUN_NUM_TO_UNIT_GAP_RE")
});

static STAGE_2_NEGATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:no\s+(?:case\s+of\s+)?(?:illegal|unlawful|wrongful|continued|undue|unexplained|intentional|wilful|willful)?\s*$|there\s+(?:was|is|were|has\s+been|had\s+been)\s+no\s+(?:illegal|unlawful|wrongful|continued|undue)?\s*$|not\s+(?:an?\s+)?(?:case\s+of\s+)?(?:illegal|unlawful|wrongful|detained)?\s*$|never\s+(?:been\s+)?(?:detained|kept|held)\s*$|without\s+(?:any\s+)?(?:illegal|unlawful|undue)?\s*$|neither\s+|cannot\s+be\s+(?:termed|called|treated\s+as)\s+(?:an?\s+)?$|does\s+not\s+amount\s+to\s+(?:an?\s+)?$|no\s+ground\s+to\s+hold\b)",
    )
    .expect("valid STAGE_2_NEGATION_RE")
});

static STAGE_2_DISMISSAL_TRAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^[^.;\n]{0,60}\b(?:is\s+unfounded|was\s+unfounded|unfounded|baseless|not\s+made\s+out|not\s+established|not\s+proved|not\s+proven|without\s+merit|devoid\s+of\s+merit|misconceived|negatived|untenable|disproved)\b",
    )
    .expect("valid STAGE_2_DISMISSAL_TRAIL_RE")
});

static STAGE_3_NEGATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:no\s+(?:case\s+(?:for|of)\s+|ground\s+(?:for|to\s+initiate)\s+|wilful\s+|willful\s+|contempt\s+|question\s+of\s+|occasion\s+for\s+|order\s+(?:for|as\s+to)\s+)?|not\s+(?:a\s+case\s+(?:of|for)\s+|guilty\s+of\s+|warranted|entitled\s+to\s+|liable\s+to\s+pay\s+)?|neither\s+|without\s+(?:any\s+)?|declin(?:ed|es|ing)\s+to\s+(?:initiate|issue|award|grant|order)\s+|refus(?:ed|es|ing)\s+to\s+(?:initiate|issue|award|grant|order)\s+)\s*$",
    )
    .expect("valid STAGE_3_NEGATION_RE")
});

static STAGE_3_DISMISSAL_TRAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^[^.;\n]{0,60}\b(?:is\s+not\s+made\s+out|not\s+made\s+out|is\s+not\s+warranted|not\s+warranted|is\s+declined|is\s+refused|is\s+rejected|is\s+dismissed|stands?\s+dismissed|hereby\s+dismissed|dismissed\s+(?:as\s+)?(?:being\s+)?(?:without\s+merit|devoid\s+of\s+merit|infructuous|withdrawn)|no\s+contempt\s+(?:is\s+)?made\s+out|rule\s+(?:is\s+)?discharged|notice\s+(?:is\s+)?discharged|purged\s+(?:of\s+)?contempt|not\s+liable\s+for\s+contempt|unfounded|baseless|without\s+merit)\b",
    )
    .expect("valid STAGE_3_DISMISSAL_TRAIL_RE")
});

static WARRANT_FASTER_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:faster|release\s+warrant|parwana|release\s+order|bail\s+order|e[\s-]?prisons?|transmission|communicat(?:ed|ion)|certified\s+copy|delay(?:ed)?\s+in\s+(?:release|communicating|transmitting|receipt)|jail\s+superintendent|prison\s+authorit(?:y|ies))\b",
    )
    .expect("valid WARRANT_FASTER_CUE_RE")
});

static STATUTORY_COMMISSION_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:nhrc|shrc|human\s+rights\s+commission|nalsa|slsa|utrc|undertrial\s+review\s+committee|cag|audit\s+report|statutory\s+commission|illegal\s+detention|unlawful\s+detention|custody\s+overrun|wrongful\s+detention|compensation|monetary\s+relief|prisoner|undertrial|detenu|detenue|jail|prison)\b",
    )
    .expect("valid STATUTORY_COMMISSION_CUE_RE")
});

static INSTITUTIONAL_CUSTODY_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:undertrial|prisoner|inmate|detenu|detenue|convict|e[\s-]?prisons?|icjs|faster|jail|prison|correctional|custody|remission|bail|parole|release\s+order|utrc|nalsa|slsa|nhrc|shrc|detention)\b",
    )
    .expect("valid INSTITUTIONAL_CUSTODY_CUE_RE")
});

static NON_OVERRUN_DURATION_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:within|list\s+(?:after|on)|returnable\s+(?:within|after|in)|file\s+(?:a\s+)?(?:reply|counter|affidavit|response|report)\s+(?:within|in)|comply\s+(?:within|in)|pay\s+(?:the\s+\w+\s+)?within|sentenced?\s+(?:to|for|of)|imprisonment\s+(?:for|of)|rigorous\s+imprisonment\s+(?:for|of)|simple\s+imprisonment\s+(?:for|of)|punishable\s+(?:with|for)|limitation\s+(?:of|period))\s+(?:a\s+period\s+of\s+)?$",
    )
    .expect("valid NON_OVERRUN_DURATION_PREFIX_RE")
});

static COMPENSATION_NEGATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:no\s+(?:case\s+for\s+|order\s+(?:as\s+to|for)\s+|question\s+of\s+)?(?:compensation|costs?|damages|ex[\s-]?gratia|monetary\s+relief)|without\s+(?:any\s+)?(?:compensation|costs?|damages)|declin(?:ed|es|ing)\s+(?:to\s+(?:award|grant|order|pay)\s+)?(?:any\s+)?(?:compensation|costs?|damages)|refus(?:ed|es|ing)\s+(?:to\s+(?:award|grant|order|pay)\s+)?(?:any\s+)?(?:compensation|costs?|damages)|claim(?:ed|s|ing)?\s+(?:a\s+)?(?:compensation|damages)|pray(?:s|ed|ing)?\s+for\s+(?:a\s+)?(?:compensation|damages)|seeks?\s+(?:a\s+)?(?:compensation|damages)|seeking\s+(?:a\s+)?(?:compensation|damages)|not\s+entitled\s+to\s+(?:any\s+)?(?:compensation|damages))\b",
    )
    .expect("valid COMPENSATION_NEGATION_RE")
});

static COMPENSATION_DISMISSAL_TRAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^[^.;\n]{0,60}\b(?:is\s+not\s+warranted|not\s+warranted|is\s+declined|is\s+refused|is\s+rejected|is\s+denied|is\s+dismissed|cannot\s+be\s+(?:granted|awarded|ordered)|not\s+made\s+out|unfounded)\b",
    )
    .expect("valid COMPENSATION_DISMISSAL_TRAIL_RE")
});

static WORD_UNIT_AMOUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|fifteen|twenty|twenty[- ]five|thirty|forty|fifty|hundred)\s+(crores?|crs?|lakhs?|lacs?|thousands?)\b",
    )
    .expect("valid WORD_UNIT_AMOUNT_RE")
});

static PARENTHETICAL_INTERJECTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i),\s*(?:however|in\s+fact|as\s+a\s+matter\s+of\s+fact|even\s+then|nevertheless|nonetheless|therefore|thus|accordingly|indeed|still|yet)\s*,",
    )
    .expect("valid PARENTHETICAL_INTERJECTION_RE")
});

static DOC_DATE_ISO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(\d{4})-(\d{2})-(\d{2})\b").expect("valid DOC_DATE_ISO_RE"));

static DOC_DATE_DMY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(\d{1,2})[./-](\d{1,2})[./-](\d{4})\b").expect("valid DOC_DATE_DMY_RE")
});

static DOC_DATE_D_MON_Y_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(\d{1,2})(?:st|nd|rd|th)?\s+(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?,?\s+(\d{4})\b",
    )
    .expect("valid DOC_DATE_D_MON_Y_RE")
});

static DOC_DATE_MON_D_Y_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b",
    )
    .expect("valid DOC_DATE_MON_D_Y_RE")
});

const EVENT_DATE: &str = r"(\d{4}-\d{2}-\d{2}|\d{1,2}[./-]\d{1,2}[./-]\d{4}|\d{1,2}(?:st|nd|rd|th)?\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?,?\s+\d{4}|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+\d{4})\b";

const RELEASE_LOCATION_CLAUSE: &str = r"(?:(?:the\s+)?(?:(?:judicial|police|preventive|protective|illegal|unlawful|wrongful|continued|jail|prison)\s+)?(?:custody|detention|confinement)|(?:the\s+)?(?:(?:central|district|sub[\s-]?district|model|special|circle|open|women'?s|juvenile)\s+(?:jail|prison|correctional\s+home)(?:\s*,?\s+(?:at\s+)?(?-i:[A-Z][A-Za-z0-9.'-]*(?:\s+[A-Z][A-Za-z0-9.'-]*){0,2})|\s*,\s*[a-zA-Z0-9.'-]+(?:\s+[a-zA-Z0-9.'-]+){0,2})?|(?:(?-i:[A-Z][A-Za-z0-9.'-]*)\s+){1,2}(?:(?:central|district|sub[\s-]?district|model|special|circle|open)\s+)?(?:jail|prison|correctional\s+home)|(?:jail|prison|correctional\s+home)(?:\s*,\s*(?-i:[A-Z][A-Za-z0-9.'-]*(?:\s+[A-Z][A-Za-z0-9.'-]*){0,2}))?))";

static EXPLICIT_RELEASE_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Require the date adjunct to attach to release itself. An arbitrary
    // intervening phrase can supply a hearing or report date instead.
    Regex::new(&format!(
        r"(?i)\b(?:released(?:\s+(?:on\s+(?:(?:regular|interim|default|statutory|anticipatory|temporary|short[\s-]?term)\s+)?bail(?:\s+from\s+{RELEASE_LOCATION_CLAUSE})?|from\s+{RELEASE_LOCATION_CLAUSE}(?:\s+on\s+(?:(?:regular|interim|default|statutory|anticipatory|temporary|short[\s-]?term)\s+)?bail)?|(?:the\s+)?(?:petitioner|appellant|prisoner|detenue?|accused|convict)(?:\s+from\s+{RELEASE_LOCATION_CLAUSE})?))?|set\s+at\s+liberty|discharged\s+from\s+{RELEASE_LOCATION_CLAUSE}|handed\s+over\s+to\s+(?:(?:his|her|the)\s+)?(?:parents|family(?:\s+members)?|relatives|legal\s+heirs))\s+on\s+(?:dated\s+)?{EVENT_DATE}"
    ))
    .expect("valid EXPLICIT_RELEASE_DATE_RE")
});

static DETENTION_UNTIL_ORDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)\b(?:remained|continued|kept)\s+(?:in|under)\s+(?:illegal\s+|unlawful\s+)?(?:custody|confinement|detention|prison|jail)\s+until\s+(?:the\s+)?release\s+order\s+dated\s+{EVENT_DATE}"
    )).expect("valid detention endpoint")
});

fn is_legal_abbrev_before_dot(text: &str, dot_idx: usize) -> bool {
    let prefix = &text[..dot_idx];
    let word_start = prefix
        .rfind(|c: char| !c.is_alphanumeric())
        .map(|i| i + prefix[i..].chars().next().map_or(1, char::len_utf8))
        .unwrap_or(0);
    let word = &prefix[word_start..];
    if word.is_empty() {
        return true;
    }
    if word.bytes().all(|b| b.is_ascii_digit()) {
        // A full year at the end of a date can terminate a sentence. Keep
        // short numbered paragraphs and abbreviated references intact.
        return !(word.len() == 4
            && word
                .parse::<i32>()
                .is_ok_and(|y| (1900..=2100).contains(&y)));
    }
    if word.len() <= 2 {
        return true;
    }
    matches!(
        word.to_ascii_lowercase().as_str(),
        "crl"
            | "sec"
            | "art"
            | "ors"
            | "anr"
            | "smt"
            | "mrs"
            | "adv"
            | "supdt"
            | "addl"
            | "dist"
            | "para"
            | "govt"
            | "dept"
            | "const"
            | "crpc"
            | "cont"
            | "cas"
            | "misc"
            | "app"
            | "pet"
            | "resp"
            | "jan"
            | "feb"
            | "mar"
            | "apr"
            | "jun"
            | "jul"
            | "aug"
            | "sep"
            | "sept"
            | "oct"
            | "nov"
            | "dec"
            | "vol"
            | "hon"
            | "nos"
            | "viz"
    )
}

fn preceding_sentence(text: &str, match_start: usize, max_chars: usize) -> &str {
    let before = &text[..match_start];
    let win_start = before
        .char_indices()
        .rev()
        .nth(max_chars.saturating_sub(1))
        .map(|(i, _)| i)
        .unwrap_or(0);
    let window = &before[win_start..];
    let mut cut = 0usize;
    for (idx, ch) in window.char_indices() {
        match ch {
            '\n' | ';' | '?' | '!' => {
                cut = idx + ch.len_utf8();
            }
            '.' => {
                let next_char = window[idx + 1..].chars().next();
                let followed_by_space = next_char.is_none_or(char::is_whitespace);
                if followed_by_space && !is_legal_abbrev_before_dot(window, idx) {
                    cut = idx + 1;
                }
            }
            _ => {}
        }
    }
    &window[cut..]
}

fn preceding_local_clause(text: &str, match_start: usize, max_chars: usize) -> String {
    let sent = preceding_sentence(text, match_start, max_chars);
    let collapsed = PARENTHETICAL_INTERJECTION_RE.replace_all(sent, " ");
    let after_delim = collapsed
        .rsplit([':', ','])
        .next()
        .unwrap_or(collapsed.as_ref());
    after_delim.to_string()
}

fn is_stage_1_match_disqualified(raw_text: &str, match_start: usize, match_end: usize) -> bool {
    let matched = &raw_text[match_start..match_end];
    if STAGE_1_INTERNAL_DISQUALIFIER_RE.is_match(matched) {
        return true;
    }
    let sent = preceding_sentence(raw_text, match_start, 220);
    let sent_no_arraignment = PLEADED_GUILT_PLEA_RE.replace_all(sent, " ");
    if STAGE_1_PRAYER_RE.is_match(&sent_no_arraignment) {
        return true;
    }
    let clause = preceding_local_clause(raw_text, match_start, 120);
    let clause_no_arraignment = PLEADED_GUILT_PLEA_RE.replace_all(&clause, " ");
    STAGE_1_NEGATION_RE.is_match(&clause_no_arraignment)
}

fn trailing_sentence(text: &str, match_end: usize, max_chars: usize) -> &str {
    let after = &text[match_end..];
    let mut win_end = after.len();
    for (count, (idx, ch)) in after.char_indices().enumerate() {
        if count >= max_chars {
            win_end = idx;
            break;
        }
        match ch {
            '\n' | ';' | '?' | '!' => {
                win_end = idx + ch.len_utf8();
                break;
            }
            '.' => {
                let next_char = after[idx + 1..].chars().next();
                let followed_by_space = next_char.is_none_or(char::is_whitespace);
                if followed_by_space && !is_legal_abbrev_before_dot(text, match_end + idx) {
                    win_end = idx + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    &after[..win_end]
}

fn is_stage_2_match_disqualified(raw_text: &str, match_start: usize, match_end: usize) -> bool {
    let clause = preceding_local_clause(raw_text, match_start, 120);
    if STAGE_2_NEGATION_RE.is_match(&clause) {
        return true;
    }
    let trail = trailing_sentence(raw_text, match_end, 160);
    STAGE_2_DISMISSAL_TRAIL_RE.is_match(trail)
}

// A request and the decision on it often share one sentence.
fn compensation_clause(text: &str, start: usize, end: usize) -> (&str, &str) {
    let prior = preceding_sentence(text, start, 160);
    let next = trailing_sentence(text, end, 140);
    let left = DECISION_BREAK
        .find_iter(prior)
        .last()
        .map_or(0, |m| m.end());
    let right = DECISION_BREAK.find(next).map_or(next.len(), |m| m.start());
    (&prior[left..], &next[..right])
}

fn is_stage_3_match_disqualified(raw_text: &str, match_start: usize, match_end: usize) -> bool {
    if raw_text[match_start..match_end].eq_ignore_ascii_case("compensation") {
        let (left, right) = compensation_clause(raw_text, match_start, match_end);
        let context = format!("{left}compensation{right}");
        let cleaned_ctx = OBJECTION_REJECTION_RE.replace_all(&context, " ");
        if !COMPENSATION_ACTION.is_match(&cleaned_ctx)
            || REQUEST_OR_DENIAL.is_match(&cleaned_ctx)
            || COMPENSATION_NEGATION_RE.is_match(&cleaned_ctx)
        {
            return true;
        }
    }
    let clause = preceding_local_clause(raw_text, match_start, 120);
    if STAGE_3_NEGATION_RE.is_match(&clause) {
        return true;
    }
    let trail = trailing_sentence(raw_text, match_end, 160);
    STAGE_3_DISMISSAL_TRAIL_RE.is_match(trail)
}

fn has_smaller_compound_subunit(unit: Option<&str>, trail: &str) -> bool {
    let base_mult = unit_multiplier(unit);
    if base_mult <= 1.0 {
        return false;
    }
    let Some(caps) = COMPOUND_SUBUNIT_SUFFIX_RE.captures(trail) else {
        return false;
    };
    let sub_unit = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    let sub_mult = if sub_unit.to_ascii_lowercase().starts_with("hundred") {
        100.0
    } else {
        unit_multiplier(Some(sub_unit))
    };
    sub_mult < base_mult
}

fn is_compensation_match_disqualified(
    raw_text: &str,
    match_start: usize,
    match_end: usize,
    matched_unit: Option<&str>,
) -> bool {
    let (sent, trail) = compensation_clause(raw_text, match_start, match_end);
    let matched = &raw_text[match_start..match_end];
    let context = format!("{sent}{matched}{trail}");
    let cleaned_ctx = OBJECTION_REJECTION_RE.replace_all(&context, " ");
    if !COMPENSATION_CONTEXT_CUE_RE.is_match(&cleaned_ctx)
        || !COMPENSATION_ACTION.is_match(&cleaned_ctx)
        || REQUEST_OR_DENIAL.is_match(&cleaned_ctx)
        || COMPENSATION_NEGATION_RE.is_match(&cleaned_ctx)
        || COMPENSATION_DISMISSAL_TRAIL_RE.is_match(trail)
        || OTHER_AMOUNT_PREFIX.is_match(sent)
        || OTHER_AMOUNT_SUFFIX.is_match(trail)
        || has_smaller_compound_subunit(matched_unit, trail)
    {
        return true;
    }
    // Keep unrelated fines, bonds, court costs and non-monetary counts separate.
    let local_before = preceding_local_clause(raw_text, match_start, 80);
    let last_non_comp_end = NON_COMPENSATION_PREFIX_RE
        .find_iter(&local_before)
        .last()
        .map(|m| m.end());
    let last_comp_end = COMPENSATION_CONTEXT_CUE_RE
        .find_iter(&local_before)
        .last()
        .map(|m| m.end());
    if let Some(nc_end) = last_non_comp_end {
        if last_comp_end.is_none_or(|c_end| nc_end > c_end) {
            return true;
        }
    }
    NON_COMPENSATION_SUFFIX_RE.is_match(trail)
}

fn is_stage_4_match_disqualified_with(
    raw_text: &str,
    match_start: usize,
    match_end: usize,
    neg_re: &Regex,
) -> bool {
    let sent = preceding_sentence(raw_text, match_start, 220);
    let sent_no_arraignment = PLEADED_GUILT_PLEA_RE.replace_all(sent, " ");
    if STAGE_1_PRAYER_RE.is_match(&sent_no_arraignment) || STAGE_4_CONDITIONAL_RE.is_match(sent) {
        return true;
    }
    let clause = preceding_local_clause(raw_text, match_start, 120);
    let clause_no_arraignment = PLEADED_GUILT_PLEA_RE.replace_all(&clause, " ");
    let clause_for_subject = CUSTODIAL_ORDER_ADJUNCT_RE.replace_all(&clause_no_arraignment, " ");
    if neg_re.is_match(&clause_no_arraignment)
        || PROSPECTIVE_RELEASE.is_match(&clause_no_arraignment)
        || NON_CUSTODIAL_SUBJECT.is_match(&clause_for_subject)
    {
        return true;
    }
    let trail = trailing_sentence(raw_text, match_end, 180);
    STAGE_4_CONDITIONAL_RE.is_match(trail)
}

fn is_release_remedy_disqualified(raw_text: &str, match_start: usize, match_end: usize) -> bool {
    let matched = &raw_text[match_start..match_end];
    let trail = trailing_sentence(raw_text, match_end, 120);
    if RELEASE_REMEDY_TRAIL_NEG_RE.is_match(trail) {
        return true;
    }
    if matched
        .as_bytes()
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"until"))
    {
        // "not released until the release order dated ..." confirms a delayed release
        // remedy; do NOT run STAGE_4_NEGATION_RE against the preceding delay clause.
        return false;
    }
    let sent = preceding_sentence(raw_text, match_start, 220);
    let sent_no_arraignment = PLEADED_GUILT_PLEA_RE.replace_all(sent, " ");
    if STAGE_1_PRAYER_RE.is_match(&sent_no_arraignment) {
        return true;
    }
    let clause = preceding_local_clause(raw_text, match_start, 80);
    RELEASE_REMEDY_PREFIX_NEG_RE.is_match(&clause)
}

fn is_stage_4_match_disqualified(raw_text: &str, match_start: usize, match_end: usize) -> bool {
    is_stage_4_match_disqualified_with(raw_text, match_start, match_end, &STAGE_4_NEGATION_RE)
}

fn is_stage_4_match_pre_acquittal(
    raw_text: &str,
    match_start: usize,
    match_end: usize,
    acq_dt: Option<NaiveDate>,
) -> bool {
    let Some(acq) = acq_dt else {
        return false;
    };
    let sent_before = preceding_sentence(raw_text, match_start, 220);
    let sent_after = trailing_sentence(raw_text, match_end, 180);
    let local_sent = format!(
        "{sent_before}{}{sent_after}",
        &raw_text[match_start..match_end]
    );
    let explicit_rel_dates: Vec<NaiveDate> = EXPLICIT_RELEASE_DATE_RE
        .captures_iter(&local_sent)
        .filter_map(|c| c.get(1).and_then(|m| parse_flexible_date(m.as_str())))
        .collect();
    if !explicit_rel_dates.is_empty() && explicit_rel_dates.iter().all(|&dt| dt < acq) {
        return true;
    }
    let all_dates = extract_all_dates(&local_sent);
    !all_dates.is_empty() && all_dates.iter().all(|&dt| dt < acq)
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

fn parse_flexible_date(raw: &str) -> Option<NaiveDate> {
    let s = raw.trim();
    if let Some(c) = DOC_DATE_ISO_RE.captures(s) {
        let y: i32 = c.get(1)?.as_str().parse().ok()?;
        let m: u32 = c.get(2)?.as_str().parse().ok()?;
        let d: u32 = c.get(3)?.as_str().parse().ok()?;
        if (1990..=2030).contains(&y) {
            return NaiveDate::from_ymd_opt(y, m, d);
        }
    }
    if let Some(c) = DOC_DATE_DMY_RE.captures(s) {
        let d: u32 = c.get(1)?.as_str().parse().ok()?;
        let m: u32 = c.get(2)?.as_str().parse().ok()?;
        let y: i32 = c.get(3)?.as_str().parse().ok()?;
        if (1990..=2030).contains(&y) {
            return NaiveDate::from_ymd_opt(y, m, d);
        }
    }
    if let Some(c) = DOC_DATE_D_MON_Y_RE.captures(s) {
        let d: u32 = c.get(1)?.as_str().parse().ok()?;
        let m = month_name_to_num(c.get(2)?.as_str())?;
        let y: i32 = c.get(3)?.as_str().parse().ok()?;
        if (1990..=2030).contains(&y) {
            return NaiveDate::from_ymd_opt(y, m, d);
        }
    }
    if let Some(c) = DOC_DATE_MON_D_Y_RE.captures(s) {
        let m = month_name_to_num(c.get(1)?.as_str())?;
        let d: u32 = c.get(2)?.as_str().parse().ok()?;
        let y: i32 = c.get(3)?.as_str().parse().ok()?;
        if (1990..=2030).contains(&y) {
            return NaiveDate::from_ymd_opt(y, m, d);
        }
    }
    None
}

fn extract_all_dates(text: &str) -> Vec<NaiveDate> {
    let mut dates = Vec::new();
    let mut push_unique = |dt: NaiveDate| {
        if dates.len() < 100 && !dates.contains(&dt) {
            dates.push(dt);
        }
    };
    for c in DOC_DATE_ISO_RE.captures_iter(text) {
        if let (Some(y), Some(m), Some(d)) = (
            c.get(1).and_then(|v| v.as_str().parse::<i32>().ok()),
            c.get(2).and_then(|v| v.as_str().parse::<u32>().ok()),
            c.get(3).and_then(|v| v.as_str().parse::<u32>().ok()),
        ) {
            if (1990..=2030).contains(&y) {
                if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                    push_unique(dt);
                }
            }
        }
    }
    for c in DOC_DATE_DMY_RE.captures_iter(text) {
        if let (Some(d), Some(m), Some(y)) = (
            c.get(1).and_then(|v| v.as_str().parse::<u32>().ok()),
            c.get(2).and_then(|v| v.as_str().parse::<u32>().ok()),
            c.get(3).and_then(|v| v.as_str().parse::<i32>().ok()),
        ) {
            if (1990..=2030).contains(&y) {
                if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                    push_unique(dt);
                }
            }
        }
    }
    for c in DOC_DATE_D_MON_Y_RE.captures_iter(text) {
        if let (Some(d), Some(m), Some(y)) = (
            c.get(1).and_then(|v| v.as_str().parse::<u32>().ok()),
            c.get(2).and_then(|v| month_name_to_num(v.as_str())),
            c.get(3).and_then(|v| v.as_str().parse::<i32>().ok()),
        ) {
            if (1990..=2030).contains(&y) {
                if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                    push_unique(dt);
                }
            }
        }
    }
    for c in DOC_DATE_MON_D_Y_RE.captures_iter(text) {
        if let (Some(m), Some(d), Some(y)) = (
            c.get(1).and_then(|v| month_name_to_num(v.as_str())),
            c.get(2).and_then(|v| v.as_str().parse::<u32>().ok()),
            c.get(3).and_then(|v| v.as_str().parse::<i32>().ok()),
        ) {
            if (1990..=2030).contains(&y) {
                if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                    push_unique(dt);
                }
            }
        }
    }
    dates
}

fn extract_explicit_release_dates(
    segments: &[TextSegment],
    acq_dt: Option<NaiveDate>,
) -> Vec<NaiveDate> {
    let mut found = Vec::new();
    for seg in segments {
        let folded = strip_invisible_and_nfkc(&seg.raw_text);
        for caps in EXPLICIT_RELEASE_DATE_RE.captures_iter(&folded) {
            let Some(full) = caps.get(0) else { continue };
            if is_stage_4_match_disqualified_with(
                &folded,
                full.start(),
                full.end(),
                &STAGE_4_DATED_NEGATION_RE,
            ) {
                continue;
            }
            if let Some(dt) = caps.get(1).and_then(|m| parse_flexible_date(m.as_str())) {
                if acq_dt.is_some_and(|acq| dt < acq) {
                    continue;
                }
                if !found.contains(&dt) {
                    found.push(dt);
                }
            }
        }
    }
    found
}

fn small_number_word(n: i64) -> Option<&'static str> {
    match n {
        1 => Some("one"),
        2 => Some("two"),
        3 => Some("three"),
        4 => Some("four"),
        5 => Some("five"),
        6 => Some("six"),
        7 => Some("seven"),
        8 => Some("eight"),
        9 => Some("nine"),
        10 => Some("ten"),
        11 => Some("eleven"),
        12 => Some("twelve"),
        13 => Some("thirteen"),
        14 => Some("fourteen"),
        15 => Some("fifteen"),
        16 => Some("sixteen"),
        17 => Some("seventeen"),
        18 => Some("eighteen"),
        19 => Some("nineteen"),
        20 => Some("twenty"),
        21 => Some("twenty-one"),
        28 => Some("twenty-eight"),
        30 => Some("thirty"),
        _ => None,
    }
}

fn mask_dates_and_times_for_duration(text: &str) -> String {
    let s1 = DOC_DATE_ISO_RE.replace_all(text, " ");
    let s2 = DOC_DATE_DMY_RE.replace_all(&s1, " ");
    let s3 = DOC_DATE_D_MON_Y_RE.replace_all(&s2, " ");
    let s4 = DOC_DATE_MON_D_Y_RE.replace_all(&s3, " ");
    TIME_SPAN_RE.replace_all(&s4, " ").into_owned()
}

// Keep the duration adjacent to the asserted overrun in the same sentence.
// A deadline or a term of imprisonment elsewhere in the judgment is not evidence.
static DURATION_LINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\s*(?:at|in)\s+(?:the\s+)?(?:(?:[a-z0-9.'-]+\s+){0,2}(?:central|district|sub[\s-]?district|model|special|circle|open|women'?s|juvenile)\s+(?:jail|prison|correctional\s+home)(?:\s*,?\s+(?:at\s+)?[a-z0-9.'-]+(?:\s+[a-z0-9.'-]+){0,2})?|(?:[a-z0-9.'-]+\s+){1,2}(?:jail|prison|correctional\s+home)))?(?:[\s:'-]|\b(?:for|of|by|over\s+a\s+period\s+of|over\s+the\s+period\s+of|a|an|the|period|further|additional|extra|lasting|another|more|long|total|in)\b){0,48}$")
        .expect("valid duration link")
});
static DURATION_NEGATION_EXCLUSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:no|not|without|denied|denies|disputed|alleged)\s+(?:(?:an?|the|any|further|additional|extra|such)\s+)?$")
        .expect("valid duration negation exclusion")
});
static DURATION_NUMBER_EXCLUSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:about|approximately|nearly|almost|over|under|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand)\s+(?:(?:an?|the)\s+)?$")
        .expect("valid duration number exclusion")
});
static SPLIT_DELAY_BEFORE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bdelay(?:ed)?\s+(?:of|by|for)\s+(?:(?:a|an)\s+(?:further\s+|additional\s+|extra\s+)?period\s+of\s+)?$")
        .expect("valid split delay before")
});
static SPLIT_DELAY_AFTER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*in\s+(?:the\s+)?releas(?:e|ing)\b").expect("valid split delay after")
});

static PRE_ORDER_DURATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[\s,]*(?:before|prior\s+to|pending|preceding|until)\s+(?:(?:the|his|her|a|an|grant|of|issuance|court|first|order)\s+){0,5}(?:trial|arrest|bail|acquittal|conviction|sentencing|release\s+order)\b")
        .expect("valid pre-order duration")
});
static OTHER_EVENT_DATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)\b(?:(?:filed|filing|submitted|registered|hearing|adjourned|listed|served|incident|impugned\s+(?:detention\s+)?order)\s+(?:(?:was|is|dated?|on|for|of|as\s+of)\s+){{0,3}}{EVENT_DATE}|(?:petition|application|fir|chargesheet|report|notice)\s+(?:(?:was|is)\s+)?(?:filed|submitted|registered|dated|on)\s+(?:on\s+)?{EVENT_DATE})"
    ))
    .expect("valid unrelated event date")
});
static TIMELY_ZERO_OVERRUN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:timely\s+release|same[\s-]?day\s+release|released\s+on\s+(?:the\s+)?same\s+day|zero\s+(?:delay|overrun)|no\s+delay(?:\s+in\s+release)?|nil[\s-]?backlog|0\s+days?\s+(?:delay|overrun)|without\s+(?:any\s+)?delay)\b")
        .expect("valid timely zero overrun cue")
});

fn duration_has_custody_context(text: &str, start: usize, end: usize) -> bool {
    let before = preceding_sentence(text, start, 180);
    if NON_OVERRUN_DURATION_PREFIX_RE.is_match(before)
        || DURATION_NEGATION_EXCLUSION.is_match(before)
        || DURATION_NUMBER_EXCLUSION.is_match(before)
    {
        return false;
    }
    let after = trailing_sentence(text, end, 180);
    if PRE_ORDER_DURATION.is_match(after) {
        return false;
    }
    let before_start = start - before.len();
    if let Some(dm) = SPLIT_DELAY_BEFORE_RE.find(before) {
        if SPLIT_DELAY_AFTER_RE.is_match(after)
            && !DURATION_NEGATION_EXCLUSION.is_match(&before[..dm.start()])
            && !is_stage_2_match_disqualified(text, before_start + dm.start(), end)
        {
            return true;
        }
    }
    STAGE_2_PASSAGE_RE.find_iter(before).any(|m| {
        DURATION_LINK.is_match(&before[m.end()..])
            && !is_stage_2_match_disqualified(
                text,
                before_start + m.start(),
                before_start + m.end(),
            )
            && !DURATION_NEGATION_EXCLUSION.is_match(&before[..m.start()])
    }) || STAGE_2_PASSAGE_RE.find_iter(after).any(|m| {
        DURATION_LINK.is_match(&after[..m.start()])
            && !is_stage_2_match_disqualified(text, end + m.start(), end + m.end())
    })
}

fn number_near_unit(norm_text: &str, number_str: &str, units: &[&str]) -> bool {
    if number_str.is_empty() {
        return false;
    }
    let mut offset = 0usize;
    while offset < norm_text.len() {
        let Some((rel_start, rel_end)) = match_token_in_norm(number_str, &norm_text[offset..])
        else {
            break;
        };
        let abs_start = offset + rel_start;
        let end = offset + rel_end;
        let prev_char = norm_text[..abs_start].chars().next_back();
        let prev_prev_char = norm_text[..abs_start].chars().rev().nth(1);
        let prev_sep = match prev_char {
            Some('.' | '/') => true,
            Some(':' | ',') => prev_prev_char.is_some_and(|c| c.is_ascii_digit()),
            Some('-') => prev_prev_char.is_some_and(|c| c.is_alphanumeric()),
            _ => false,
        };
        let mut next_chars = norm_text[end..].chars();
        let next_char = next_chars.next();
        let next_next_char = next_chars.next();
        let next_sep = match next_char {
            Some('.' | '/' | ':') => true,
            Some('-') => next_next_char.is_some_and(|c| c.is_ascii_digit()),
            _ => false,
        };
        if !prev_sep && !next_sep {
            let tail = &norm_text[end..];
            let win_end = tail
                .char_indices()
                .nth(48)
                .map(|(i, _)| i)
                .unwrap_or(tail.len());
            let after = &tail[..win_end];
            if units.iter().any(|u| {
                match_token_in_norm(u, after).is_some_and(|(u_start, u_end)| {
                    OVERRUN_NUM_TO_UNIT_GAP_RE.is_match(&after[..u_start])
                        && duration_has_custody_context(norm_text, abs_start, end + u_end)
                })
            }) {
                return true;
            }
        }
        let step = norm_text[abs_start..]
            .chars()
            .next()
            .map_or(1, char::len_utf8);
        offset = abs_start + step;
    }
    false
}

fn order_date_is_documented(segments: &[TextSegment], date: NaiveDate) -> bool {
    segments.iter().any(|seg| {
        let folded = strip_invisible_and_nfkc(&seg.raw_text);
        STAGE_1_PASSAGE_RE.find_iter(&folded).any(|m| {
            if is_stage_1_match_disqualified(&folded, m.start(), m.end()) {
                return false;
            }
            let before = preceding_sentence(&folded, m.start(), 140);
            let after = trailing_sentence(&folded, m.end(), 140);
            let local = &folded[m.start() - before.len()..m.end() + after.len()];
            let other_dates: Vec<NaiveDate> = OTHER_EVENT_DATE
                .captures_iter(local)
                .filter_map(|c| {
                    c.get(1)
                        .or_else(|| c.get(2))
                        .and_then(|d| parse_flexible_date(d.as_str()))
                })
                .collect();
            if other_dates.contains(&date) {
                return false;
            }
            let candidate_dates: Vec<NaiveDate> = extract_all_dates(local)
                .into_iter()
                .filter(|d| !other_dates.contains(d))
                .collect();
            // If the passage mentions several non-excluded dates, do not guess which belongs to the order.
            candidate_dates.as_slice() == [date]
        })
    })
}

fn detention_through_order(segments: &[TextSegment], date: NaiveDate) -> bool {
    segments.iter().any(|seg| {
        let text = strip_invisible_and_nfkc(&seg.raw_text);
        DETENTION_UNTIL_ORDER.captures_iter(&text).any(|caps| {
            caps.get(1).and_then(|m| parse_flexible_date(m.as_str())) == Some(date)
                && caps
                    .get(0)
                    .is_some_and(|m| !is_stage_2_match_disqualified(&text, m.start(), m.end()))
        })
    })
}

fn verify_overrun_days_in_segments(
    days: i64,
    segments: &[TextSegment],
    documented_interval: Option<(NaiveDate, NaiveDate)>,
) -> bool {
    if let Some((order, release)) = documented_interval {
        let span = (release - order).num_days();
        // Keep the existing one-day convention for inclusive counting. Both
        // endpoints must be independently established in their respective roles.
        if days == 0 {
            return span == 0;
        }
        if span > 0 {
            return (span - days).abs() <= 1;
        }
        // When span == 0 and days == 1, fall through to require explicit
        // text verification of "1 day" / "one day" in the document segments.
        if days != 1 {
            return false;
        }
    }
    if days == 0 {
        if segments.is_empty() {
            return false;
        }
        let has_unnegated_stage_2 =
            verify_stage_passage(2, true, &[], segments, None, None).verified;
        if has_unnegated_stage_2 {
            return false;
        }
        return segments.iter().any(|seg| {
            let folded = strip_invisible_and_nfkc(&seg.raw_text);
            TIMELY_ZERO_OVERRUN_RE.is_match(&folded)
        });
    }
    if days < 0 {
        return false;
    }
    let mut forms = vec![days.to_string()];
    let comma = format_commas_u64(days as u64);
    if comma != forms[0] {
        forms.push(comma);
    }
    if let Some(word) = small_number_word(days) {
        forms.push(word.to_string());
        if word.contains('-') {
            forms.push(word.replace('-', " "));
        }
    }
    // Never convert approximate years or calendar months to an exact day count.
    // Never join a number at a page boundary with a unit in another segment.
    segments.iter().any(|seg| {
        let source = if seg.raw_text.is_empty() {
            &seg.norm_text
        } else {
            &seg.raw_text
        };
        let normalized = norm_search(&mask_dates_and_times_for_duration(source));
        forms
            .iter()
            .any(|form| number_near_unit(&normalized, form, &["day", "days", "day's"]))
    })
}

fn unit_multiplier(unit: Option<&str>) -> f64 {
    let u = unit.unwrap_or("").trim().to_ascii_lowercase();
    if u.starts_with("crore") || u.starts_with("cr") {
        10_000_000.0
    } else if u.starts_with("lakh") || u.starts_with("lac") {
        100_000.0
    } else if u.starts_with("thousand") {
        1_000.0
    } else {
        1.0
    }
}

fn parse_indian_word_number(word: &str) -> Option<f64> {
    match word.trim().to_ascii_lowercase().replace(' ', "-").as_str() {
        "one" => Some(1.0),
        "two" => Some(2.0),
        "three" => Some(3.0),
        "four" => Some(4.0),
        "five" => Some(5.0),
        "six" => Some(6.0),
        "seven" => Some(7.0),
        "eight" => Some(8.0),
        "nine" => Some(9.0),
        "ten" => Some(10.0),
        "eleven" => Some(11.0),
        "twelve" => Some(12.0),
        "fifteen" => Some(15.0),
        "twenty" => Some(20.0),
        "twenty-five" => Some(25.0),
        "thirty" => Some(30.0),
        "forty" => Some(40.0),
        "fifty" => Some(50.0),
        "hundred" => Some(100.0),
        _ => None,
    }
}

fn verify_compensation_inr_in_segments(comp_inr: f64, segments: &[TextSegment]) -> bool {
    if !(comp_inr.is_finite() && comp_inr > 0.0) || segments.is_empty() {
        return false;
    }
    // An award is a stated amount. Compare it at the same paisa precision
    // used for the input claim, including when the source uses lakh or crore.
    let claimed_paise = (comp_inr * 100.0).round();
    let matches_amount = |val: f64| val.is_finite() && (val * 100.0).round() == claimed_paise;
    for seg in segments {
        let folded = strip_invisible_and_nfkc(&seg.raw_text);
        for caps in CURRENCY_AMOUNT_RE.captures_iter(&folded) {
            let Some(full) = caps.get(0) else { continue };
            let unit = caps.get(2).or_else(|| caps.get(4)).map(|m| m.as_str());
            if is_compensation_match_disqualified(&folded, full.start(), full.end(), unit) {
                continue;
            }
            let base = caps
                .get(1)
                .or_else(|| caps.get(3))
                .and_then(|m| parse_decimal(m.as_str()));
            if base.is_some_and(|v| matches_amount(v * unit_multiplier(unit))) {
                return true;
            }
        }
        for caps in WORD_UNIT_AMOUNT_RE.captures_iter(&folded) {
            let Some(full) = caps.get(0) else { continue };
            let unit = caps.get(2).map(|m| m.as_str());
            if is_compensation_match_disqualified(&folded, full.start(), full.end(), unit) {
                continue;
            }
            if let (Some(w), Some(u)) = (caps.get(1), caps.get(2)) {
                if w.as_str().eq_ignore_ascii_case("hundred")
                    && HUNDRED_MULTIPLIER_PREFIX_RE.is_match(&folded[..full.start()])
                {
                    continue;
                }
                if let Some(base) = parse_indian_word_number(w.as_str()) {
                    if matches_amount(base * unit_multiplier(Some(u.as_str()))) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn parse_stage_tokens(spec: &Map<String, Value>, key: &str) -> Vec<String> {
    spec.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn verify_stage_passage(
    stage: u8,
    claimed: bool,
    explicit_tokens: &[String],
    segments: &[TextSegment],
    preferred_page: Option<u32>,
    acq_dt: Option<NaiveDate>,
) -> StagePassageEvidence {
    let stage_re: &Regex = match stage {
        1 => &STAGE_1_PASSAGE_RE,
        2 => &STAGE_2_PASSAGE_RE,
        3 => &STAGE_3_PASSAGE_RE,
        _ => &STAGE_4_PASSAGE_RE,
    };
    verify_passage(
        stage,
        claimed,
        explicit_tokens,
        segments,
        preferred_page,
        acq_dt,
        stage_re,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_passage(
    stage: u8,
    claimed: bool,
    explicit_tokens: &[String],
    segments: &[TextSegment],
    preferred_page: Option<u32>,
    acq_dt: Option<NaiveDate>,
    stage_re: &Regex,
    is_release_remedy: bool,
) -> StagePassageEvidence {
    if !claimed || segments.is_empty() {
        return StagePassageEvidence {
            stage,
            claimed,
            verified: false,
            locator: None,
            excerpt: None,
            matched_cue: None,
        };
    }

    // If explicit stage-specific tokens were supplied in the task spec, require all of them
    // to match in verified document bytes first.
    if !explicit_tokens.is_empty() {
        let tok_ver = verify_evidence_tokens(explicit_tokens, segments, preferred_page);
        if !tok_ver.all_matched {
            return StagePassageEvidence {
                stage,
                claimed,
                verified: false,
                locator: None,
                excerpt: None,
                matched_cue: None,
            };
        }
    }

    // Prefer preferred_page segment if it matches a non-disqualified passage, else first segment
    // containing a non-disqualified stage passage.
    let mut best: Option<(&TextSegment, String)> = None;
    for seg in segments {
        // Normalize PDF ligatures (fi/fl/ffi) and invisible Cf format chars (soft hyphens/ZWSP)
        // before matching stage regexes and disqualifiers.
        let folded = strip_invisible_and_nfkc(&seg.raw_text);
        let matched_cue = stage_re
            .find_iter(&folded)
            .find(|m| match stage {
                1 => !is_stage_1_match_disqualified(&folded, m.start(), m.end()),
                2 => !is_stage_2_match_disqualified(&folded, m.start(), m.end()),
                3 => !is_stage_3_match_disqualified(&folded, m.start(), m.end()),
                4 if is_release_remedy => {
                    !is_release_remedy_disqualified(&folded, m.start(), m.end())
                        && !is_stage_4_match_pre_acquittal(&folded, m.start(), m.end(), acq_dt)
                }
                4 => {
                    !is_stage_4_match_disqualified(&folded, m.start(), m.end())
                        && !is_stage_4_match_pre_acquittal(&folded, m.start(), m.end(), acq_dt)
                }
                _ => false,
            })
            .map(|m| m.as_str().trim().to_string());
        if let Some(cue) = matched_cue {
            if preferred_page.is_some() && seg.page == preferred_page {
                best = Some((seg, cue));
                break;
            }
            if best.is_none() {
                best = Some((seg, cue));
            }
        }
    }

    if let Some((seg, cue)) = best {
        let excerpt = extract_verbatim_window(&seg.raw_text, &cue, 260);
        let safe_cue = clean_primary_quote_str(&cue, Some(160));
        StagePassageEvidence {
            stage,
            claimed,
            verified: true,
            locator: Some(seg.locator.clone()),
            excerpt: Some(excerpt),
            matched_cue: Some(safe_cue),
        }
    } else {
        StagePassageEvidence {
            stage,
            claimed,
            verified: false,
            locator: None,
            excerpt: None,
            matched_cue: None,
        }
    }
}

fn portal_category_label(cat: &str) -> &str {
    match cat {
        "court_portal" => "Court Portals (SCI & High Courts)",
        "prison_portal" => "Prison & Correctional Portals",
        "police_portal" => "Police & ICJS Portals",
        "nhrc_shrc" => "NHRC & State Human Rights Commissions",
        "nalsa_slsa" => "NALSA, SLSAs & UTRCs",
        "parliament" => "Parliament (Digital Sansad)",
        "govt_ministry" => "Union & State Government Ministries",
        "cag_audit" => "CAG Audit Reports",
        other => other,
    }
}

fn overrun_mechanism_rule(mech: &str) -> &'static str {
    match mech {
        "post_acquittal_contempt_overrun" => "P10-POST-ACQUITTAL-CONTEMPT-OVERRUN",
        "bail_or_release_order_contempt" => "P10-RELEASE-ORDER-CONTEMPT-OVERRUN",
        "warrant_or_faster_transmission_delay" => "P10-WARRANT-TRANSMISSION-DELAY",
        "statutory_commission_detention_finding" => "P10-STATUTORY-UNLAWFUL-DETENTION",
        "institutional_compliance_gap" => "P10-INSTITUTIONAL-COMPLIANCE-GAP",
        _ => "",
    }
}

fn mechanism_display(mech: &str, stage_3_verified: bool) -> &'static str {
    match mech {
        "post_acquittal_contempt_overrun" if stage_3_verified => {
            "Post-Acquittal Detention Overrun & Contempt Proceeding"
        }
        "post_acquittal_contempt_overrun" => "Post-Acquittal Detention Overrun",
        "bail_or_release_order_contempt" if stage_3_verified => {
            "Post-Release-Order Custody Overrun & Contempt Action"
        }
        "bail_or_release_order_contempt" => "Post-Release-Order Custody Overrun",
        "warrant_or_faster_transmission_delay" => "Release Warrant / FASTER Transmission Delay",
        "statutory_commission_detention_finding" => {
            "Statutory Commission Unlawful-Detention Finding"
        }
        "institutional_compliance_gap" => "Institutional Custody-Release Compliance Gap",
        "timely_release_or_compliant" => "Timely Release / Verified Compliance",
        _ => "Post-Acquittal Custody Overrun Observation",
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

fn strip_invisible_and_nfkc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if is_invisible_format_char(ch) {
            continue;
        }
        if ch.is_control() && !matches!(ch, '\n' | '\t' | ' ') {
            continue;
        }
        if ch.is_whitespace() && !matches!(ch, '\n' | '\t' | ' ') {
            out.push(' ');
            continue;
        }
        match ch {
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

fn replace_alpha_bounded(src: &str, re: &Regex, replacement: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut last_end = 0usize;
    for m in re.find_iter(src) {
        let start = m.start();
        let end = m.end();
        let prev_is_alpha = src[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphabetic());
        let next_is_alpha = src[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic());
        if !prev_is_alpha && !next_is_alpha {
            out.push_str(&src[last_end..start]);
            out.push_str(replacement);
            last_end = end;
        }
    }
    out.push_str(&src[last_end..]);
    out
}

#[cfg(test)]
fn neutral_text(text: &str) -> String {
    let s1 = strip_invisible_and_nfkc(text);
    let s2 = replace_alpha_bounded(&s1, &HELD_GUILTY_CONTEMPT_RE, "held in contempt");
    sanitize_external_neutrality_text(&s2)
}

fn safe_https_url(val: Option<&Value>) -> String {
    let Some(raw) = value_as_nonempty_str(val) else {
        return String::new();
    };
    validate_safe_http_url_opts(&raw, true, false, 2048).unwrap_or_default()
}

fn clean_primary_quote_str(raw: &str, max_len: Option<usize>) -> String {
    let stripped = strip_invisible_and_nfkc(raw);
    let c1 = CTRL_CHARS_RE.replace_all(&stripped, " ");
    let c2 = MULTI_SPACE_RE.replace_all(&c1, " ");
    let trimmed = c2.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let processed = match max_len {
        Some(limit) => truncate_scrubbed_then_neutralize(trimmed, limit, true),
        None => sanitize_external_neutrality_text(&scrub_pii(trimmed)),
    };
    let collapsed = MULTI_SPACE_RE.replace_all(&processed, " ");
    collapsed.trim().to_string()
}

fn clean_primary_quote_text(val: Option<&Value>, max_len: Option<usize>) -> String {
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
    clean_primary_quote_str(&raw, max_len)
}

#[cfg(test)]
fn truncate_chars_with_ellipsis(text: &str, max_len: usize) -> String {
    truncate_scrubbed_then_neutralize(text, max_len, true)
}

fn truncate_chars(text: &str, max_len: usize) -> String {
    truncate_scrubbed_then_neutralize(text, max_len, false)
}

fn clean_custody_str(raw: &str, max_len: Option<usize>) -> String {
    let stripped = strip_invisible_and_nfkc(raw);
    let c1 = CTRL_CHARS_RE.replace_all(&stripped, " ");
    let c2 = MULTI_SPACE_RE.replace_all(&c1, " ");
    let trimmed = c2.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let scrubbed = scrub_pii(trimmed);
    let pre_neut = replace_alpha_bounded(&scrubbed, &HELD_GUILTY_CONTEMPT_RE, "held in contempt");
    let processed = match max_len {
        Some(limit) => truncate_scrubbed_then_neutralize(&pre_neut, limit, true),
        None => sanitize_external_neutrality_text(&pre_neut),
    };
    let collapsed = MULTI_SPACE_RE.replace_all(&processed, " ");
    collapsed.trim().to_string()
}

fn clean_custody_text(val: Option<&Value>, max_len: Option<usize>) -> String {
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
    clean_custody_str(&raw, max_len)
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

fn norm_search(text: &str) -> String {
    let s1 = strip_invisible_and_nfkc(text);
    let d = DASH_VARIANTS_RE.replace_all(&s1, "-");
    let qs = QUOTE_SINGLE_RE.replace_all(&d, "'");
    let qd = QUOTE_DOUBLE_RE.replace_all(&qs, "\"");
    let ctrl = CTRL_CHARS_RE.replace_all(&qd, " ");
    let collapsed = MULTI_SPACE_RE.replace_all(&ctrl, " ");
    collapsed.trim().to_lowercase()
}

fn is_valid_evidence_token(norm_tok: &str) -> bool {
    norm_tok.chars().count() >= 3 && norm_tok.chars().filter(|c| c.is_alphanumeric()).count() >= 2
}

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

        let step = norm_text[start..]
            .chars()
            .next()
            .map(|c| c.len_utf8())
            .unwrap_or(1);
        offset = start + step;
    }
    None
}

fn format_commas_digits(digits: &str) -> String {
    let (sign, unsigned) = match digits.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", digits),
    };
    let len = unsigned.len();
    let mut out = String::with_capacity(digits.len() + len / 3);
    out.push_str(sign);
    for (idx, ch) in unsigned.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn format_commas_u64(n: u64) -> String {
    format_commas_digits(&n.to_string())
}

fn format_commas_f64_2(v: f64) -> String {
    if !v.is_finite() {
        return "0.00".to_string();
    }
    let rounded = format!("{v:.2}");
    let Some((int_part, frac_part)) = rounded.split_once('.') else {
        return format_commas_digits(&rounded);
    };
    format!("{}.{}", format_commas_digits(int_part), frac_part)
}

fn format_inr_brief(amount: Option<f64>) -> String {
    let Some(a) = amount else {
        return "none recorded".to_string();
    };
    if !a.is_finite() || a <= 0.0 {
        return "none recorded".to_string();
    }
    if a >= 10_000_000.0 {
        return format!("INR {} Cr", format_commas_f64_2(a / 10_000_000.0));
    }
    if a >= 100_000.0 {
        return format!("INR {} L", format_commas_f64_2(a / 100_000.0));
    }
    format!("INR {}", format_commas_u64(a.round() as u64))
}

fn indian_fy_from_date(dt: Option<NaiveDate>, fallback_year: Option<i64>) -> String {
    if let Some(d) = dt {
        let fy_start = if d.month() >= 4 {
            d.year()
        } else {
            d.year() - 1
        };
        return format!("FY{}-{:02}", fy_start, (fy_start + 1).rem_euclid(100));
    }
    if let Some(y) = fallback_year {
        if (MIN_YEAR..=MAX_YEAR).contains(&y) {
            return format!("FY{}-{:02}", y, (y + 1).rem_euclid(100));
        }
    }
    "Unspecified".to_string()
}

fn parse_optional_nonneg_float(val: Option<&Value>) -> Option<f64> {
    let v = val?;
    let f = match v {
        Value::Null | Value::Bool(_) => return None,
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            trimmed.parse::<f64>().ok()?
        }
        _ => return None,
    };
    if !f.is_finite() || !(0.0..=MAX_COMPENSATION_INR).contains(&f) {
        return None;
    }
    let scaled = f * 100.0;
    if !scaled.is_finite() {
        return None;
    }
    let rounded = scaled.round() / 100.0;
    (rounded.is_finite() && (0.0..=MAX_COMPENSATION_INR).contains(&rounded)).then_some(rounded)
}

fn parse_optional_nonneg_int(val: Option<&Value>) -> Option<i64> {
    let v = val?;
    match v {
        Value::Null | Value::Bool(_) => None,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                return (0..=MAX_OVERRUN_DAYS).contains(&i).then_some(i);
            }
            if let Some(u) = n.as_u64() {
                return (u <= MAX_OVERRUN_DAYS as u64).then_some(u as i64);
            }
            if let Some(f) = n.as_f64() {
                if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= MAX_OVERRUN_DAYS as f64 {
                    return Some(f as i64);
                }
            }
            None
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            let parsed = trimmed.parse::<i64>().ok()?;
            (0..=MAX_OVERRUN_DAYS).contains(&parsed).then_some(parsed)
        }
        _ => None,
    }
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

fn positive_u32_strict(val: Option<&Value>) -> Option<u32> {
    match val {
        Some(Value::Number(n)) => n
            .as_i64()
            .filter(|&i| i > 0)
            .and_then(|i| u32::try_from(i).ok()),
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
        return String::new();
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

fn pool_has_archive_members(pool: &[&Record]) -> bool {
    pool.iter().any(|r| {
        r.get("archive_member")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty())
    })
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

fn apply_archive_member_filter<'a>(
    pool: &[&'a Record],
    archive_member: &str,
) -> (Vec<&'a Record>, bool) {
    let normalized_target = archive_member.trim().replace('\\', "/");
    let target = normalized_target.trim_start_matches(['.', '/']);
    if target.is_empty() {
        return (Vec::new(), true);
    }
    let tagged: Vec<&'a Record> = pool
        .iter()
        .copied()
        .filter(|r| {
            r.get("archive_member")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
        })
        .collect();
    if tagged.is_empty() {
        // Fail closed: caller explicitly requested an archive_member, but no archive metadata exists.
        return (Vec::new(), true);
    }
    let target_has_dir = target.contains('/');
    let suffix_match = format!("/{target}");
    let matched: Vec<&'a Record> = tagged
        .into_iter()
        .filter(|r| {
            let raw = r
                .get("archive_member")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .replace('\\', "/");
            let norm_raw = raw.trim_start_matches(['.', '/']);
            if norm_raw == target {
                true
            } else if !target_has_dir {
                norm_raw.ends_with(&suffix_match)
            } else {
                false
            }
        })
        .collect();
    if matched.is_empty() {
        (Vec::new(), true)
    } else {
        (matched, false)
    }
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

fn build_segments(pool: &[&Record], doc_role: &'static str) -> Vec<TextSegment> {
    let mut segments = Vec::new();
    for (idx, rec) in pool.iter().enumerate() {
        let raw_text = flatten_record_text(rec, 0);
        let norm_text = norm_search(&raw_text);
        if norm_text.is_empty() {
            continue;
        }
        let page_num = positive_u32_strict(rec.get("page"));
        let member = rec
            .get("archive_member")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| clean_custody_str(s, Some(160)))
            .unwrap_or_default();
        let base_loc = if let Some(pg) = page_num {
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
        let locator = if member.is_empty() {
            base_loc
        } else {
            format!("{member}:{base_loc}")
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
    let folded = strip_invisible_and_nfkc(raw_text);
    let c1 = CTRL_CHARS_RE.replace_all(&folded, " ");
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
    clean_primary_quote_str(&snippet, Some(window_chars + 16))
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

#[allow(clippy::too_many_arguments)]
fn evaluate_custody_overrun_rule(
    overrun_mechanism: &str,
    stage_1_acquittal_verified: bool,
    stage_2_continued_detention_verified: bool,
    stage_3_contempt_verified: bool,
    stage_4_release_verified: bool,
    overrun_days: Option<i64>,
    compensation_inr: Option<f64>,
    is_anchor_case: bool,
) -> (
    bool,
    &'static str,
    &'static str,
    Vec<String>,
    Severity,
    usize,
    &'static str,
) {
    let stages_verified_count = [
        stage_1_acquittal_verified,
        stage_2_continued_detention_verified,
        stage_3_contempt_verified,
        stage_4_release_verified,
    ]
    .into_iter()
    .filter(|&f| f)
    .count();

    if overrun_mechanism == "timely_release_or_compliant" {
        return (
            false,
            "",
            "",
            Vec::new(),
            Severity::Low,
            stages_verified_count,
            "compliant_control",
        );
    }

    let rule_triggered = overrun_mechanism_rule(overrun_mechanism);
    if rule_triggered.is_empty() {
        return (
            false,
            "",
            "",
            Vec::new(),
            Severity::Low,
            stages_verified_count,
            "institutional_record",
        );
    }

    // Contempt/overrun case mechanisms must be backed by grounded stage verification in
    // document bytes: require either verified continued detention (Stage 2) OR both a verified
    // release/acquittal order (Stage 1) and verified contempt/remedial action (Stage 3).
    let is_contempt_overrun_mech = matches!(
        overrun_mechanism,
        "post_acquittal_contempt_overrun" | "bail_or_release_order_contempt"
    );
    if is_contempt_overrun_mech
        && (stages_verified_count == 0
            || (!stage_2_continued_detention_verified
                && !(stage_1_acquittal_verified && stage_3_contempt_verified)))
    {
        return (
            false,
            "",
            "",
            Vec::new(),
            Severity::Low,
            stages_verified_count,
            "institutional_record",
        );
    }

    let chain_status = match stages_verified_count {
        4 => "full_4_stage_chain",
        3 => "partial_3_stage",
        _ => "institutional_record",
    };

    let signal_category: &'static str = match overrun_mechanism {
        "post_acquittal_contempt_overrun" => "post_acquittal_contempt_overrun",
        "bail_or_release_order_contempt" => "bail_or_release_order_contempt",
        "warrant_or_faster_transmission_delay" => "warrant_or_faster_transmission_delay",
        "statutory_commission_detention_finding" => "statutory_commission_detention_finding",
        "institutional_compliance_gap" => "institutional_compliance_gap",
        _ => "",
    };

    let mut triggered_rules = vec![rule_triggered.to_string()];
    if stages_verified_count == 4 {
        triggered_rules.push("P10-FULL-4-STAGE-CHAIN".to_string());
    }
    if stage_3_contempt_verified {
        triggered_rules.push("P10-CONTEMPT-ACTION-VERIFIED".to_string());
    }
    if let Some(d) = overrun_days {
        if d >= EXTREME_OVERRUN_DAYS {
            triggered_rules.push("P10-OVERRUN-GE-90D".to_string());
        } else if d >= SEVERE_OVERRUN_DAYS {
            triggered_rules.push("P10-OVERRUN-GE-30D".to_string());
        } else if d >= LONG_OVERRUN_DAYS {
            triggered_rules.push("P10-OVERRUN-GE-7D".to_string());
        }
    }
    let comp = compensation_inr
        .filter(|&c| c.is_finite() && c > 0.0)
        .unwrap_or(0.0);
    if comp > 0.0 {
        triggered_rules.push("P10-COMPENSATION-ORDERED".to_string());
    }
    if is_anchor_case {
        triggered_rules.push("P10-FLAGSHIP-ANCHOR-CASE".to_string());
    }

    let severity = if is_anchor_case
        || (overrun_mechanism == "post_acquittal_contempt_overrun"
            && stage_1_acquittal_verified
            && stage_2_continued_detention_verified
            && stage_3_contempt_verified)
        || overrun_days.is_some_and(|d| d >= SEVERE_OVERRUN_DAYS)
        || comp >= MAJOR_COMPENSATION_INR
    {
        Severity::Critical
    } else if matches!(
        overrun_mechanism,
        "post_acquittal_contempt_overrun"
            | "bail_or_release_order_contempt"
            | "statutory_commission_detention_finding"
    ) || stage_3_contempt_verified
        || overrun_days.is_some_and(|d| d >= LONG_OVERRUN_DAYS)
        || comp >= HIGH_COMPENSATION_INR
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
        stages_verified_count,
        chain_status,
    )
}

fn make_unevaluable(
    mut meta: Map<String, Value>,
    reason: &str,
    summary: String,
    case_key: &str,
) -> EngineOutput {
    let safe_case_key = clean_custody_str(case_key, Some(160));
    let safe_summary = clean_custody_str(&summary, Some(1200));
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
        amount_type: "custody_overrun_and_contempt".to_string(),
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

/// Run deterministic, fail-closed P10 post-acquittal detention overrun & contempt verification.
pub fn run_p10(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    let empty_map = Map::new();
    let spec = ctx
        .get("innocent_but_locked_up")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);

    let as_of_dt =
        parse_iso_date(ctx.get("as_of_date")).or_else(|| parse_iso_date(spec.get("as_of_date")));
    let as_of_iso = as_of_dt.map(|d| d.format("%Y-%m-%d").to_string());

    let mut meta = Map::new();
    meta.insert("as_of_date".into(), json!(as_of_iso));
    meta.insert("amount_type".into(), json!("custody_overrun_and_contempt"));
    meta.insert("unevaluable_count".into(), json!(0));

    let case_key = spec
        .get("case_key")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let safe_case_key = clean_custody_str(&case_key, Some(160));

    // Fail closed on primary or secondary SHA-256 verification failure or digest mismatch.
    if let Some(reason) = digest_gate_failure_reason(records, ctx) {
        let label = if safe_case_key.is_empty() {
            "unknown"
        } else {
            &safe_case_key
        };
        let msg = match reason {
            "primary_sha256_mismatch" => {
                format!("P10 unevaluable ({label}): primary document SHA-256 mismatch.")
            }
            "secondary_sha256_mismatch" => {
                format!("P10 unevaluable ({label}): secondary document SHA-256 mismatch.")
            }
            _ => format!("P10 unevaluable ({label}): artifact SHA-256 verification failed."),
        };
        return Ok(make_unevaluable(meta, reason, msg, &safe_case_key));
    }

    let expected_sha_early =
        value_as_nonempty_str(ctx.get("expected_sha256")).map(|s| s.to_ascii_lowercase());
    let observed_sha_early =
        value_as_nonempty_str(ctx.get("observed_sha256")).map(|s| s.to_ascii_lowercase());

    if records.is_empty() || spec.is_empty() || case_key.is_empty() {
        return Ok(make_unevaluable(
            meta,
            "missing_records_or_spec",
            "P10 unevaluable: missing official document payload or innocent_but_locked_up specification.".to_string(),
            &case_key,
        ));
    }

    let overrun_mechanism = spec
        .get("overrun_mechanism")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let portal_category = spec
        .get("portal_category")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let court_tier = spec
        .get("court_tier")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if !VALID_OVERRUN_MECHANISMS.contains(&overrun_mechanism.as_str())
        || !VALID_PORTAL_CATEGORIES.contains(&portal_category.as_str())
        || !VALID_COURT_TIERS.contains(&court_tier.as_str())
    {
        return Ok(make_unevaluable(
            meta,
            "invalid_taxonomy",
            format!(
                "P10 unevaluable ({case_key}): unrecognized overrun_mechanism, portal_category, or court_tier."
            ),
            &case_key,
        ));
    }

    let parse_dedup_evidence_tokens = |val: Option<&Value>| -> (Vec<String>, bool, bool) {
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
    };

    let (custody_tokens, custody_tokens_exceeded, custody_tokens_invalid) =
        parse_dedup_evidence_tokens(spec.get("custody_order_evidence_tokens"));
    let (contempt_tokens, contempt_tokens_exceeded, contempt_tokens_invalid) =
        parse_dedup_evidence_tokens(spec.get("contempt_or_outcome_evidence_tokens"));

    if custody_tokens_exceeded || contempt_tokens_exceeded {
        return Ok(make_unevaluable(
            meta,
            "too_many_evidence_tokens",
            format!(
                "P10 unevaluable ({case_key}): at most {MAX_EVIDENCE_TOKENS} distinct custody-order and contempt/outcome evidence tokens are allowed."
            ),
            &case_key,
        ));
    }

    if custody_tokens_invalid || contempt_tokens_invalid {
        return Ok(make_unevaluable(
            meta,
            "invalid_evidence_tokens",
            format!(
                "P10 unevaluable ({case_key}): evidence tokens must contain at least 3 characters and at least 2 alphanumeric characters."
            ),
            &case_key,
        ));
    }

    if custody_tokens.len() < MIN_EVIDENCE_TOKENS || contempt_tokens.len() < MIN_EVIDENCE_TOKENS {
        return Ok(make_unevaluable(
            meta,
            "insufficient_evidence_tokens",
            format!(
                "P10 unevaluable ({case_key}): at least {MIN_EVIDENCE_TOKENS} distinct custody-order and contempt/outcome evidence tokens are required."
            ),
            &case_key,
        ));
    }

    // Parse dates & fail closed on non-empty unparseable dates or impossible timelines.
    let is_present_field = |val: Option<&Value>| {
        val.is_some_and(|v| !v.is_null() && !matches!(v, Value::String(s) if s.trim().is_empty()))
    };
    let acq_dt = parse_iso_date(spec.get("acquittal_order_date"));
    let contempt_filing_dt = parse_iso_date(spec.get("contempt_filing_date"));
    let contempt_order_dt = parse_iso_date(spec.get("contempt_order_date"));
    let release_dt = parse_iso_date(spec.get("release_date"));
    let doc_dt = parse_iso_date(spec.get("document_date"));
    for (fname, parsed) in [
        ("acquittal_order_date", acq_dt),
        ("contempt_filing_date", contempt_filing_dt),
        ("contempt_order_date", contempt_order_dt),
        ("release_date", release_dt),
        ("document_date", doc_dt),
    ] {
        if is_present_field(spec.get(fname)) && parsed.is_none() {
            return Ok(make_unevaluable(
                meta,
                "invalid_dates",
                format!(
                    "P10 unevaluable ({case_key}): {fname} must be a valid YYYY-MM-DD date when provided."
                ),
                &case_key,
            ));
        }
    }

    let claimed_stage_1 = spec.get("stage_1_acquittal_verified") == Some(&Value::Bool(true));
    let claimed_stage_2 =
        spec.get("stage_2_continued_detention_verified") == Some(&Value::Bool(true));
    let claimed_stage_3 = spec.get("stage_3_contempt_verified") == Some(&Value::Bool(true));
    let claimed_stage_4 = spec.get("stage_4_release_verified") == Some(&Value::Bool(true));
    let claimed_release = spec
        .get("release_verified")
        .map_or(claimed_stage_4, |v| v == true);

    if let (Some(a), Some(r)) = (acq_dt, release_dt) {
        if r < a {
            return Ok(make_unevaluable(
                meta,
                "chronology_inconsistent",
                format!(
                    "P10 unevaluable ({case_key}): release_date precedes acquittal_order_date."
                ),
                &case_key,
            ));
        }
    }
    if let (Some(cf), Some(co)) = (contempt_filing_dt, contempt_order_dt) {
        if co < cf {
            return Ok(make_unevaluable(
                meta,
                "chronology_inconsistent",
                format!(
                    "P10 unevaluable ({case_key}): contempt_order_date precedes contempt_filing_date."
                ),
                &case_key,
            ));
        }
    }
    if claimed_stage_3 {
        if let (Some(a), Some(cf)) = (acq_dt, contempt_filing_dt) {
            if cf < a {
                return Ok(make_unevaluable(
                    meta,
                    "chronology_inconsistent",
                    format!(
                        "P10 unevaluable ({case_key}): contempt_filing_date ({}) precedes acquittal_order_date ({}).",
                        cf.format("%Y-%m-%d"),
                        a.format("%Y-%m-%d")
                    ),
                    &case_key,
                ));
            }
        }
        if let (Some(a), Some(co)) = (acq_dt, contempt_order_dt) {
            if co < a {
                return Ok(make_unevaluable(
                    meta,
                    "chronology_inconsistent",
                    format!(
                        "P10 unevaluable ({case_key}): contempt_order_date ({}) precedes acquittal_order_date ({}).",
                        co.format("%Y-%m-%d"),
                        a.format("%Y-%m-%d")
                    ),
                    &case_key,
                ));
            }
        }
    }
    if let Some(aod) = as_of_dt {
        let dated_fields: [(&str, Option<NaiveDate>); 5] = [
            ("document_date", doc_dt),
            ("acquittal_order_date", acq_dt),
            ("contempt_filing_date", contempt_filing_dt),
            ("contempt_order_date", contempt_order_dt),
            ("release_date", release_dt),
        ];
        for (fname, d_opt) in dated_fields {
            if let Some(d) = d_opt {
                if d > aod {
                    return Ok(make_unevaluable(
                        meta,
                        "date_after_as_of_date",
                        format!(
                            "P10 unevaluable ({case_key}): {fname} ({}) exceeds audit as_of_date ({}).",
                            d.format("%Y-%m-%d"),
                            aod.format("%Y-%m-%d")
                        ),
                        &case_key,
                    ));
                }
            }
        }
    }

    let overrun_days_raw = spec.get("overrun_days");
    let explicit_overrun_days = parse_optional_nonneg_int(overrun_days_raw);
    if is_present_field(overrun_days_raw) && explicit_overrun_days.is_none() {
        return Ok(make_unevaluable(
            meta,
            "invalid_overrun_days",
            format!(
                "P10 unevaluable ({safe_case_key}): overrun_days must be a valid non-negative integer within 0..={MAX_OVERRUN_DAYS} when provided."
            ),
            &safe_case_key,
        ));
    }
    let comp_raw = spec.get("compensation_inr");
    let explicit_compensation_inr = parse_optional_nonneg_float(comp_raw);
    if is_present_field(comp_raw) && explicit_compensation_inr.is_none() {
        return Ok(make_unevaluable(
            meta,
            "invalid_compensation_inr",
            format!(
                "P10 unevaluable ({safe_case_key}): compensation_inr must be a finite non-negative amount within 0..={MAX_COMPENSATION_INR:.0} when provided."
            ),
            &safe_case_key,
        ));
    }
    let derived_overrun_days = match (acq_dt, release_dt) {
        (Some(a), Some(r)) => Some((r - a).num_days().max(0)),
        _ => None,
    };
    let contradiction_overrun_days = match (explicit_overrun_days, derived_overrun_days) {
        (Some(e), Some(d)) => Some(e.max(d)),
        (Some(e), None) => Some(e),
        (None, Some(d)) => Some(d),
        (None, None) => None,
    };

    // Never clear timely_release_or_compliant when overrun_days > 1, stage_2, stage_3 contempt, or compensation > 0 is set.
    if overrun_mechanism == "timely_release_or_compliant"
        && (contradiction_overrun_days.is_some_and(|d| d > 1)
            || claimed_stage_2
            || claimed_stage_3
            || explicit_compensation_inr.is_some_and(|c| c > 0.0))
    {
        return Ok(make_unevaluable(
            meta,
            "contradictory_compliant_spec",
            format!(
                "P10 unevaluable ({case_key}): timely_release_or_compliant conflicts with custody overrun > 1 day, continued detention/contempt, or claimed compensation."
            ),
            &case_key,
        ));
    }

    let (mut primary_records, mut secondary_records, sec_sha_from_recs) =
        split_primary_and_secondary(records);

    let expected_sec_sha_early =
        value_as_nonempty_str(ctx.get("secondary_expected_sha256")).map(|s| s.to_ascii_lowercase());

    let selector_val = spec.get("record_selector");
    if let Some(sv) = selector_val {
        if !sv.is_null() && !sv.is_object() {
            return Ok(make_unevaluable(
                meta,
                "invalid_record_selector",
                format!(
                    "P10 unevaluable ({case_key}): record_selector must be an object when provided."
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
            format!("P10 unevaluable ({case_key}): invalid secondary document role."),
            &case_key,
        ));
    };

    // Apply optional archive_member filter (filter secondary_records independently even when primary_records is NOT an archive).
    let archive_member = value_as_nonempty_str(selector.get("archive_member")).unwrap_or_default();
    let secondary_archive_member =
        value_as_nonempty_str(selector.get("secondary_archive_member")).unwrap_or_default();
    if !archive_member.is_empty() {
        let pri_is_arc = pool_has_archive_members(&primary_records);
        let sec_is_arc = pool_has_archive_members(&secondary_records);
        if pri_is_arc {
            let (filtered_pri, pri_arc_fail) =
                apply_archive_member_filter(&primary_records, &archive_member);
            if !pri_arc_fail {
                primary_records = filtered_pri;
            } else if sec_is_arc && secondary_archive_member.is_empty() {
                let (filtered_sec, sec_arc_fail) =
                    apply_archive_member_filter(&secondary_records, &archive_member);
                if !sec_arc_fail {
                    secondary_records = filtered_sec;
                } else {
                    return Ok(make_unevaluable(
                        meta,
                        "archive_member_not_found",
                        format!(
                            "P10 unevaluable ({case_key}): archive_member '{archive_member}' not found in verified archive."
                        ),
                        &case_key,
                    ));
                }
            } else {
                return Ok(make_unevaluable(
                    meta,
                    "archive_member_not_found",
                    format!(
                        "P10 unevaluable ({case_key}): archive_member '{archive_member}' not found in verified archive."
                    ),
                    &case_key,
                ));
            }
        } else if sec_is_arc && secondary_archive_member.is_empty() {
            let (filtered_sec, sec_arc_fail) =
                apply_archive_member_filter(&secondary_records, &archive_member);
            if !sec_arc_fail {
                secondary_records = filtered_sec;
            } else {
                return Ok(make_unevaluable(
                    meta,
                    "archive_member_not_found",
                    format!(
                        "P10 unevaluable ({case_key}): archive_member '{archive_member}' not found in secondary archive."
                    ),
                    &case_key,
                ));
            }
        } else {
            return Ok(make_unevaluable(
                meta,
                "archive_member_not_found",
                format!(
                    "P10 unevaluable ({case_key}): archive_member '{archive_member}' requested, but loaded records contain no archive_member metadata."
                ),
                &case_key,
            ));
        }
    }

    if !secondary_archive_member.is_empty() {
        if secondary_records.is_empty() {
            return Ok(make_unevaluable(
                meta,
                "secondary_archive_member_not_found",
                format!(
                    "P10 unevaluable ({case_key}): secondary_archive_member '{secondary_archive_member}' requested without secondary records."
                ),
                &case_key,
            ));
        }
        let (filtered_sec_arc, sec_arc_only_fail) =
            apply_archive_member_filter(&secondary_records, &secondary_archive_member);
        if sec_arc_only_fail {
            return Ok(make_unevaluable(
                meta,
                "secondary_archive_member_not_found",
                format!(
                    "P10 unevaluable ({case_key}): secondary_archive_member '{secondary_archive_member}' not found in secondary archive."
                ),
                &case_key,
            ));
        }
        secondary_records = filtered_sec_arc;
    }

    // Apply structured record selector when match_field / match_value are specified.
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
                "P10 unevaluable ({case_key}): record_selector must provide non-empty match_field and match_value together."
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
                        "P10 unevaluable ({case_key}): record_selector matched 0 rows in primary document bytes."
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
                        "P10 unevaluable ({case_key}): record_selector matched 0 rows in secondary document bytes."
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
                    "P10 unevaluable ({case_key}): record_selector matched 0 rows in verified document bytes."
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
                "P10 unevaluable ({case_key}): configured secondary document failed to load (0 secondary records)."
            ),
            &case_key,
        ));
    }

    let order_page_hint = positive_u32_strict(selector.get("order_page"));
    let contempt_page_hint = positive_u32_strict(selector.get("contempt_page"));

    // In corroborating mode cite one document for each claim. The reverse
    // checks below ensure each can independently substantiate both claims.
    let (custody_segments, contempt_segments): (&[TextSegment], &[TextSegment]) =
        if has_secondary && secondary_role == "acquittal_order_document" {
            (&secondary_segments, &primary_segments)
        } else if has_secondary {
            (&primary_segments, &secondary_segments)
        } else {
            (&primary_segments, &primary_segments)
        };

    let custody_ver = verify_evidence_tokens(&custody_tokens, custody_segments, order_page_hint);
    let contempt_ver =
        verify_evidence_tokens(&contempt_tokens, contempt_segments, contempt_page_hint);
    let custody_uses_secondary = custody_ver.best_doc_role == "secondary";
    let contempt_uses_secondary = contempt_ver.best_doc_role == "secondary";

    if custody_ver.total_chars < MIN_READABLE_DOC_CHARS
        || contempt_ver.total_chars < MIN_READABLE_DOC_CHARS
    {
        meta.insert("custody_chars".into(), json!(custody_ver.total_chars));
        meta.insert("contempt_chars".into(), json!(contempt_ver.total_chars));
        return Ok(make_unevaluable(
            meta,
            "unreadable_or_empty_document",
            format!(
                "P10 unevaluable ({case_key}): official document lacks machine-readable text (<{MIN_READABLE_DOC_CHARS} chars)."
            ),
            &case_key,
        ));
    }

    if !custody_ver.all_matched || !contempt_ver.all_matched {
        let safe_missing_custody: Vec<String> = custody_ver
            .missing_tokens
            .iter()
            .map(|t| clean_primary_quote_str(t, Some(120)))
            .collect();
        let safe_missing_contempt: Vec<String> = contempt_ver
            .missing_tokens
            .iter()
            .map(|t| clean_primary_quote_str(t, Some(120)))
            .collect();
        meta.insert("missing_custody_tokens".into(), json!(safe_missing_custody));
        meta.insert(
            "missing_contempt_tokens".into(),
            json!(safe_missing_contempt),
        );
        return Ok(make_unevaluable(
            meta,
            "evidence_tokens_not_verified",
            format!(
                "P10 unevaluable ({safe_case_key}): downloaded official bytes did not verify all required evidence tokens (missing custody_order={}, missing contempt_or_outcome={}).",
                custody_ver.missing_tokens.len(),
                contempt_ver.missing_tokens.len(),
            ),
            &safe_case_key,
        ));
    }

    if has_secondary && secondary_role == "corroborating_record" {
        let pri_hit = verify_evidence_tokens(&contempt_tokens, &primary_segments, None).all_matched;
        let sec_hit =
            verify_evidence_tokens(&custody_tokens, &secondary_segments, None).all_matched;
        if !pri_hit || !sec_hit {
            meta.insert("primary_corroborated".into(), json!(pri_hit));
            meta.insert("secondary_corroborated".into(), json!(sec_hit));
            return Ok(make_unevaluable(
                meta,
                "secondary_document_uncorroborated",
                format!(
                    "P10 unevaluable ({case_key}): each corroborating document must contain both sets of required evidence tokens."
                ),
                &case_key,
            ));
        }
    }

    // Ground each claimed stage (1..4) to an actual passage in the verified document bytes
    // rather than trusting predeclared boolean flags in the task manifest.
    let all_stage_segments: Vec<TextSegment> = custody_segments
        .iter()
        .cloned()
        .chain(contempt_segments.iter().cloned())
        .collect();
    let s1_ev = verify_stage_passage(
        1,
        claimed_stage_1,
        &parse_stage_tokens(spec, "stage_1_evidence_tokens"),
        custody_segments,
        order_page_hint,
        acq_dt,
    );
    let s2_ev = verify_stage_passage(
        2,
        claimed_stage_2,
        &parse_stage_tokens(spec, "stage_2_evidence_tokens"),
        &all_stage_segments,
        contempt_page_hint.or(order_page_hint),
        acq_dt,
    );
    let s3_ev = verify_stage_passage(
        3,
        claimed_stage_3,
        &parse_stage_tokens(spec, "stage_3_evidence_tokens"),
        contempt_segments,
        contempt_page_hint,
        acq_dt,
    );
    let s4_tokens = parse_stage_tokens(spec, "stage_4_evidence_tokens");
    let mut s4_ev = verify_stage_passage(
        4,
        claimed_stage_4 || claimed_release,
        &s4_tokens,
        &all_stage_segments,
        contempt_page_hint,
        acq_dt,
    );

    let stage_1 = s1_ev.verified;
    let stage_2 = s2_ev.verified;
    let stage_3 = s3_ev.verified;
    let release_verified = s4_ev.verified && claimed_release;
    if !s4_ev.verified && claimed_stage_4 {
        s4_ev = verify_passage(
            4,
            true,
            &s4_tokens,
            &all_stage_segments,
            contempt_page_hint,
            acq_dt,
            &RELEASE_REMEDY,
            true,
        );
    }
    let stage_4 = s4_ev.verified && claimed_stage_4;
    let unverified_claimed_stages: Vec<u8> = [&s1_ev, &s2_ev, &s3_ev, &s4_ev]
        .iter()
        .filter(|ev| ev.claimed && !ev.verified)
        .map(|ev| ev.stage)
        .collect();
    let stage_passages_json = json!({
        "stage_1_order": {
            "claimed": s1_ev.claimed,
            "verified": stage_1,
            "locator": s1_ev.locator,
            "excerpt": s1_ev.excerpt,
            "matched_cue": s1_ev.matched_cue,
        },
        "stage_2_continued_detention": {
            "claimed": s2_ev.claimed,
            "verified": stage_2,
            "locator": s2_ev.locator,
            "excerpt": s2_ev.excerpt,
            "matched_cue": s2_ev.matched_cue,
        },
        "stage_3_contempt_or_action": {
            "claimed": s3_ev.claimed,
            "verified": stage_3,
            "locator": s3_ev.locator,
            "excerpt": s3_ev.excerpt,
            "matched_cue": s3_ev.matched_cue,
        },
        "stage_4_release_outcome": {
            "claimed": s4_ev.claimed,
            "verified": stage_4,
            "locator": s4_ev.locator,
            "excerpt": s4_ev.excerpt,
            "matched_cue": s4_ev.matched_cue,
        },
    });
    let verified_order_dt =
        acq_dt.filter(|&date| stage_1 && order_date_is_documented(custody_segments, date));
    let claimed_release_date_iso = release_dt.map(|d| d.format("%Y-%m-%d").to_string());
    let observed_release_dates = if release_verified {
        extract_explicit_release_dates(&all_stage_segments, acq_dt)
    } else {
        Vec::new()
    };
    let (release_date_iso, release_date_verified, unverified_release_date_claimed) =
        if !release_verified {
            (None, false, claimed_release_date_iso)
        } else if let Some(spec_rel) = release_dt {
            if acq_dt.is_some_and(|a| spec_rel < a) {
                (None, false, claimed_release_date_iso)
            } else if observed_release_dates.contains(&spec_rel) {
                (claimed_release_date_iso, true, None)
            } else {
                // F001: when extract_explicit_release_dates is empty (or omits spec_rel),
                // never infer verified_in_doc = true from `Some(spec_rel) != doc_dt`.
                (None, false, claimed_release_date_iso)
            }
        } else {
            (None, false, claimed_release_date_iso)
        };
    let effective_release_dt = if release_date_iso.is_some() {
        release_dt
    } else {
        None
    };
    // "Remained in detention until the release order dated ..." documents
    // time in custody through that date. It cannot certify physical release.
    let detention_end = effective_release_dt.or_else(|| {
        release_dt.filter(|&date| {
            stage_2 && stage_4 && detention_through_order(&all_stage_segments, date)
        })
    });
    let documented_interval = verified_order_dt.zip(detention_end);

    // Never emit or synthesize an overrun day count unless continued detention (Stage 2) was
    // grounded in document bytes and the claimed duration is itself grounded in verified bytes.
    // Note: checking `explicit_overrun_days` (not `spec.get("overrun_days").is_none()`) also
    // fixes the JSON `null` bug where `"overrun_days": null` bypassed the guard.
    let (overrun_days, overrun_days_verified, unverified_overrun_days_claimed) =
        match explicit_overrun_days {
            Some(0) => {
                let interval_conflict = documented_interval
                    .is_some_and(|(o, r)| (r - o).num_days() != 0)
                    || derived_overrun_days.is_some_and(|d| d != 0);
                let compliant_zero_supported = overrun_mechanism == "timely_release_or_compliant"
                    && !stage_2
                    && !all_stage_segments.is_empty();
                if !stage_2
                    && !interval_conflict
                    && (compliant_zero_supported
                        || verify_overrun_days_in_segments(
                            0,
                            &all_stage_segments,
                            documented_interval,
                        ))
                {
                    (Some(0), true, None)
                } else {
                    (None, false, Some(0))
                }
            }
            Some(d) if stage_2 => {
                if derived_overrun_days.is_some_and(|derived| (d - derived).abs() > 1) {
                    (None, false, Some(d))
                } else if verify_overrun_days_in_segments(
                    d,
                    &all_stage_segments,
                    documented_interval,
                ) {
                    (Some(d), true, None)
                } else {
                    (None, false, Some(d))
                }
            }
            Some(d) => (None, false, Some(d)),
            None => (None, false, None),
        };

    // Clean & neutralize metadata fields.
    let case_title = {
        let s = clean_custody_text(spec.get("case_title"), Some(200));
        if s.is_empty() {
            "Custody Release Compliance Record".to_string()
        } else {
            s
        }
    };
    let state_ut = {
        let cleaned = clean_custody_text(spec.get("state_ut"), Some(80));
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    };
    let mut jurisdiction = {
        let s = clean_custody_text(spec.get("jurisdiction"), Some(120));
        if s.is_empty() {
            clean_custody_text(ctx.get("jurisdiction"), Some(120))
        } else {
            s
        }
    };
    if jurisdiction.is_empty() {
        jurisdiction = match &state_ut {
            Some(st) => format!("State:{st}"),
            None => "Union of India".to_string(),
        };
    }

    let year = spec
        .get("year")
        .and_then(|v| v.as_i64())
        .filter(|&y| (MIN_YEAR..=MAX_YEAR).contains(&y))
        .unwrap_or_else(|| {
            doc_dt
                .map(|d| d.year() as i64)
                .or_else(|| contempt_order_dt.map(|d| d.year() as i64))
                .unwrap_or(2025)
        });

    let document_date_iso = doc_dt.map(|d| d.format("%Y-%m-%d").to_string());
    let document_ref = {
        let s = clean_custody_text(spec.get("document_ref"), Some(200));
        if s.is_empty() {
            case_title.clone()
        } else {
            s
        }
    };

    let acquittal_order_date_iso = verified_order_dt.map(|d| d.format("%Y-%m-%d").to_string());
    let acquittal_court = {
        let s = clean_custody_text(spec.get("acquittal_court"), Some(200));
        if s.is_empty() {
            "Competent Court".to_string()
        } else {
            s
        }
    };
    let acquittal_case_number = {
        let s = clean_custody_text(spec.get("acquittal_case_number"), Some(140));
        if s.is_empty() {
            truncate_chars(&document_ref, 120)
        } else {
            s
        }
    };
    let mut acquittal_order_type = spec
        .get("acquittal_order_type")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "acquittal".to_string());
    if !VALID_ACQUITTAL_ORDER_TYPES.contains(&acquittal_order_type.as_str()) {
        acquittal_order_type = "acquittal".to_string();
    }
    let acquittal_quote = clean_primary_quote_text(spec.get("acquittal_quote"), Some(450));

    let prison_name = {
        let s = clean_custody_text(spec.get("prison_name"), Some(180));
        if s.is_empty() {
            "Prison / Correctional Authority".to_string()
        } else {
            s
        }
    };
    let custody_authority = {
        let s = clean_custody_text(spec.get("custody_authority"), Some(200));
        let s = if s.is_empty() {
            clean_custody_text(ctx.get("official_publisher"), Some(200))
        } else {
            s
        };
        if s.is_empty() {
            prison_name.clone()
        } else {
            s
        }
    };
    let non_release_reason = clean_custody_text(spec.get("non_release_reason"), Some(360));

    let contempt_case_number = {
        let s = clean_custody_text(spec.get("contempt_case_number"), Some(140));
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };
    let contempt_court = {
        let s = clean_custody_text(spec.get("contempt_court"), Some(200));
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };
    let contempt_filing_date_iso = contempt_filing_dt.map(|d| d.format("%Y-%m-%d").to_string());
    let contempt_order_date_iso = contempt_order_dt.map(|d| d.format("%Y-%m-%d").to_string());
    let contempt_quote = {
        let s = clean_primary_quote_text(spec.get("contempt_quote"), Some(450));
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };

    // Construct the public interval only from the evidence used above.
    let overrun_window = match (stage_2, overrun_days, documented_interval) {
        (true, Some(days), Some((order, end))) => format!("{order} to {end} ({days} days)"),
        (true, Some(days), None) => format!("{days} days documented"),
        _ => format!("CY {year} compliance record"),
    };
    let observed_release_dates_iso: Vec<String> = observed_release_dates
        .iter()
        .map(|d| d.format("%Y-%m-%d").to_string())
        .collect();
    // F004: Require documentary verification in retrieved bytes before certifying compensation_inr
    // (never auto-verify 0.0 without documentary proof).
    let (compensation_inr, compensation_inr_verified, unverified_compensation_inr_claimed) =
        match explicit_compensation_inr {
            Some(c) => {
                if c > 0.0 && verify_compensation_inr_in_segments(c, &all_stage_segments) {
                    (Some(c), true, None)
                } else {
                    (None, false, Some(c))
                }
            }
            None => (None, false, None),
        };
    let audited_inr = clamp_nonneg_finite(compensation_inr.unwrap_or(0.0));
    let supplied_direction =
        clean_primary_quote_text(spec.get("judicial_direction_summary"), Some(600));
    let has_unverified_amount = |text: &str| -> bool {
        let verified_paise = compensation_inr
            .filter(|&c| compensation_inr_verified && c.is_finite() && c > 0.0)
            .map(|c| (c * 100.0).round());
        let amount_is_verified = |val: f64| {
            verified_paise.is_some_and(|vp| val.is_finite() && (val * 100.0).round() == vp)
        };
        for caps in CURRENCY_AMOUNT_RE.captures_iter(text) {
            let base = caps
                .get(1)
                .or_else(|| caps.get(3))
                .and_then(|m| parse_decimal(m.as_str()));
            let unit = caps.get(2).or_else(|| caps.get(4)).map(|m| m.as_str());
            if !base.is_some_and(|v| amount_is_verified(v * unit_multiplier(unit))) {
                return true;
            }
        }
        for caps in WORD_UNIT_AMOUNT_RE.captures_iter(text) {
            let base = caps
                .get(1)
                .and_then(|w| parse_indian_word_number(w.as_str()));
            let unit = caps.get(2).map(|u| u.as_str());
            if !base.is_some_and(|v| amount_is_verified(v * unit_multiplier(unit))) {
                return true;
            }
        }
        false
    };
    let rejected_claims = unverified_compensation_inr_claimed.is_some()
        || unverified_release_date_claimed.is_some()
        || (claimed_release && !release_verified)
        || unverified_overrun_days_claimed.is_some();
    let use_document_text = rejected_claims
        || [
            &acquittal_quote,
            &non_release_reason,
            contempt_quote.as_deref().unwrap_or_default(),
            &supplied_direction,
        ]
        .into_iter()
        .any(&has_unverified_amount);
    // Public prose and citation fallbacks must obey the same rejection as the
    // evidence fields. Never wipe verified non_release_reason on verified
    // compensation or release-order-only cases when the reason itself has no
    // unverified currency figure or rejected duration claim.
    let acquittal_quote = if !stage_1 {
        String::new()
    } else if rejected_claims || has_unverified_amount(&acquittal_quote) {
        s1_ev.excerpt.clone().unwrap_or_default()
    } else {
        acquittal_quote
    };
    let non_release_reason = if !stage_2 {
        String::new()
    } else if unverified_compensation_inr_claimed.is_some()
        || unverified_overrun_days_claimed.is_some()
        || has_unverified_amount(&non_release_reason)
    {
        if has_unverified_amount(&non_release_reason) {
            String::new()
        } else {
            s2_ev.excerpt.clone().unwrap_or_default()
        }
    } else {
        non_release_reason
    };
    let contempt_quote = if !stage_3 {
        None
    } else if rejected_claims
        || contempt_quote
            .as_deref()
            .is_some_and(&has_unverified_amount)
    {
        s3_ev.excerpt.clone()
    } else {
        contempt_quote
    };
    let judicial_direction_summary =
        if rejected_claims || has_unverified_amount(&supplied_direction) {
            s4_ev
                .excerpt
                .clone()
                .or_else(|| s3_ev.excerpt.clone())
                .unwrap_or_default()
        } else {
            supplied_direction
        };
    let statutory_anchor = {
        let s = clean_custody_text(spec.get("statutory_anchor"), Some(240));
        if s.is_empty() {
            "Constitution of India Art. 21; Contempt of Courts Act 1971 Sec. 2(b)/12; SC FASTER Guidelines"
                .to_string()
        } else {
            s
        }
    };
    let is_anchor_case = spec.get("is_anchor_case") == Some(&Value::Bool(true));

    let (
        mut flagged,
        rule_triggered,
        signal_category,
        triggered_rules,
        severity,
        stages_verified_count,
        chain_status,
    ) = evaluate_custody_overrun_rule(
        &overrun_mechanism,
        stage_1,
        stage_2,
        stage_3,
        stage_4,
        overrun_days,
        compensation_inr,
        is_anchor_case,
    );

    // EI-07: Non-contempt mechanisms with 0 verified stages still require grounded domain-specific
    // documentary cues in retrieved document bytes (never flag unrelated documents).
    if flagged && stages_verified_count == 0 {
        let domain_grounded = match overrun_mechanism.as_str() {
            "warrant_or_faster_transmission_delay" => all_stage_segments
                .iter()
                .any(|s| WARRANT_FASTER_CUE_RE.is_match(&strip_invisible_and_nfkc(&s.raw_text))),
            "statutory_commission_detention_finding" => all_stage_segments.iter().any(|s| {
                STATUTORY_COMMISSION_CUE_RE.is_match(&strip_invisible_and_nfkc(&s.raw_text))
            }),
            "institutional_compliance_gap" => all_stage_segments.iter().any(|s| {
                INSTITUTIONAL_CUSTODY_CUE_RE.is_match(&strip_invisible_and_nfkc(&s.raw_text))
            }),
            _ => false,
        };
        if !domain_grounded {
            flagged = false;
        }
    }

    let safe_custody_tokens: Vec<String> = custody_ver
        .matched_tokens
        .iter()
        .map(|t| clean_primary_quote_str(t, Some(120)))
        .collect();
    let safe_contempt_tokens: Vec<String> = contempt_ver
        .matched_tokens
        .iter()
        .map(|t| clean_primary_quote_str(t, Some(120)))
        .collect();

    if !flagged {
        if overrun_mechanism != "timely_release_or_compliant" {
            meta.insert("overrun_mechanism".into(), json!(overrun_mechanism));
            meta.insert("portal_category".into(), json!(portal_category));
            meta.insert("court_tier".into(), json!(court_tier));
            meta.insert("chain_status".into(), json!(chain_status));
            meta.insert("stages_verified_count".into(), json!(stages_verified_count));
            meta.insert("stage_passages".into(), stage_passages_json);
            meta.insert(
                "unverified_claimed_stages".into(),
                json!(unverified_claimed_stages),
            );
            meta.insert("stage_1_acquittal_verified".into(), json!(stage_1));
            meta.insert(
                "stage_2_continued_detention_verified".into(),
                json!(stage_2),
            );
            meta.insert("stage_3_contempt_verified".into(), json!(stage_3));
            meta.insert("stage_4_release_verified".into(), json!(stage_4));
            meta.insert("release_verified".into(), json!(release_verified));
            meta.insert("overrun_days".into(), json!(overrun_days));
            meta.insert("overrun_days_verified".into(), json!(overrun_days_verified));
            return Ok(make_unevaluable(
                meta,
                "unverified_custody_stages",
                format!(
                    "P10 unevaluable ({case_key}): {overrun_mechanism} requires grounded stage verification in official document bytes (verified {stages_verified_count}/4 stages; stage_2={stage_2}, stage_3={stage_3})."
                ),
                &case_key,
            ));
        }
        // Cross-check timely_release_or_compliant against verified compensation > 0 and any
        // unnegated Stage 2 (continued detention) or Stage 3 (contempt/compensation) passages in bytes.
        let doc_has_stage_2 = verify_stage_passage(
            2,
            true,
            &[],
            &all_stage_segments,
            contempt_page_hint.or(order_page_hint),
            acq_dt,
        )
        .verified;
        let doc_has_stage_3 = verify_stage_passage(
            3,
            true,
            &[],
            &all_stage_segments,
            contempt_page_hint.or(order_page_hint),
            acq_dt,
        )
        .verified;
        let doc_order_dt = verified_order_dt.or(acq_dt);
        let doc_release_overrun = doc_order_dt.is_some_and(|odt| {
            extract_explicit_release_dates(&all_stage_segments, Some(odt))
                .into_iter()
                .any(|rel_dt| (rel_dt - odt).num_days() > 1)
        });
        if compensation_inr.is_some_and(|c| c > 0.0)
            || doc_has_stage_2
            || doc_has_stage_3
            || doc_release_overrun
        {
            meta.insert(
                "contradicting_stage_2_detected".into(),
                json!(doc_has_stage_2),
            );
            meta.insert(
                "contradicting_stage_3_detected".into(),
                json!(doc_has_stage_3),
            );
            meta.insert(
                "contradicting_release_overrun_detected".into(),
                json!(doc_release_overrun),
            );
            meta.insert("compensation_inr".into(), json!(compensation_inr));
            return Ok(make_unevaluable(
                meta,
                "contradictory_compliant_spec",
                format!(
                    "P10 unevaluable ({case_key}): timely_release_or_compliant conflicts with verified continued detention, release overrun > 1 day, contempt/remedial passage, or ordered compensation in official document bytes."
                ),
                &case_key,
            ));
        }

        let cleared_summary = clean_custody_str(
            &format!(
                "P10 cleared ({safe_case_key}, timely_release_or_compliant): {case_title} ({jurisdiction}, {year}) — primary record ({document_ref}) verified in official bytes with compliant custody release / benchmark outcome: {judicial_direction_summary}"
            ),
            Some(1200),
        );
        meta.insert(
            "verdict".into(),
            json!("cleared_timely_release_or_compliant"),
        );
        meta.insert("case_key".into(), json!(safe_case_key));
        meta.insert("overrun_mechanism".into(), json!(overrun_mechanism));
        meta.insert("portal_category".into(), json!(portal_category));
        meta.insert("court_tier".into(), json!(court_tier));
        meta.insert("chain_status".into(), json!(chain_status));
        meta.insert("stages_verified_count".into(), json!(stages_verified_count));
        meta.insert(
            "custody_order_tokens_matched".into(),
            json!(safe_custody_tokens),
        );
        meta.insert(
            "contempt_or_outcome_tokens_matched".into(),
            json!(safe_contempt_tokens),
        );
        meta.insert("unevaluable_count".into(), json!(0));
        meta.insert("omitted_leads".into(), json!(0));
        meta.insert("summary".into(), json!(cleared_summary));
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 1,
            unevaluable_count: 0,
            monetary_audited_inr: audited_inr,
            omitted_leads: 0,
            amount_type: "custody_overrun_and_contempt".to_string(),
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
    let expected_sha = expected_sha_early.or(observed_sha_early);
    let expected_sec_sha = expected_sec_sha_early
        .or_else(|| {
            value_as_nonempty_str(ctx.get("secondary_observed_sha256"))
                .or_else(|| value_as_nonempty_str(ctx.get("secondary_sha256")))
                .map(|s| s.to_ascii_lowercase())
        })
        .or(sec_sha_from_recs);
    let official_publisher = {
        let s = clean_custody_text(ctx.get("official_publisher"), Some(200));
        if s.is_empty() {
            acquittal_court.clone()
        } else {
            s
        }
    };

    let (custody_url, custody_sha) = if custody_uses_secondary {
        if !secondary_url.is_empty() {
            (secondary_url.clone(), expected_sec_sha.clone())
        } else {
            (String::new(), None)
        }
    } else if !retrieval_url.is_empty() {
        (retrieval_url.clone(), expected_sha.clone())
    } else {
        (landing_url.clone(), None)
    };
    let (contempt_url, contempt_sha) = if contempt_uses_secondary {
        if !secondary_url.is_empty() {
            (secondary_url.clone(), expected_sec_sha.clone())
        } else {
            (String::new(), None)
        }
    } else if !retrieval_url.is_empty() {
        (retrieval_url.clone(), expected_sha.clone())
    } else {
        (landing_url.clone(), None)
    };

    let section_hint = clean_custody_text(selector.get("section_hint"), Some(120));
    let custody_locator = if section_hint.is_empty() {
        custody_ver.best_locator.clone()
    } else {
        format!("{}; {section_hint}", custody_ver.best_locator)
    };
    let contempt_locator = if section_hint.is_empty() {
        contempt_ver.best_locator.clone()
    } else {
        format!("{}; {section_hint}", contempt_ver.best_locator)
    };
    let source_locator = format!("order={custody_locator} | outcome={contempt_locator}");

    let mech_label = mechanism_display(&overrun_mechanism, stage_3);
    let overrun_tag = match overrun_days {
        Some(d) if d > 0 => format!(" (+{d}d)"),
        _ => String::new(),
    };
    let lead_title = clean_custody_str(
        &format!(
            "Custody Release Compliance Observation ({mech_label}){overrun_tag}: {case_title}"
        ),
        Some(195),
    );

    let acq_date_label = acquittal_order_date_iso
        .clone()
        .unwrap_or_else(|| year.to_string());
    let stage1_clause = if stage_1 {
        format!(
            "Stage 1 (Order): {acquittal_court} ({acquittal_case_number}, {acq_date_label}) — {acquittal_quote}"
        )
    } else {
        format!(
            "Stage 1 (Order): {acquittal_court} ({acquittal_case_number}, {acq_date_label}) — acquittal/release order not verified in document bytes."
        )
    };
    let stage2_reason_part = if non_release_reason.is_empty() {
        String::new()
    } else {
        format!("; recorded reason: {non_release_reason}")
    };
    let stage2_clause = if stage_2 {
        format!(
            " Stage 2 (Detention): {prison_name} / {custody_authority}; overrun window: {overrun_window}{stage2_reason_part}."
        )
    } else {
        format!(
            " Stage 2 (Detention): {prison_name} / {custody_authority}; continued detention not verified in document bytes."
        )
    };
    let stage3_clause = if stage_3 {
        let c_court = contempt_court.as_deref().unwrap_or(&acquittal_court);
        let c_case = contempt_case_number.as_deref().unwrap_or(&document_ref);
        let c_order_date = contempt_order_date_iso
            .clone()
            .or_else(|| document_date_iso.clone())
            .unwrap_or_else(|| year.to_string());
        let c_quote = contempt_quote
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                (!judicial_direction_summary.is_empty())
                    .then_some(judicial_direction_summary.as_str())
            })
            .unwrap_or("The cited record documents remedial action.");
        format!(
            " Stage 3 (Contempt/Action): {c_court} ({c_case}, order {c_order_date}) — {c_quote}"
        )
    } else {
        String::new()
    };
    let comp_clause = if compensation_inr.is_some_and(|c| c > 0.0) {
        format!(
            " Ordered compensation: {}.",
            format_inr_brief(compensation_inr)
        )
    } else {
        String::new()
    };
    let release_date_part = match (&release_date_iso, release_verified && release_date_verified) {
        (Some(r), true) => format!(" on {r}"),
        _ => String::new(),
    };
    let outcome_direction = if judicial_direction_summary.is_empty() {
        "No separate direction verified."
    } else {
        &judicial_direction_summary
    };
    let stage4_clause = format!(
        " Stage 4 (Outcome): release {}{release_date_part}; direction: {outcome_direction}{comp_clause}",
        if release_verified {
            "verified"
        } else {
            "status pending"
        },
    );
    let summary = clean_custody_str(
        &format!(
            "Primary-record custody compliance audit ({jurisdiction}; {}; {stages_verified_count}/4 stages verified): {stage1_clause}{stage2_clause}{stage3_clause}{stage4_clause} Verified deterministically against checksummed official primary records for public-interest review.",
            portal_category_label(&portal_category),
        ),
        Some(1500),
    );

    let mut benign_list: Vec<String> = BENIGN_EXPLANATIONS.iter().map(|s| s.to_string()).collect();
    let extra_benign = clean_custody_text(spec.get("benign_explanation_context"), Some(300));
    if !extra_benign.is_empty() {
        benign_list.insert(0, extra_benign);
    }

    let fy_primary = indian_fy_from_date(
        doc_dt
            .or(contempt_order_dt)
            .or(effective_release_dt)
            .or(verified_order_dt),
        Some(year),
    );
    let observed_event_dates = [
        verified_order_dt,
        effective_release_dt,
        contempt_order_dt,
        doc_dt,
    ];
    let fy_start =
        indian_fy_from_date(observed_event_dates.into_iter().flatten().min(), Some(year));
    let fy_end = indian_fy_from_date(observed_event_dates.into_iter().flatten().max(), Some(year));

    let custody_cit = build_citation(
        "acquittal_and_custody_order",
        "Acquittal / Release Order & Custody Record",
        format!("{acquittal_case_number} ({acquittal_court})"),
        custody_url,
        landing_url.clone(),
        official_publisher.clone(),
        custody_locator.clone(),
        custody_sha,
        if custody_ver.excerpt.is_empty() {
            truncate_chars(&acquittal_quote, 340)
        } else {
            custody_ver.excerpt.clone()
        },
        custody_ver.best_page,
    );

    let contempt_cit = build_citation(
        "contempt_and_release_outcome",
        if stage_3 {
            "Contempt / Habeas Corpus Order & Release Outcome"
        } else {
            "Custody Order & Release Outcome"
        },
        format!(
            "{} ({})",
            contempt_case_number.as_deref().unwrap_or(&document_ref),
            contempt_court.as_deref().unwrap_or(&acquittal_court),
        ),
        contempt_url,
        landing_url.clone(),
        official_publisher.clone(),
        contempt_locator.clone(),
        contempt_sha,
        if contempt_ver.excerpt.is_empty() {
            if use_document_text {
                "Custody/remedial outcome verified in cited official document.".to_string()
            } else {
                truncate_chars(
                    contempt_quote
                        .as_deref()
                        .unwrap_or(&judicial_direction_summary),
                    340,
                )
            }
        } else {
            contempt_ver.excerpt.clone()
        },
        contempt_ver.best_page,
    );

    let (bench_url, bench_sha) = if !retrieval_url.is_empty() {
        (retrieval_url.clone(), expected_sha.clone())
    } else {
        (landing_url.clone(), None)
    };
    let bench_landing = if !landing_url.is_empty() {
        landing_url.clone()
    } else {
        bench_url.clone()
    };
    let overrun_disp = overrun_days
        .map(|d| d.to_string())
        .unwrap_or_else(|| "unquantified".to_string());
    let benchmark_cit = build_citation(
        "statutory_benchmark",
        "Constitutional & Statutory Compliance Anchor",
        statutory_anchor.clone(),
        bench_url,
        bench_landing,
        official_publisher,
        format!("rule={rule_triggered}; mechanism={overrun_mechanism}; chain={chain_status}"),
        bench_sha,
        clean_custody_str(
            &format!(
                "{rule_triggered}: {stages_verified_count}/4 stages verified ({chain_status}); overrun={overrun_disp}d; verified {} custody-order token(s) and {} contempt/outcome token(s) in official bytes.",
                custody_ver.matched_tokens.len(),
                contempt_ver.matched_tokens.len(),
            ),
            Some(360),
        ),
        None,
    );

    let mut anomaly_metrics = Map::new();
    anomaly_metrics.insert("case_key".into(), json!(safe_case_key));
    anomaly_metrics.insert("case_title".into(), json!(case_title));
    anomaly_metrics.insert("verdict".into(), json!("flagged_custody_overrun"));
    anomaly_metrics.insert("signal_category".into(), json!(signal_category));
    anomaly_metrics.insert("overrun_mechanism".into(), json!(overrun_mechanism));
    anomaly_metrics.insert("triggered_rules".into(), json!(triggered_rules));
    anomaly_metrics.insert("portal_category".into(), json!(portal_category));
    anomaly_metrics.insert("court_tier".into(), json!(court_tier));
    anomaly_metrics.insert("state_ut".into(), json!(state_ut));
    anomaly_metrics.insert("jurisdiction".into(), json!(jurisdiction));
    anomaly_metrics.insert("year".into(), json!(year));
    anomaly_metrics.insert("document_date".into(), json!(document_date_iso));
    anomaly_metrics.insert("document_ref".into(), json!(document_ref));
    anomaly_metrics.insert("is_anchor_case".into(), json!(is_anchor_case));
    anomaly_metrics.insert("stages_verified_count".into(), json!(stages_verified_count));
    anomaly_metrics.insert("chain_status".into(), json!(chain_status));
    anomaly_metrics.insert("stage_passages".into(), stage_passages_json.clone());
    anomaly_metrics.insert(
        "unverified_claimed_stages".into(),
        json!(unverified_claimed_stages),
    );
    anomaly_metrics.insert("stage_1_acquittal_verified".into(), json!(stage_1));
    anomaly_metrics.insert(
        "acquittal_order_date_verified".into(),
        json!(verified_order_dt.is_some()),
    );
    if let Some(claimed) = acq_dt.filter(|_| verified_order_dt.is_none()) {
        anomaly_metrics.insert(
            "unverified_acquittal_order_date_claimed".into(),
            json!(claimed.to_string()),
        );
    }
    anomaly_metrics.insert(
        "acquittal_order_date".into(),
        json!(acquittal_order_date_iso),
    );
    anomaly_metrics.insert("acquittal_court".into(), json!(acquittal_court));
    anomaly_metrics.insert("acquittal_case_number".into(), json!(acquittal_case_number));
    anomaly_metrics.insert("acquittal_order_type".into(), json!(acquittal_order_type));
    anomaly_metrics.insert("acquittal_quote".into(), json!(acquittal_quote));
    anomaly_metrics.insert(
        "stage_2_continued_detention_verified".into(),
        json!(stage_2),
    );
    anomaly_metrics.insert("prison_name".into(), json!(prison_name));
    anomaly_metrics.insert("custody_authority".into(), json!(custody_authority));
    anomaly_metrics.insert("non_release_reason".into(), json!(non_release_reason));
    anomaly_metrics.insert("overrun_days".into(), json!(overrun_days));
    anomaly_metrics.insert("overrun_days_verified".into(), json!(overrun_days_verified));
    if let Some(claimed_d) = unverified_overrun_days_claimed {
        anomaly_metrics.insert("unverified_overrun_days_claimed".into(), json!(claimed_d));
    }
    anomaly_metrics.insert("overrun_window".into(), json!(overrun_window));
    anomaly_metrics.insert("stage_3_contempt_verified".into(), json!(stage_3));
    anomaly_metrics.insert("contempt_case_number".into(), json!(contempt_case_number));
    anomaly_metrics.insert("contempt_court".into(), json!(contempt_court));
    anomaly_metrics.insert(
        "contempt_filing_date".into(),
        json!(contempt_filing_date_iso),
    );
    anomaly_metrics.insert("contempt_order_date".into(), json!(contempt_order_date_iso));
    anomaly_metrics.insert("contempt_quote".into(), json!(contempt_quote));
    anomaly_metrics.insert("stage_4_release_verified".into(), json!(stage_4));
    anomaly_metrics.insert("release_date".into(), json!(release_date_iso));
    anomaly_metrics.insert("release_date_verified".into(), json!(release_date_verified));
    if let Some(ref claimed_rel) = unverified_release_date_claimed {
        anomaly_metrics.insert("unverified_release_date_claimed".into(), json!(claimed_rel));
    }
    if !observed_release_dates_iso.is_empty() {
        anomaly_metrics.insert(
            "observed_release_dates_in_doc".into(),
            json!(observed_release_dates_iso),
        );
    }
    anomaly_metrics.insert("release_verified".into(), json!(release_verified));
    anomaly_metrics.insert("compensation_inr".into(), json!(compensation_inr));
    anomaly_metrics.insert(
        "compensation_inr_verified".into(),
        json!(compensation_inr_verified),
    );
    if let Some(claimed_comp) = unverified_compensation_inr_claimed {
        anomaly_metrics.insert(
            "unverified_compensation_inr_claimed".into(),
            json!(claimed_comp),
        );
    }
    anomaly_metrics.insert(
        "judicial_direction_summary".into(),
        json!(judicial_direction_summary),
    );
    anomaly_metrics.insert("custody_order_excerpt".into(), json!(custody_ver.excerpt));
    anomaly_metrics.insert("custody_order_locator".into(), json!(custody_locator));
    anomaly_metrics.insert(
        "custody_order_tokens_matched".into(),
        json!(safe_custody_tokens),
    );
    anomaly_metrics.insert(
        "contempt_or_outcome_excerpt".into(),
        json!(contempt_ver.excerpt),
    );
    anomaly_metrics.insert(
        "contempt_or_outcome_locator".into(),
        json!(contempt_locator),
    );
    anomaly_metrics.insert(
        "contempt_or_outcome_tokens_matched".into(),
        json!(safe_contempt_tokens),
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
    anomaly_metrics.insert("as_of_date".into(), json!(as_of_iso));
    anomaly_metrics.insert("source_locator".into(), json!(source_locator));

    let (lead_source_url, lead_artifact_sha256) = if !retrieval_url.is_empty() {
        (Some(retrieval_url), expected_sha)
    } else if !landing_url.is_empty() {
        (Some(landing_url), None)
    } else {
        (None, None)
    };

    let entity_short = truncate_chars(&custody_authority, 160);
    let rounded_audited = clamp_nonneg_finite((audited_inr * 100.0).round() / 100.0);
    let lead = AuditLead {
        title: lead_title,
        summary,
        methodology_code: INNOCENT_BUT_LOCKED_UP_METHODOLOGY.to_string(),
        entity_name: entity_short.clone(),
        jurisdiction: jurisdiction.clone(),
        fiscal_year: fy_primary,
        fiscal_year_start: Some(fy_start),
        fiscal_year_end: Some(fy_end),
        monetary_exposure_inr: rounded_audited,
        severity,
        anomaly_metrics,
        rule_triggered: rule_triggered.to_string(),
        source_locator: Some(source_locator),
        citations: vec![custody_cit, contempt_cit, benchmark_cit],
        benign_explanations: benign_list,
        suggested_authority: entity_short,
        source_url: lead_source_url,
        artifact_sha256: lead_artifact_sha256,
        editorial_interpretation: None,
        plain_brief: None,
        plain_detail: None,
        amount_type: Some("custody_overrun_and_contempt".to_string()),
        ruleset_version: None,
    };

    let run_summary = clean_custody_str(
        &format!(
            "P10 flagged {safe_case_key} ({case_title}, {jurisdiction}): {rule_triggered} ({overrun_mechanism}, {stages_verified_count}/4 stages, overrun={overrun_disp}d, severity={severity})."
        ),
        Some(1200),
    );
    meta.insert("verdict".into(), json!("flagged_custody_overrun"));
    meta.insert("signal_category".into(), json!(signal_category));
    meta.insert("rule_triggered".into(), json!(rule_triggered));
    meta.insert("case_key".into(), json!(safe_case_key));
    meta.insert("portal_category".into(), json!(portal_category));
    meta.insert("court_tier".into(), json!(court_tier));
    meta.insert("chain_status".into(), json!(chain_status));
    meta.insert("stages_verified_count".into(), json!(stages_verified_count));
    meta.insert("stage_passages".into(), stage_passages_json);
    meta.insert(
        "unverified_claimed_stages".into(),
        json!(unverified_claimed_stages),
    );
    meta.insert("overrun_days".into(), json!(overrun_days));
    meta.insert("overrun_days_verified".into(), json!(overrun_days_verified));
    meta.insert(
        "compensation_inr_verified".into(),
        json!(compensation_inr_verified),
    );
    if let Some(claimed_comp) = unverified_compensation_inr_claimed {
        meta.insert(
            "unverified_compensation_inr_claimed".into(),
            json!(claimed_comp),
        );
    }
    meta.insert("release_date_verified".into(), json!(release_date_verified));
    meta.insert("unevaluable_count".into(), json!(0));
    meta.insert("omitted_leads".into(), json!(0));
    meta.insert("summary".into(), json!(run_summary));

    Ok(EngineOutput {
        leads: vec![lead],
        cleared_count: 0,
        unevaluable_count: 0,
        monetary_audited_inr: audited_inr,
        omitted_leads: 0,
        amount_type: "custody_overrun_and_contempt".to_string(),
        engine_meta: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_spec(mech: &str) -> Map<String, Value> {
        let mut spec = Map::new();
        spec.insert("case_key".into(), json!("sc-aftab-ghaziabad-2025"));
        spec.insert(
            "case_title".into(),
            json!("Aftab v. State of Uttar Pradesh"),
        );
        spec.insert("portal_category".into(), json!("court_portal"));
        spec.insert("court_tier".into(), json!("supreme_court"));
        spec.insert("overrun_mechanism".into(), json!(mech));
        spec.insert("jurisdiction".into(), json!("State:Uttar Pradesh"));
        spec.insert("state_ut".into(), json!("Uttar Pradesh"));
        spec.insert("year".into(), json!(2025));
        spec.insert("document_date".into(), json!("2025-06-25"));
        spec.insert(
            "document_ref".into(),
            json!("Contempt Petition (Crl) 44/2025"),
        );
        spec.insert("acquittal_order_date".into(), json!("2025-05-27"));
        spec.insert("acquittal_court".into(), json!("Supreme Court of India"));
        spec.insert("acquittal_case_number".into(), json!("Crl.A. 1234/2025"));
        spec.insert("acquittal_order_type".into(), json!("bail_release_order"));
        spec.insert(
            "acquittal_quote".into(),
            json!("Petitioner directed to be released forthwith."),
        );
        spec.insert("prison_name".into(), json!("District Jail Ghaziabad"));
        spec.insert(
            "custody_authority".into(),
            json!("Superintendent, District Jail Ghaziabad"),
        );
        spec.insert(
            "non_release_reason".into(),
            json!("Sub-section citation typographical mismatch in release order."),
        );
        spec.insert("overrun_days".into(), json!(28));
        spec.insert(
            "overrun_window".into(),
            json!("2025-05-27 to 2025-06-24 (28 days)"),
        );
        spec.insert(
            "contempt_case_number".into(),
            json!("Contempt Petition 44/2025"),
        );
        spec.insert("contempt_court".into(), json!("Supreme Court of India"));
        spec.insert("contempt_filing_date".into(), json!("2025-06-18"));
        spec.insert("contempt_order_date".into(), json!("2025-06-25"));
        spec.insert(
            "contempt_quote".into(),
            json!("Court awarded interim compensation for 28-day post-order detention."),
        );
        spec.insert("release_date".into(), json!("2025-06-24"));
        spec.insert("release_verified".into(), json!(true));
        spec.insert("compensation_inr".into(), json!(500000));
        spec.insert(
            "judicial_direction_summary".into(),
            json!("State directed to pay INR 5 lakh interim compensation and conduct judicial inquiry."),
        );
        spec.insert("stage_1_acquittal_verified".into(), json!(true));
        spec.insert("stage_2_continued_detention_verified".into(), json!(true));
        spec.insert("stage_3_contempt_verified".into(), json!(true));
        spec.insert("stage_4_release_verified".into(), json!(true));
        spec.insert("is_anchor_case".into(), json!(true));
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Crl.A. 1234/2025", "released forthwith"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["Ghaziabad", "compensation"]),
        );
        spec
    }

    fn make_rec(
        doc: &str,
        text: &str,
        archive_member: Option<&str>,
        sha: Option<(&str, &str)>,
    ) -> Record {
        let mut r = Map::new();
        r.insert("page".into(), json!(1));
        r.insert("raw_text".into(), json!(text));
        if !doc.is_empty() {
            r.insert("document".into(), json!(doc));
        }
        if let Some(am) = archive_member {
            r.insert("archive_member".into(), json!(am));
        }
        if let Some((k, v)) = sha {
            r.insert(k.into(), json!(v));
        }
        r
    }

    #[test]
    fn flags_full_4_stage_post_acquittal_contempt_overrun() {
        let spec = base_spec("post_acquittal_contempt_overrun");
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        ctx.insert("expected_sha256".into(), json!("abc123"));
        ctx.insert("observed_sha256".into(), json!("abc123"));

        let records = vec![make_rec(
            "primary",
            "Supreme Court order dated 2025-05-27 in Crl.A. 1234/2025 directed prisoner be released forthwith. District Jail Ghaziabad delayed release for 28 days; Court ordered Rs 5 lakh compensation and recorded prisoner was subsequently released on 2025-06-24.",
            None,
            None,
        )];

        let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(out.monetary_audited_inr, 500_000.0);
        let lead = &out.leads[0];
        assert_eq!(lead.rule_triggered, "P10-POST-ACQUITTAL-CONTEMPT-OVERRUN");
        assert_eq!(lead.severity, Severity::Critical);
        assert_eq!(
            lead.anomaly_metrics.get("chain_status"),
            Some(&json!("full_4_stage_chain"))
        );
        assert_eq!(
            lead.anomaly_metrics.get("stages_verified_count"),
            Some(&json!(4))
        );
        assert_eq!(lead.anomaly_metrics.get("overrun_days"), Some(&json!(28)));
        assert_eq!(
            lead.anomaly_metrics.get("overrun_days_verified"),
            Some(&json!(true))
        );
        assert_eq!(
            lead.anomaly_metrics.get("release_date_verified"),
            Some(&json!(true))
        );
        assert_eq!(
            lead.anomaly_metrics.get("unverified_claimed_stages"),
            Some(&json!([]))
        );
    }

    #[test]
    fn rejects_predeclared_four_stage_flags_without_grounded_passages() {
        let mut spec = base_spec("bail_or_release_order_contempt");
        spec.insert("is_anchor_case".into(), json!(false));
        spec.insert("overrun_days".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["open prison since", "Open Prison"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["disposed of", "petition"]),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));

        // Document only mentions open prison transfer and petition disposal — no acquittal/release
        // order, no continued detention overrun, no contempt action, and no actual release.
        let records = vec![make_rec(
            "primary",
            "Order of the Court: The prisoner has been sent in Open Prison since June 2024 and his name stands entered in the register. Accordingly the petition is disposed of.",
            None,
            None,
        )];

        // D-6 + D-27: A contempt mechanism with 0 verified stages must fail closed as unevaluable
        // (never emit a Severity::High contempt lead), and JSON null overrun_days must stay null.
        let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
        assert!(
            out.leads.is_empty(),
            "zero-stage contempt mechanism must not emit a lead"
        );
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("unverified_custody_stages"))
        );
        assert_eq!(
            out.engine_meta.get("stages_verified_count"),
            Some(&json!(0)),
            "predeclared stage flags without matching passages must not count as verified"
        );
        assert_eq!(
            out.engine_meta.get("chain_status"),
            Some(&json!("institutional_record"))
        );
        assert_eq!(
            out.engine_meta.get("stage_1_acquittal_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            out.engine_meta.get("stage_2_continued_detention_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            out.engine_meta.get("stage_3_contempt_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            out.engine_meta.get("stage_4_release_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            out.engine_meta.get("overrun_days"),
            Some(&Value::Null),
            "JSON null overrun_days must not synthesize a duration when Stage 2 fails"
        );
        assert_eq!(
            out.engine_meta.get("unverified_claimed_stages"),
            Some(&json!([1, 2, 3, 4]))
        );
    }

    #[test]
    fn contradiction_guard_blocks_timely_release_with_overrun_or_stage2_or_stage3() {
        // Case A: overrun_days = 5 with timely_release_or_compliant -> unevaluable
        let mut spec_a = base_spec("timely_release_or_compliant");
        spec_a.insert("overrun_days".into(), json!(5));
        spec_a.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_a.insert("stage_3_contempt_verified".into(), json!(false));
        let mut ctx_a = Map::new();
        ctx_a.insert("innocent_but_locked_up".into(), Value::Object(spec_a));

        let records = vec![make_rec(
            "primary",
            "Order Crl.A. 1234/2025 released forthwith at District Jail Ghaziabad without compensation issues.",
            None,
            None,
        )];
        let out_a = run_p10(&records, &ctx_a).expect("run_p10 succeeds");
        assert_eq!(out_a.cleared_count, 0);
        assert_eq!(out_a.unevaluable_count, 1);
        assert_eq!(
            out_a.engine_meta.get("reason"),
            Some(&json!("contradictory_compliant_spec"))
        );

        // Case B: overrun_days = 0 but stage_3_contempt_verified = true -> unevaluable
        let mut spec_b = base_spec("timely_release_or_compliant");
        spec_b.insert("overrun_days".into(), json!(0));
        spec_b.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_b.insert("stage_3_contempt_verified".into(), json!(true));
        let mut ctx_b = Map::new();
        ctx_b.insert("innocent_but_locked_up".into(), Value::Object(spec_b));
        let out_b = run_p10(&records, &ctx_b).expect("run_p10 succeeds");
        assert_eq!(out_b.cleared_count, 0);
        assert_eq!(out_b.unevaluable_count, 1);
        assert_eq!(
            out_b.engine_meta.get("reason"),
            Some(&json!("contradictory_compliant_spec"))
        );
    }

    #[test]
    fn corroborating_documents_must_each_support_both_claims() {
        let spec = base_spec("bail_or_release_order_contempt");
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        ctx.insert(
            "retrieval_url".into(),
            json!("https://example.gov.in/primary.pdf"),
        );
        ctx.insert(
            "secondary_url".into(),
            json!("https://example.gov.in/secondary.pdf"),
        );
        ctx["innocent_but_locked_up"]["secondary_role"] = json!("corroborating_record");
        let first="Supreme Court order in Crl.A. 1234/2025 directed petitioner be released forthwith immediately.";
        let second="Contempt order concerning District Jail Ghaziabad ordering interim compensation to the released petitioner.";
        let complete = format!("{first} {second}");
        let run = |ctx: &Context, a: &str, b: &str| {
            let page = |role: &str, text: &str| {
                json!({"document":role,"page":1,"raw_text":text})
                    .as_object()
                    .unwrap()
                    .clone()
            };
            run_p10(&[page("primary", a), page("secondary", b)], ctx).unwrap()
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
            ctx["innocent_but_locked_up"]["secondary_role"] = role;
            assert_eq!(
                run(&ctx, first, second).engine_meta["reason"],
                "invalid_secondary_role"
            );
        }
    }

    #[test]
    fn filters_secondary_archive_member_even_when_primary_is_not_an_archive() {
        let mut spec = base_spec("bail_or_release_order_contempt");
        spec.insert("secondary_role".into(), json!("contempt_order_document"));
        spec.insert(
            "record_selector".into(),
            json!({ "archive_member": "orders/contempt_order.pdf" }),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));

        let records = vec![
            // Primary is a plain PDF (no archive_member field)
            make_rec(
                "primary",
                "Supreme Court order in Crl.A. 1234/2025 directed petitioner be released forthwith immediately.",
                None,
                None,
            ),
            // Secondary archive contains two members; only orders/contempt_order.pdf should be searched
            make_rec(
                "secondary",
                "Unrelated cover letter for another district with no matching keywords at all.",
                Some("orders/other.pdf"),
                None,
            ),
            make_rec(
                "secondary",
                "Contempt order concerning District Jail Ghaziabad ordering interim compensation to the released petitioner.",
                Some("orders/contempt_order.pdf"),
                None,
            ),
        ];

        let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.unevaluable_count, 0);
        assert!(out.leads[0]
            .source_locator
            .as_deref()
            .unwrap_or("")
            .contains("orders/contempt_order.pdf"));

        // If archive_member refers to a non-existent secondary member, fail closed
        let mut spec_missing = base_spec("bail_or_release_order_contempt");
        spec_missing.insert("secondary_role".into(), json!("contempt_order_document"));
        spec_missing.insert(
            "record_selector".into(),
            json!({ "archive_member": "orders/does_not_exist.pdf" }),
        );
        let mut ctx_missing = Map::new();
        ctx_missing.insert("innocent_but_locked_up".into(), Value::Object(spec_missing));
        let out_missing = run_p10(&records, &ctx_missing).expect("run_p10 succeeds");
        assert_eq!(out_missing.unevaluable_count, 1);
        assert_eq!(
            out_missing.engine_meta.get("reason"),
            Some(&json!("archive_member_not_found"))
        );
    }

    #[test]
    fn fails_closed_on_primary_and_secondary_sha_mismatch() {
        let spec = base_spec("post_acquittal_contempt_overrun");
        let records = vec![
            make_rec(
                "primary",
                "Supreme Court order Crl.A. 1234/2025 released forthwith at Ghaziabad.",
                None,
                Some(("observed_sha256", "wrong_pri")),
            ),
            make_rec(
                "secondary",
                "Contempt order Ghaziabad ordering compensation for custody overrun.",
                None,
                Some(("secondary_sha256", "wrong_sec")),
            ),
        ];

        let mut ctx_pri = Map::new();
        ctx_pri.insert("innocent_but_locked_up".into(), Value::Object(spec.clone()));
        ctx_pri.insert("expected_sha256".into(), json!("good_pri"));
        let out_pri = run_p10(&records, &ctx_pri).expect("run_p10 succeeds");
        assert_eq!(out_pri.unevaluable_count, 1);
        assert_eq!(
            out_pri.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );

        let mut ctx_sec = Map::new();
        ctx_sec.insert("innocent_but_locked_up".into(), Value::Object(spec));
        ctx_sec.insert("secondary_expected_sha256".into(), json!("good_sec"));
        let out_sec = run_p10(&records, &ctx_sec).expect("run_p10 succeeds");
        assert_eq!(out_sec.unevaluable_count, 1);
        assert_eq!(
            out_sec.engine_meta.get("reason"),
            Some(&json!("secondary_sha256_mismatch"))
        );
    }

    #[test]
    fn neutralizes_legal_guilty_phrases_without_false_compliance_review() {
        assert_eq!(
            neutral_text("Accused was found not guilty and acquitted."),
            "Accused was found not guilty and acquitted."
        );
        assert_eq!(
            neutral_text("Superintendent held guilty of contempt by High Court."),
            "Superintendent held in contempt by High Court."
        );
        assert_eq!(
            clean_primary_quote_str(
                "The accused pleaded not guilty and was found guilty of fraud.",
                None
            ),
            "The accused pleaded not guilty and was found compliance-review of compliance-review."
        );
        assert_eq!(
            neutral_text("Inquiry under Prevention of Corruption Act by Anti-Corruption Bureau."),
            "Inquiry under Prevention of Corruption Act by Anti-Corruption Bureau."
        );
        assert_eq!(
            clean_primary_quote_str(
                "Case under Prevention of Corruption Act before Anti-Corruption Bureau.",
                None
            ),
            "Case under Prevention of Corruption Act before Anti-Corruption Bureau."
        );
    }

    #[test]
    fn d2_negation_guards_reject_non_release_denials_in_stage_4() {
        let denials = [
            "Bail was granted in Crl.A. 1234/2025 at Ghaziabad, but due to the nationality issue, the accused could not be released from jail despite continued detention.",
            "Despite grant of bail in Crl.A. 1234/2025 at Ghaziabad, as a matter of fact he could not be actually released from custody and remained in illegal detention.",
            "Despite bail order in Crl.A. 1234/2025 at Ghaziabad, the detenue was not released from custody and remained in continued detention.",
            "Order in Crl.A. 1234/2025 at Ghaziabad records that the petitioner has not been released from jail despite continued detention.",
            "Order in Crl.A. 1234/2025 at Ghaziabad quotes Section 433A CrPC that such person shall not be released from prison unless he had served 14 years, noting continued incarceration.",
            "Order in Crl.A. 1234/2025 at Ghaziabad notes detaining authority believed the detenu is likely to be released from custody in the near future during continued detention.",
            "Order in Crl.A. 1234/2025 at Ghaziabad directs respondents to release the detenu from preventive custody, if not already released, after continued detention.",
        ];

        for text in denials {
            let mut spec = base_spec("bail_or_release_order_contempt");
            spec.insert("is_anchor_case".into(), json!(false));
            spec.insert("overrun_days".into(), Value::Null);
            spec.insert("compensation_inr".into(), Value::Null);
            spec.insert("stage_3_contempt_verified".into(), json!(false));
            spec.insert(
                "custody_order_evidence_tokens".into(),
                json!(["Crl.A. 1234/2025", "Ghaziabad"]),
            );
            spec.insert(
                "contempt_or_outcome_evidence_tokens".into(),
                json!(["Ghaziabad", "detention"]),
            );
            if text.contains("continued incarceration") {
                spec.insert(
                    "contempt_or_outcome_evidence_tokens".into(),
                    json!(["Ghaziabad", "incarceration"]),
                );
            }
            let mut ctx = Map::new();
            ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
            let records = vec![make_rec("primary", text, None, None)];
            let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
            assert_eq!(out.leads.len(), 1, "text={text}");
            let m = &out.leads[0].anomaly_metrics;
            assert_eq!(
                m.get("stage_4_release_verified"),
                Some(&json!(false)),
                "negated/hypothetical text must not verify Stage 4: {text}"
            );
            assert_eq!(
                m.get("release_verified"),
                Some(&json!(false)),
                "negated/hypothetical text must not verify release: {text}"
            );
            assert_eq!(
                m.get("release_date"),
                Some(&Value::Null),
                "unverified release must clear release_date: {text}"
            );
            assert!(
                !out.leads[0].summary.contains("release status pending on"),
                "unverified release must not append a date to status pending: {}",
                out.leads[0].summary
            );
        }

        // Positive regression: if an order first mentions non-release and later records actual
        // release in a subsequent clause/sentence, Stage 4 must skip the negated match and verify
        // the affirmative release.
        let mut spec_pos = base_spec("bail_or_release_order_contempt");
        spec_pos.insert("is_anchor_case".into(), json!(false));
        spec_pos.insert("overrun_days".into(), Value::Null);
        spec_pos.insert("compensation_inr".into(), Value::Null);
        spec_pos.insert("release_date".into(), json!("2025-06-24"));
        spec_pos.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Crl.A. 1234/2025", "released forthwith"]),
        );
        spec_pos.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["Ghaziabad", "contempt"]),
        );
        let mut ctx_pos = Map::new();
        ctx_pos.insert("innocent_but_locked_up".into(), Value::Object(spec_pos));
        let rec_pos = vec![make_rec(
            "primary",
            "In Crl.A. 1234/2025 the prisoner was directed to be released forthwith. Though the prisoner was not released from jail at Ghaziabad for two weeks, after contempt notice he was subsequently released on 2025-06-24.",
            None,
            None,
        )];
        let out_pos = run_p10(&rec_pos, &ctx_pos).expect("run_p10 succeeds");
        assert_eq!(out_pos.leads.len(), 1);
        assert_eq!(
            out_pos.leads[0]
                .anomaly_metrics
                .get("stage_4_release_verified"),
            Some(&json!(true))
        );
        assert_eq!(
            out_pos.leads[0].anomaly_metrics.get("release_verified"),
            Some(&json!(true))
        );
        assert_eq!(
            out_pos.leads[0].anomaly_metrics.get("release_date"),
            Some(&json!("2025-06-24"))
        );
    }

    #[test]
    fn d3_rejects_contradicted_release_date_copied_from_document_date() {
        // Spec copies document_date (2025-11-17) into release_date, while the order explicitly
        // states the petitioner was released on bail on 27.05.2025.
        let mut spec = base_spec("post_acquittal_contempt_overrun");
        spec.insert("is_anchor_case".into(), json!(false));
        spec.insert("document_date".into(), json!("2025-11-17"));
        spec.insert("acquittal_order_date".into(), Value::Null);
        spec.insert("release_date".into(), json!("2025-11-17"));
        spec.insert("overrun_days".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert("stage_3_contempt_verified".into(), json!(false));
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Detention Order", "set aside"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["released on bail", "27.05.2025"]),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let records = vec![make_rec(
            "primary",
            "Order dated 17.11.2025: The impugned Detention Order is set aside after continued detention. On considering the facts, we find that the petitioner had already been released on bail on 27.05.2025.",
            None,
            None,
        )];
        let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
        assert_eq!(out.leads.len(), 1);
        let m = &out.leads[0].anomaly_metrics;
        assert_eq!(m.get("release_verified"), Some(&json!(true)));
        assert_eq!(m.get("release_date"), Some(&Value::Null));
        assert_eq!(m.get("release_date_verified"), Some(&json!(false)));
        assert_eq!(
            m.get("unverified_release_date_claimed"),
            Some(&json!("2025-11-17"))
        );
        assert_eq!(
            m.get("observed_release_dates_in_doc"),
            Some(&json!(["2025-05-27"]))
        );

        // When spec.release_date matches the text ("12th December, 2025"), it verifies cleanly.
        let mut spec_ok = base_spec("bail_or_release_order_contempt");
        spec_ok.insert("is_anchor_case".into(), json!(false));
        spec_ok.insert("document_date".into(), json!("2026-01-09"));
        spec_ok.insert("acquittal_order_date".into(), Value::Null);
        spec_ok.insert("release_date".into(), json!("2025-12-12"));
        spec_ok.insert("overrun_days".into(), Value::Null);
        spec_ok.insert("compensation_inr".into(), Value::Null);
        spec_ok.insert("stage_1_acquittal_verified".into(), json!(false));
        spec_ok.insert("stage_3_contempt_verified".into(), json!(false));
        spec_ok.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Sub-Jail", "Soro"]),
        );
        spec_ok.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["released on 12th December, 2025", "Jail"]),
        );
        let mut ctx_ok = Map::new();
        ctx_ok.insert("innocent_but_locked_up".into(), Value::Object(spec_ok));
        let rec_ok = vec![make_rec(
            "primary",
            "Though release orders were sent to Sub-Jail, Soro, the detenu remained in continued detention before he was released on 12th December, 2025 from Jail at 5.30 P.M.",
            None,
            None,
        )];
        let out_ok = run_p10(&rec_ok, &ctx_ok).expect("run_p10 succeeds");
        assert_eq!(out_ok.leads.len(), 1);
        let m_ok = &out_ok.leads[0].anomaly_metrics;
        assert_eq!(m_ok.get("release_date"), Some(&json!("2025-12-12")));
        assert_eq!(m_ok.get("release_date_verified"), Some(&json!(true)));
    }

    #[test]
    fn d6_contempt_mechanisms_require_grounded_stage_2_or_stage_3_and_suppress_unverified_stage_3()
    {
        // Case A: Only Stage 1 verifies (no Stage 2 continued detention and no Stage 3 contempt)
        // -> contempt/overrun mechanism must fail closed as unevaluable.
        let mut spec_s1_only = base_spec("post_acquittal_contempt_overrun");
        spec_s1_only.insert("is_anchor_case".into(), json!(false));
        spec_s1_only.insert("overrun_days".into(), Value::Null);
        spec_s1_only.insert("compensation_inr".into(), Value::Null);
        spec_s1_only.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Crl.A. 1234/2025", "acquitted"]),
        );
        spec_s1_only.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["Ghaziabad", "disposed of"]),
        );
        let mut ctx_a = Map::new();
        ctx_a.insert("innocent_but_locked_up".into(), Value::Object(spec_s1_only));
        let rec_a = vec![make_rec(
            "primary",
            "In Crl.A. 1234/2025 from Ghaziabad, the appellant is acquitted of all charges and the appeal is disposed of.",
            None,
            None,
        )];
        let out_a = run_p10(&rec_a, &ctx_a).expect("run_p10 succeeds");
        assert!(out_a.leads.is_empty());
        assert_eq!(out_a.unevaluable_count, 1);
        assert_eq!(
            out_a.engine_meta.get("reason"),
            Some(&json!("unverified_custody_stages"))
        );

        // Case B: Stage 2 verifies but Stage 3 does NOT -> emits overrun lead without false
        // "Contempt" title or "Stage 3 (Contempt/Action)" summary clause (D-6 + D-26).
        let mut spec_s2 = base_spec("bail_or_release_order_contempt");
        spec_s2.insert("is_anchor_case".into(), json!(false));
        spec_s2.insert("overrun_days".into(), Value::Null);
        spec_s2.insert("compensation_inr".into(), Value::Null);
        spec_s2.insert("stage_3_contempt_verified".into(), json!(false));
        spec_s2.insert("stage_4_release_verified".into(), json!(false));
        spec_s2.insert("release_verified".into(), json!(false));
        spec_s2.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Crl.A. 1234/2025", "bail order"]),
        );
        spec_s2.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["Ghaziabad", "continued detention"]),
        );
        let mut ctx_b = Map::new();
        ctx_b.insert("innocent_but_locked_up".into(), Value::Object(spec_s2));
        let rec_b = vec![make_rec(
            "primary",
            "In Crl.A. 1234/2025, despite a bail order, the prisoner at Ghaziabad remained in continued detention.",
            None,
            None,
        )];
        let out_b = run_p10(&rec_b, &ctx_b).expect("run_p10 succeeds");
        assert_eq!(out_b.leads.len(), 1);
        assert!(!out_b.leads[0].title.contains("Contempt Action"));
        assert!(!out_b.leads[0].summary.contains("Stage 3 (Contempt/Action)"));

        // Case C: Institutional compliance review with 0 claimed stages still flags cleanly.
        let mut spec_inst = base_spec("institutional_compliance_gap");
        spec_inst.insert("is_anchor_case".into(), json!(false));
        spec_inst.insert("portal_category".into(), json!("parliament"));
        spec_inst.insert("court_tier".into(), json!("statutory_body"));
        spec_inst.insert("stage_1_acquittal_verified".into(), json!(false));
        spec_inst.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_inst.insert("stage_3_contempt_verified".into(), json!(false));
        spec_inst.insert("stage_4_release_verified".into(), json!(false));
        spec_inst.insert("release_verified".into(), json!(false));
        spec_inst.insert("overrun_days".into(), Value::Null);
        spec_inst.insert("compensation_inr".into(), Value::Null);
        spec_inst.insert(
            "custody_order_evidence_tokens".into(),
            json!(["undertrial", "Ministry of Home Affairs"]),
        );
        spec_inst.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["e-Prisons", "State Governments"]),
        );
        let mut ctx_c = Map::new();
        ctx_c.insert("innocent_but_locked_up".into(), Value::Object(spec_inst));
        let rec_c = vec![make_rec(
            "primary",
            "Lok Sabha Unstarred Question answered by Ministry of Home Affairs regarding undertrial data on e-Prisons shared with State Governments.",
            None,
            None,
        )];
        let out_c = run_p10(&rec_c, &ctx_c).expect("run_p10 succeeds");
        assert_eq!(out_c.leads.len(), 1);
        assert_eq!(
            out_c.leads[0].rule_triggered,
            "P10-INSTITUTIONAL-COMPLIANCE-GAP"
        );
    }

    #[test]
    fn d27_suppresses_unverified_and_json_null_synthesized_overrun_days() {
        // Case A: Explicit JSON null overrun_days with two dates 208 days apart and stage_2=false
        // (Bharat Patil regression) -> must NOT synthesize 208 days.
        let mut spec_a = base_spec("bail_or_release_order_contempt");
        spec_a.insert("is_anchor_case".into(), json!(false));
        spec_a.insert("acquittal_order_date".into(), json!("2023-12-01"));
        spec_a.insert("release_date".into(), json!("2024-06-26"));
        spec_a.insert("overrun_days".into(), Value::Null);
        spec_a.insert("compensation_inr".into(), Value::Null);
        spec_a.insert(
            "custody_order_evidence_tokens".into(),
            json!(["remission register", "Nashik"]),
        );
        spec_a.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["Contempt Petition", "disposed of"]),
        );
        let mut ctx_a = Map::new();
        ctx_a.insert("innocent_but_locked_up".into(), Value::Object(spec_a));
        let rec_a = vec![make_rec(
            "primary",
            "In Contempt Petition No. 781 of 2024, Nashik Prison restored the name to the remission register and the petition is disposed of.",
            None,
            None,
        )];
        let out_a = run_p10(&rec_a, &ctx_a).expect("run_p10 succeeds");
        assert_eq!(out_a.leads.len(), 1);
        assert_eq!(
            out_a.leads[0]
                .anomaly_metrics
                .get("stage_2_continued_detention_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            out_a.leads[0].anomaly_metrics.get("overrun_days"),
            Some(&Value::Null)
        );
        assert_eq!(
            out_a.leads[0].anomaly_metrics.get("overrun_days_verified"),
            Some(&json!(false))
        );

        // Case B: Explicit overrun_days=98 when stage_2=false -> suppressed.
        let mut spec_b = base_spec("bail_or_release_order_contempt");
        spec_b.insert("is_anchor_case".into(), json!(false));
        spec_b.insert("overrun_days".into(), json!(98));
        spec_b.insert("compensation_inr".into(), Value::Null);
        spec_b.insert(
            "custody_order_evidence_tokens".into(),
            json!(["remission register", "Nashik"]),
        );
        spec_b.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["Contempt Petition", "disposed of"]),
        );
        let mut ctx_b = Map::new();
        ctx_b.insert("innocent_but_locked_up".into(), Value::Object(spec_b));
        let out_b = run_p10(&rec_a, &ctx_b).expect("run_p10 succeeds");
        assert_eq!(out_b.leads.len(), 1);
        assert_eq!(
            out_b.leads[0].anomaly_metrics.get("overrun_days"),
            Some(&Value::Null)
        );
        assert_eq!(
            out_b.leads[0]
                .anomaly_metrics
                .get("unverified_overrun_days_claimed"),
            Some(&json!(98))
        );

        // Case C: Explicit overrun_days=999 when stage_2=true, but neither 999 nor matching dates
        // appear in the document bytes -> suppressed (overrun_days_verified=false).
        let mut spec_c = base_spec("post_acquittal_contempt_overrun");
        spec_c.insert("is_anchor_case".into(), json!(false));
        spec_c.insert("overrun_days".into(), json!(999));
        spec_c.insert("compensation_inr".into(), Value::Null);
        spec_c.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Crl.A. 1234/2025", "released forthwith"]),
        );
        spec_c.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["Ghaziabad", "delayed release"]),
        );
        let mut ctx_c = Map::new();
        ctx_c.insert("innocent_but_locked_up".into(), Value::Object(spec_c));
        let rec_c = vec![make_rec(
            "primary",
            "In Crl.A. 1234/2025 the prisoner was directed to be released forthwith, and Ghaziabad Jail delayed release.",
            None,
            None,
        )];
        let out_c = run_p10(&rec_c, &ctx_c).expect("run_p10 succeeds");
        assert_eq!(out_c.leads.len(), 1);
        assert_eq!(
            out_c.leads[0]
                .anomaly_metrics
                .get("stage_2_continued_detention_verified"),
            Some(&json!(true))
        );
        assert_eq!(
            out_c.leads[0].anomaly_metrics.get("overrun_days"),
            Some(&Value::Null)
        );
        assert_eq!(
            out_c.leads[0].anomaly_metrics.get("overrun_days_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            out_c.leads[0]
                .anomaly_metrics
                .get("unverified_overrun_days_claimed"),
            Some(&json!(999))
        );

        // Case D: Explicit overrun_days=98 grounded via date pair 26.12.2023 .. 03.04.2024 in text
        // -> verified cleanly.
        let mut spec_d = base_spec("post_acquittal_contempt_overrun");
        spec_d.insert("is_anchor_case".into(), json!(false));
        spec_d.insert("acquittal_order_date".into(), json!("2023-12-26"));
        spec_d.insert("release_date".into(), json!("2024-04-03"));
        spec_d.insert("overrun_days".into(), json!(98));
        spec_d.insert("compensation_inr".into(), Value::Null);
        spec_d.insert(
            "custody_order_evidence_tokens".into(),
            json!(["26.12.2023", "released forthwith"]),
        );
        spec_d.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["03.04.2024", "illegal confinement"]),
        );
        let mut ctx_d = Map::new();
        ctx_d.insert("innocent_but_locked_up".into(), Value::Object(spec_d));
        let rec_d = vec![make_rec(
            "primary",
            "Detention quashed on 26.12.2023 with direction to be released forthwith; detenu remained in illegal confinement until release order dated 03.04.2024.",
            None,
            None,
        )];
        let out_d = run_p10(&rec_d, &ctx_d).expect("run_p10 succeeds");
        assert_eq!(out_d.leads.len(), 1);
        assert_eq!(
            out_d.leads[0].anomaly_metrics.get("overrun_days"),
            Some(&json!(98))
        );
        assert_eq!(
            out_d.leads[0].anomaly_metrics.get("overrun_days_verified"),
            Some(&json!(true))
        );
    }

    #[test]
    fn d30_excludes_petitioner_prayer_for_relief_from_stage_1() {
        let prayer_texts = [
            "Lastly, it is prayed that the impugned detention order be quashed. The detenu alleges continued detention in HCP 33/2026.",
            "He has finally prayed that the detention order, being unsustainable in law, be quashed and the petitioner be directed to be released forthwith from custody during continued detention.",
            "The preventive detention order passed by respondent No. 2 dated 11.06.2024 is sought to be quashed in the present habeas corpus petition alleging continued detention.",
            "Counsel submitted that the detention order dated 18.07.2026 was rightly passed and is not liable to be quashed despite alleged continued detention.",
        ];
        for text in prayer_texts {
            let mut spec = base_spec("institutional_compliance_gap");
            spec.insert("is_anchor_case".into(), json!(false));
            spec.insert("overrun_days".into(), Value::Null);
            spec.insert("compensation_inr".into(), Value::Null);
            spec.insert("stage_3_contempt_verified".into(), json!(false));
            spec.insert(
                "custody_order_evidence_tokens".into(),
                json!(["detention order", "quashed"]),
            );
            spec.insert(
                "contempt_or_outcome_evidence_tokens".into(),
                json!(["continued detention", "detention"]),
            );
            let mut ctx = Map::new();
            ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
            let records = vec![make_rec("primary", text, None, None)];
            let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
            assert_eq!(out.leads.len(), 1);
            let m = &out.leads[0].anomaly_metrics;
            assert_eq!(
                m.get("stage_1_acquittal_verified"),
                Some(&json!(false)),
                "prayer/negation must not verify Stage 1: {text}"
            );
            assert_eq!(
                m.get("stage_4_release_verified"),
                Some(&json!(false)),
                "prayer text must not verify Stage 4: {text}"
            );
        }

        // Positive regression: prayer in paragraph 1 followed by actual operative quashment in
        // paragraph 2 MUST skip the prayer match and verify Stage 1 on the court's order.
        let mut spec_ok = base_spec("institutional_compliance_gap");
        spec_ok.insert("is_anchor_case".into(), json!(false));
        spec_ok.insert("overrun_days".into(), Value::Null);
        spec_ok.insert("compensation_inr".into(), Value::Null);
        spec_ok.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_ok.insert("stage_3_contempt_verified".into(), json!(false));
        spec_ok.insert("stage_4_release_verified".into(), json!(false));
        spec_ok.insert("release_verified".into(), json!(false));
        spec_ok.insert(
            "custody_order_evidence_tokens".into(),
            json!(["detention order", "quashed"]),
        );
        spec_ok.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["released forthwith", "detenu"]),
        );
        let mut ctx_ok = Map::new();
        ctx_ok.insert("innocent_but_locked_up".into(), Value::Object(spec_ok));
        let rec_ok = vec![make_rec(
            "primary",
            "Lastly, it is prayed that the impugned detention order be quashed. For the reasons recorded above, the impugned detention order is hereby quashed and the detenu is directed to be released forthwith.",
            None,
            None,
        )];
        let out_ok = run_p10(&rec_ok, &ctx_ok).expect("run_p10 succeeds");
        assert_eq!(out_ok.leads.len(), 1);
        assert_eq!(
            out_ok.leads[0]
                .anomaly_metrics
                .get("stage_1_acquittal_verified"),
            Some(&json!(true))
        );
    }

    #[test]
    fn d14_d82_catalog_manifest_coverage_and_methodology_stay_aligned() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");
        let manifest_raw =
            std::fs::read_to_string(root.join("projects/innocent-but-locked-up.json"))
                .expect("read P10 manifest");
        let coverage_raw =
            std::fs::read_to_string(root.join("projects/innocent-but-locked-up/coverage.json"))
                .expect("read P10 coverage.json");
        let methodology =
            std::fs::read_to_string(root.join("projects/innocent-but-locked-up/METHODOLOGY.md"))
                .expect("read P10 METHODOLOGY.md");

        let manifest: Value = serde_json::from_str(&manifest_raw).expect("parse manifest");
        let coverage: Value = serde_json::from_str(&coverage_raw).expect("parse coverage");
        let tasks = manifest
            .get("tasks")
            .and_then(Value::as_array)
            .expect("tasks array");
        assert_eq!(tasks.len(), 1000);

        let mut comp_total = 0.0_f64;
        let mut rel_verified = 0usize;
        let mut s4_verified = 0usize;
        let mut full_4 = 0usize;
        let mut partial_3 = 0usize;
        let mut varalakshmi_comp = None;

        for t in tasks {
            let tid = t.get("id").and_then(Value::as_str).unwrap_or("");
            let s = t
                .pointer("/payload/context/innocent_but_locked_up")
                .and_then(Value::as_object)
                .expect("p10 spec");
            let s1 = s.get("stage_1_acquittal_verified") == Some(&Value::Bool(true));
            let s2 = s.get("stage_2_continued_detention_verified") == Some(&Value::Bool(true));
            let s3 = s.get("stage_3_contempt_verified") == Some(&Value::Bool(true));
            let s4 = s.get("stage_4_release_verified") == Some(&Value::Bool(true));
            let rv = s.get("release_verified") == Some(&Value::Bool(true));
            let mech = s
                .get("overrun_mechanism")
                .and_then(Value::as_str)
                .unwrap_or("");

            if rv {
                rel_verified += 1;
                let jds = s
                    .get("judicial_direction_summary")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                assert!(
                    !jds.contains("could not be released")
                        && !jds.contains("could not be actually released")
                        && !jds.contains("was not released from")
                        && !jds.contains("has not been released from")
                        && !jds.contains("shall not be released from"),
                    "D-2 regression: release_verified=true task {tid} has explicit non-release denial"
                );
            } else {
                assert!(
                    s.get("release_date").is_none_or(Value::is_null),
                    "D-82 regression: release_verified=false task {tid} retains non-null release_date"
                );
            }
            if s4 {
                s4_verified += 1;
            }
            if s1 {
                let aq = s
                    .get("acquittal_quote")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                assert!(
                    !aq.contains("it is prayed") && !aq.contains("is sought to be quashed"),
                    "D-30 regression: stage_1=true task {tid} uses prayer-for-relief acquittal_quote"
                );
            }
            if mech != "timely_release_or_compliant" {
                let cnt = [s1, s2, s3, s4].into_iter().filter(|&b| b).count();
                if cnt == 4 {
                    full_4 += 1;
                } else if cnt == 3 {
                    partial_3 += 1;
                }
            }
            if let Some(c) = s.get("compensation_inr").and_then(Value::as_f64) {
                comp_total += c;
                if tid == "p10-court-2026-varalakshmi-ka-2026-r-0002" {
                    varalakshmi_comp = Some(c);
                }
            }
        }

        // D-14: Varalakshmi compensation is Rs 2,00,000 (excluding Rs 50,000 court costs); total is Rs 1,225,000.
        assert_eq!(varalakshmi_comp, Some(200_000.0));
        assert_eq!(comp_total, 1_225_000.0);
        assert_eq!(
            coverage
                .get("total_compensation_ordered_inr")
                .and_then(Value::as_f64),
            Some(1_225_000.0)
        );
        let states_comp: f64 = coverage
            .get("states")
            .and_then(Value::as_array)
            .expect("states")
            .iter()
            .filter_map(|st| st.get("compensation_inr").and_then(Value::as_f64))
            .sum();
        assert_eq!(states_comp, 1_225_000.0);
        assert!(methodology.contains("INR 1,225,000"));
        assert!(!methodology.contains("INR 1,275,000"));

        // D-82: Manifest, coverage.json, and METHODOLOGY.md counts must agree exactly.
        assert_eq!(rel_verified, s4_verified);
        assert_eq!(
            coverage
                .get("verified_release_tasks")
                .and_then(Value::as_u64),
            Some(rel_verified as u64)
        );
        assert_eq!(
            coverage.get("full_4_stage_tasks").and_then(Value::as_u64),
            Some(full_4 as u64)
        );
        assert_eq!(
            coverage
                .pointer("/by_chain_status/full_4_stage_chain")
                .and_then(Value::as_u64),
            Some(full_4 as u64)
        );
        assert_eq!(
            coverage
                .pointer("/by_chain_status/partial_3_stage")
                .and_then(Value::as_u64),
            Some(partial_3 as u64)
        );
        assert!(methodology.contains(&format!("`{full_4}` full 4-stage chains")));
        assert!(methodology.contains(&format!("`{partial_3}` 3-stage chains")));
        assert!(methodology.contains(&format!("`{rel_verified}` verified release records")));
    }

    #[test]
    fn f001_zero_date_release_does_not_verify_claimed_release_date() {
        let mut spec = base_spec("bail_or_release_order_contempt");
        spec.insert("is_anchor_case".into(), json!(false));
        spec.insert("document_date".into(), json!("2025-11-17"));
        spec.insert("acquittal_order_date".into(), Value::Null);
        spec.insert("release_date".into(), json!("2025-12-01"));
        spec.insert("overrun_days".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert("stage_3_contempt_verified".into(), json!(false));
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Bail Order", "Ghaziabad"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["continued detention", "released from jail"]),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let records = vec![make_rec(
            "primary",
            "Bail Order at Ghaziabad was issued; after continued detention the petitioner was subsequently released from jail.",
            None,
            None,
        )];
        let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        assert_eq!(
            lead.anomaly_metrics.get("release_date_verified"),
            Some(&json!(false))
        );
        assert_eq!(lead.anomaly_metrics.get("release_date"), Some(&Value::Null));
        assert_eq!(
            lead.anomaly_metrics.get("unverified_release_date_claimed"),
            Some(&json!("2025-12-01"))
        );
        assert!(!lead.summary.contains("release verified on 2025-12-01"));
    }

    #[test]
    fn f004_ungrounded_compensation_is_not_emitted_or_escalated() {
        let mut spec = base_spec("bail_or_release_order_contempt");
        spec.insert("is_anchor_case".into(), json!(false));
        spec.insert("overrun_days".into(), Value::Null);
        spec.insert("compensation_inr".into(), json!(1_500_000));
        spec.insert("stage_3_contempt_verified".into(), json!(false));
        spec.insert("stage_4_release_verified".into(), json!(false));
        spec.insert("release_verified".into(), json!(false));
        spec.insert("release_date".into(), Value::Null);
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Bail Order", "Ghaziabad"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["continued detention", "detention"]),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let records = vec![make_rec(
            "primary",
            "Bail Order at Ghaziabad directed release, yet the prisoner suffered continued detention without any monetary award mentioned in this order.",
            None,
            None,
        )];
        let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        assert_eq!(lead.monetary_exposure_inr, 0.0);
        assert_eq!(out.monetary_audited_inr, 0.0);
        assert_eq!(lead.severity, Severity::High);
        assert_eq!(
            lead.anomaly_metrics.get("compensation_inr"),
            Some(&Value::Null)
        );
        assert_eq!(
            lead.anomaly_metrics.get("compensation_inr_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            lead.anomaly_metrics
                .get("unverified_compensation_inr_claimed"),
            Some(&json!(1_500_000.0))
        );
        assert!(!lead.summary.contains("Ordered compensation:"));
    }

    #[test]
    fn f005_trailing_conditional_clauses_disqualify_stage_4() {
        let conditionals = [
            "Detention order quashed after continued detention; the detenu is directed to be set at liberty forthwith, if not required in any other case.",
            "Detention order quashed after continued detention; the prisoner shall be released from custody forthwith, if otherwise, not required.",
            "Detention order quashed after continued detention; petitioner is ordered to be set at liberty, in case he is not required in any other case.",
            "Detention order quashed after continued detention; detenu directed to be released from custody provided he is not required in connection with any other case.",
        ];
        for text in conditionals {
            let mut spec = base_spec("bail_or_release_order_contempt");
            spec.insert("is_anchor_case".into(), json!(false));
            spec.insert("overrun_days".into(), Value::Null);
            spec.insert("compensation_inr".into(), Value::Null);
            spec.insert("stage_3_contempt_verified".into(), json!(false));
            spec.insert("release_date".into(), Value::Null);
            spec.insert(
                "custody_order_evidence_tokens".into(),
                json!(["Detention order", "quashed"]),
            );
            spec.insert(
                "contempt_or_outcome_evidence_tokens".into(),
                json!(["continued detention", "not required"]),
            );
            let mut ctx = Map::new();
            ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
            let records = vec![make_rec("primary", text, None, None)];
            let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
            assert_eq!(out.leads.len(), 1);
            let m = &out.leads[0].anomaly_metrics;
            assert_eq!(
                m.get("stage_4_release_verified"),
                Some(&json!(false)),
                "trailing conditional clause must disqualify Stage 4: {text}"
            );
            assert_eq!(m.get("release_verified"), Some(&json!(false)));
        }
    }

    #[test]
    fn f015_rejects_pre_acquittal_bail_recital_in_stage_4() {
        let mut spec = base_spec("bail_or_release_order_contempt");
        spec.insert("is_anchor_case".into(), json!(false));
        spec.insert("document_date".into(), json!("2026-04-27"));
        spec.insert("acquittal_order_date".into(), json!("2026-04-27"));
        spec.insert("release_date".into(), json!("2026-04-27"));
        spec.insert("overrun_days".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert("stage_3_contempt_verified".into(), json!(false));
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["WPHC", "quashed"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["continued detention", "was released"]),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let records = vec![make_rec(
            "primary",
            "In WPHC 6/2026 dated 27-04-2026, the detention order is quashed after continued detention; earlier since the detenu was released on bail on 8-1-2021 and detained with effect from 26-6-2021, the petition was filed.",
            None,
            None,
        )];
        let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
        assert_eq!(out.leads.len(), 1);
        let m = &out.leads[0].anomaly_metrics;
        assert_eq!(m.get("stage_4_release_verified"), Some(&json!(false)));
        assert_eq!(m.get("release_verified"), Some(&json!(false)));
        assert_eq!(m.get("release_date"), Some(&Value::Null));
    }

    #[test]
    fn f025_preserves_pleaded_not_guilty_in_primary_excerpts() {
        let mut spec = base_spec("post_acquittal_contempt_overrun");
        spec.insert("is_anchor_case".into(), json!(false));
        spec.insert("overrun_days".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert(
            "acquittal_quote".into(),
            json!("The appellant pleaded not guilty and was acquitted."),
        );
        spec.insert("stage_3_contempt_verified".into(), json!(false));
        spec.insert("stage_4_release_verified".into(), json!(false));
        spec.insert("release_verified".into(), json!(false));
        spec.insert("release_date".into(), Value::Null);
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["pleaded not guilty", "acquitted"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["continued detention", "custody"]),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let records = vec![make_rec(
            "primary",
            "The appellant pleaded not guilty during trial and was acquitted, yet remained in continued detention in custody.",
            None,
            None,
        )];
        let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        let cit_excerpt = lead.citations[0].excerpt.as_deref().unwrap_or("");
        assert!(
            cit_excerpt.contains("pleaded not guilty"),
            "must preserve 'pleaded not guilty', got: {cit_excerpt}"
        );
        assert!(
            !cit_excerpt.contains("pleaded acquitted"),
            "must never rewrite 'not guilty' to 'acquitted': {cit_excerpt}"
        );
        assert!(lead.summary.contains("pleaded not guilty"));
    }

    #[test]
    fn ei07_stage_2_and_3_negation_dismissal_guards_and_zero_stage_domain_check() {
        // 1. Order dismissing illegal detention & contempt allegations must NOT verify Stage 2 or Stage 3!
        let mut spec = base_spec("post_acquittal_contempt_overrun");
        spec.insert("is_anchor_case".into(), json!(false));
        spec.insert("overrun_days".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Crl.A. 1234/2025", "unfounded"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["contempt", "compensation"]),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let recs = vec![make_rec(
            "primary",
            "In Crl.A. 1234/2025, the petitioner's allegation of illegal detention is unfounded; there was no delay in release; no case for contempt is made out and no compensation is warranted.",
            None,
            None,
        )];
        let out = run_p10(&recs, &ctx).expect("p10 ei07 dismissed");
        assert!(
            out.leads.is_empty(),
            "dismissed contempt/detention order must not flag"
        );
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("stage_2_continued_detention_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            out.engine_meta.get("stage_3_contempt_verified"),
            Some(&json!(false))
        );

        // 2. Non-contempt mechanism with 0 stages AND unrelated non-custody text fails closed
        let mut spec_unrelated = base_spec("institutional_compliance_gap");
        spec_unrelated.insert("is_anchor_case".into(), json!(false));
        spec_unrelated.insert("stage_1_acquittal_verified".into(), json!(false));
        spec_unrelated.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_unrelated.insert("stage_3_contempt_verified".into(), json!(false));
        spec_unrelated.insert("stage_4_release_verified".into(), json!(false));
        spec_unrelated.insert("release_verified".into(), json!(false));
        spec_unrelated.insert("overrun_days".into(), Value::Null);
        spec_unrelated.insert("compensation_inr".into(), Value::Null);
        spec_unrelated.insert(
            "custody_order_evidence_tokens".into(),
            json!(["annual budget", "ministry"]),
        );
        spec_unrelated.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["road works", "committee"]),
        );
        let mut ctx_u = Map::new();
        ctx_u.insert(
            "innocent_but_locked_up".into(),
            Value::Object(spec_unrelated),
        );
        let recs_u = vec![make_rec(
            "primary",
            "Standing committee review of annual budget expenditure by the ministry on rural road works and bridges.",
            None,
            None,
        )];
        let out_u = run_p10(&recs_u, &ctx_u).expect("p10 ei07 unrelated");
        assert!(out_u.leads.is_empty());
        assert_eq!(out_u.unevaluable_count, 1);
    }

    #[test]
    fn ei08_overrun_year_truncation_arbitrary_date_pairs_and_zero_overrun_contradiction() {
        // 1. 550 days must NOT match "1 year" (old days/365 truncation bug); 425 days CAN match "14 months"
        let seg_1yr = TextSegment {
            doc_role: "primary",
            locator: "p.1".into(),
            page: Some(1),
            raw_text: "Prisoner suffered continued detention for 1 year after order.".into(),
            norm_text: norm_search("Prisoner suffered continued detention for 1 year after order."),
        };
        assert!(!verify_overrun_days_in_segments(550, &[seg_1yr], None));

        // 2. Unrelated FIR/chargesheet date pair (14 days apart) and court deadline ("within 7 days") must NOT verify overrun_days
        let seg_unrelated = TextSegment {
            doc_role: "primary",
            locator: "p.1".into(),
            page: Some(1),
            raw_text: "FIR registered on 01.01.2020; chargesheet filed on 15.01.2020. List after 7 days; file reply within 30 days.".into(),
            norm_text: norm_search("FIR registered on 01.01.2020; chargesheet filed on 15.01.2020. List after 7 days; file reply within 30 days."),
        };
        assert!(!verify_overrun_days_in_segments(
            14,
            std::slice::from_ref(&seg_unrelated),
            None
        ));
        assert!(!verify_overrun_days_in_segments(
            7,
            std::slice::from_ref(&seg_unrelated),
            None
        ));
        assert!(!verify_overrun_days_in_segments(30, &[seg_unrelated], None));

        // 3. timely_release_or_compliant with overrun_days=0 but release_dt - acq_dt = 45 days MUST fail closed!
        let mut spec = base_spec("timely_release_or_compliant");
        spec.insert("overrun_days".into(), json!(0));
        spec.insert("acquittal_order_date".into(), json!("2025-01-01"));
        spec.insert("release_date".into(), json!("2025-02-15"));
        spec.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec.insert("stage_3_contempt_verified".into(), json!(false));
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let recs = vec![make_rec(
            "primary",
            "Order Crl.A. 1234/2025 released forthwith at Ghaziabad without compensation.",
            None,
            None,
        )];
        let out = run_p10(&recs, &ctx).expect("p10 ei08 contradiction");
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("contradictory_compliant_spec"))
        );
    }

    #[test]
    fn ei15_ei19_ei20_provenance_chronology_unverified_leaks_compensation_and_archive_fail_closed()
    {
        // 1. Chronology inversion: contempt_filing_date < acquittal_order_date -> unevaluable
        let mut spec_inv = base_spec("post_acquittal_contempt_overrun");
        spec_inv.insert("acquittal_order_date".into(), json!("2026-01-23"));
        spec_inv.insert("contempt_filing_date".into(), json!("2025-10-24"));
        let mut ctx_inv = Map::new();
        ctx_inv.insert("innocent_but_locked_up".into(), Value::Object(spec_inv));
        let recs = vec![make_rec(
            "primary",
            "Order Crl.A. 1234/2025 released forthwith at Ghaziabad with compensation.",
            None,
            None,
        )];
        let out_inv = run_p10(&recs, &ctx_inv).expect("p10 ei19 inv");
        assert_eq!(out_inv.unevaluable_count, 1);
        assert_eq!(
            out_inv.engine_meta.get("reason"),
            Some(&json!("chronology_inconsistent"))
        );

        // 2. Denied compensation & bare WP number must NOT certify compensation_inr!
        let seg_denied = TextSegment {
            doc_role: "primary",
            locator: "p.1".into(),
            page: Some(1),
            raw_text: "No compensation of Rs. 5,00,000 is warranted; claim for compensation in WP No. 100000 of 2024 is rejected.".into(),
            norm_text: String::new(),
        };
        assert!(!verify_compensation_inr_in_segments(
            500_000.0,
            std::slice::from_ref(&seg_denied)
        ));
        assert!(!verify_compensation_inr_in_segments(
            100_000.0,
            &[seg_denied]
        ));

        // 3. archive_member requested on non-archive records fails closed (EI-20)
        let mut spec_arc = base_spec("post_acquittal_contempt_overrun");
        spec_arc.insert(
            "record_selector".into(),
            json!({"archive_member": "orders/order1.pdf"}),
        );
        let mut ctx_arc = Map::new();
        ctx_arc.insert("innocent_but_locked_up".into(), Value::Object(spec_arc));
        let out_arc = run_p10(&recs, &ctx_arc).expect("p10 ei20 arc");
        assert_eq!(out_arc.unevaluable_count, 1);
        assert_eq!(
            out_arc.engine_meta.get("reason"),
            Some(&json!("archive_member_not_found"))
        );

        // 4. URL validation + SHA binding strictly to retrieval_url (EI-15) + unverified stage1_quote suppressed (EI-19)
        let sha = "e".repeat(64);
        let mut spec_prov = base_spec("bail_or_release_order_contempt");
        spec_prov.insert("is_anchor_case".into(), json!(false));
        spec_prov.insert("stage_1_acquittal_verified".into(), json!(false));
        spec_prov.insert("stage_3_contempt_verified".into(), json!(false));
        spec_prov.insert("stage_4_release_verified".into(), json!(false));
        spec_prov.insert("release_verified".into(), json!(false));
        spec_prov.insert("overrun_days".into(), json!(99));
        spec_prov.insert(
            "overrun_window".into(),
            json!("2025-05-27 to 2025-09-03 (99 days)"),
        );
        spec_prov.insert("compensation_inr".into(), Value::Null);
        spec_prov.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Ghaziabad", "detention"]),
        );
        spec_prov.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["continued detention", "Jail"]),
        );
        let mut ctx_prov = Map::new();
        ctx_prov.insert("innocent_but_locked_up".into(), Value::Object(spec_prov));
        ctx_prov.insert(
            "retrieval_url".into(),
            json!("https://sci.gov.in/order.pdf"),
        );
        ctx_prov.insert(
            "source_landing_page".into(),
            json!("https://sci.gov.in/portal"),
        );
        ctx_prov.insert("secondary_url".into(), json!("javascript:alert(1)"));
        ctx_prov.insert("expected_sha256".into(), json!(sha));
        let recs_prov = vec![
            make_rec(
                "primary",
                "Court release order for District Jail Ghaziabad detention record of prisoner in custody.",
                None,
                None,
            ),
            make_rec(
                "secondary",
                "District Jail Ghaziabad contempt record confirms continued detention of prisoner in custody.",
                None,
                None,
            ),
        ];
        let out_prov = run_p10(&recs_prov, &ctx_prov).expect("p10 ei15+ei19");
        assert_eq!(out_prov.leads.len(), 1);
        let lead = &out_prov.leads[0];
        assert_eq!(
            lead.source_url.as_deref(),
            Some("https://sci.gov.in/order.pdf")
        );
        assert_eq!(lead.artifact_sha256.as_deref(), Some(sha.as_str()));
        assert!(
            !lead
                .summary
                .contains("Petitioner directed to be released forthwith"),
            "unverified stage1_quote must not leak"
        );
        assert!(
            !lead.summary.contains("2025-09-03"),
            "unverified overrun_window must not leak"
        );
        for cit in &lead.citations {
            let u = cit.source_url.as_deref().unwrap_or("");
            assert!(!u.contains("javascript:"));
            if cit.source_sha256.is_some() {
                assert_eq!(
                    cit.source_url.as_deref(),
                    Some("https://sci.gov.in/order.pdf")
                );
            }
        }
        // Configured secondary_url (even rejected javascript:) with 0 secondary records fails closed.
        let out_prov_unloaded =
            run_p10(&recs_prov[..1], &ctx_prov).expect("p10 ei15 unloaded secondary");
        assert!(out_prov_unloaded.leads.is_empty());
        assert_eq!(out_prov_unloaded.unevaluable_count, 1);
        assert_eq!(
            out_prov_unloaded.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );
    }

    #[test]
    fn finding12_matched_cue_and_archive_member_neutralized_for_registry_run_engine() {
        let mut spec = base_spec("post_acquittal_contempt_overrun");
        spec.insert("overrun_days".into(), json!(10));
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["detention order", "quashed"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["continued detention", "contempt"]),
        );
        spec.insert(
            "record_selector".into(),
            json!({"archive_member": "fraud_case_order.pdf"}),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        ctx.insert(
            "retrieval_url".into(),
            json!("https://hc.gov.in/orders.zip"),
        );

        let mut rec = make_rec(
            "primary",
            "The detention order citing theft and fraud cases is quashed. The detenu remained in continued detention for 10 days after release order, inviting contempt proceedings and subsequent release on 2025-06-24.",
            Some("fraud_case_order.pdf"),
            None,
        );
        rec.insert("source_format".into(), json!("pdf"));
        // Must pass full registry::run_engine("P10", ...) BNS Sec 356 neutrality lint without crashing!
        let out = crate::registry::run_engine("P10", &[rec], &ctx).expect(
            "P10 lead with forbidden terms in matched_cue and archive_member must pass BNS lint",
        );
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        let cue = lead.anomaly_metrics["stage_passages"]["stage_1_order"]["matched_cue"]
            .as_str()
            .unwrap_or("");
        assert!(!cue.to_ascii_lowercase().contains("theft"));
        assert!(!cue.to_ascii_lowercase().contains("fraud"));
        assert!(!lead
            .source_locator
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("fraud"));
    }

    #[test]
    fn finding13_and_53_null_fallbacks_and_secondary_citation_provenance() {
        let pri_sha = "a".repeat(64);
        let mut spec = base_spec("post_acquittal_contempt_overrun");
        spec.insert("jurisdiction".into(), Value::Null);
        spec.insert("custody_authority".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Crl.A. 1234/2025", "released forthwith"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["Ghaziabad", "contempt"]),
        );
        let mut ctx = Map::new();
        ctx.insert("retrieval_url".into(), Value::Null);
        ctx.insert("dataset_url".into(), json!("https://sci.gov.in/order.pdf"));
        ctx.insert("secondary_url".into(), Value::Null);
        ctx.insert("secondary_dataset_url".into(), Value::Null);
        ctx.insert("expected_sha256".into(), json!(pri_sha));
        ctx.insert("jurisdiction".into(), json!("State:Uttar Pradesh"));
        ctx.insert("official_publisher".into(), json!("Prison Department UP"));
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));

        let recs = vec![
            make_rec(
                "primary",
                "Supreme Court order dated 2025-05-27 in Crl.A. 1234/2025 directed prisoner be released forthwith.",
                None,
                None,
            ),
            make_rec(
                "secondary",
                "District Jail Ghaziabad delayed release for 28 days; contempt notice issued; prisoner was subsequently released on 2025-06-24.",
                None,
                None,
            ),
        ];
        let out = run_p10(&recs, &ctx).expect("p10 finding13+53");
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        assert_eq!(
            lead.source_url.as_deref(),
            Some("https://sci.gov.in/order.pdf")
        );
        assert_eq!(lead.jurisdiction, "State:Uttar Pradesh");
        assert_eq!(lead.entity_name, "Prison Department UP");
        // Secondary contempt citation has no secondary_url -> must NOT fall back to primary retrieval_url/sha
        let contempt_cit = lead
            .citations
            .iter()
            .find(|c| c.role.as_deref() == Some("contempt_and_release_outcome"))
            .expect("contempt citation");
        assert!(contempt_cit.source_url.is_none());
        assert!(contempt_cit.source_sha256.is_none());
    }

    fn check_award(amount: f64, text: &str) -> bool {
        verify_compensation_inr_in_segments(amount, &[custody_segment(text)])
    }

    #[test]
    fn compensation_evidence_distinguishes_requested_denied_and_ordered_sums() {
        for text in [
            "The petitioner sought compensation of Rs 5 lakh.",
            "The applicant requested Rs 5 lakh as compensation.",
            "Compensation of Rs. 5,00,000 was claimed by counsel.",
            "The request to direct payment of compensation of Rs. 5 lakh was rejected.",
            "The court did not award Rs 5 lakh compensation.",
            "The petition asked that the State be directed to pay Rs 5 lakh as compensation.",
            "Compensation of Rs 5 lakh was not awarded.",
            "The court awarded court costs of Rs 5 lakh.",
            "The court made no award of compensation of Rs 5 lakh.",
            "The question was whether Rs 5 lakh compensation should be awarded.",
            "The interim order proposed that the State pay compensation of Rs 5 lakh.",
            "The court directed parties to respond to the demand for compensation of Rs 5 lakh.",
            "The monetary relief sought was USD 5 lakh.",
        ] {
            assert!(!check_award(500_000.0, text), "{text}");
        }
        let text = "The petitioner sought Rs 5 lakh compensation, but the court awarded compensation of Rs 2 lakh.";
        assert!(!check_award(500_000.0, text));
        assert!(check_award(200_000.0, text));
        let text = "The court awarded Rs 2 lakh compensation and imposed court costs of Rs 50,000.";
        assert!(check_award(200_000.0, text));
        assert!(!check_award(50_000.0, text));
        let text = "The court reduced compensation from Rs 5 lakh to Rs 2 lakh.";
        assert!(!check_award(500_000.0, text));
        assert!(check_award(200_000.0, text));
    }

    #[test]
    fn compensation_evidence_does_not_round_a_different_award_into_a_match() {
        let text = "The court awarded interim compensation of Rs 5 lakh.";
        for claim in [500_001.0, 499_999.99, 500_499.0] {
            assert!(!check_award(claim, text), "{claim}");
        }
        assert!(!check_award(
            500_000.0,
            "The court awarded compensation of Rs 5,0,0000."
        ));
        assert!(!check_award(
            500_000.0,
            "The court awarded compensation of USD 5 lakh."
        ));
        assert!(!check_award(
            500_000.0,
            "The court awarded compensation of thirty five lakh rupees."
        ));
        assert!(!check_award(
            500_000.0,
            "The court awarded compensation of Rs 5 lakh 25 thousand."
        ));
        for text in [
            "The court awarded compensation of Rs. 5,00,000/-.",
            "A sum of INR 500,000 was awarded as compensation.",
            "INR 5,00,000 provisional compensation directed.",
            "The State shall pay five lakh rupees as compensation.",
            "Compensation of ₹5.0 lakh was ordered.",
        ] {
            assert!(check_award(500_000.0, text), "{text}");
        }
        assert!(check_award(
            1234.56,
            "The court awarded compensation of ₹1,234.56."
        ));
    }

    #[test]
    fn compensation_evidence_requests_alone_do_not_verify_remedial_action() {
        let seg = custody_segment("The petitioner sought compensation of Rs. 5 lakh.");
        assert!(!verify_stage_passage(3, true, &[], &[seg], None, None).verified);
        let good = custody_segment(
            "The applicant sought help, but compensation of Rs. 5 lakh was ordered.",
        );
        assert!(verify_stage_passage(3, true, &[], &[good], None, None).verified);
    }

    #[test]
    fn compensation_evidence_suppresses_rejected_prose_outside_the_summary() {
        let mut spec = base_spec("post_acquittal_contempt_overrun");
        spec.insert("compensation_inr".into(), json!(770_000_000));
        for key in [
            "acquittal_quote",
            "non_release_reason",
            "contempt_quote",
            "judicial_direction_summary",
        ] {
            spec.insert(key.into(), json!("Unsupported payment of Rs 77 crore."));
        }
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let rows=[make_rec("primary","Order in Crl.A. 1234/2025 directed the prisoner to be released forthwith. The jail at Ghaziabad delayed release for 28 days. The court issued contempt notice. Compensation of Rs 5 lakh was ordered. The prisoner was released on 2025-06-24.",None,None)];
        let out = run_p10(&rows, &ctx).unwrap();
        let lead = &out.leads[0];
        assert_eq!(lead.monetary_exposure_inr, 0.0);
        assert_eq!(lead.anomaly_metrics["compensation_inr_verified"], false);
        assert!(!lead.summary.contains("77 crore"));
        assert!(!serde_json::to_string(&lead.anomaly_metrics)
            .unwrap()
            .contains("77 crore"));
        assert!(!serde_json::to_string(&lead.citations)
            .unwrap()
            .contains("77 crore"));
    }

    #[test]
    fn compensation_evidence_never_treats_a_manifest_only_sum_as_a_quote() {
        let mut spec = base_spec("post_acquittal_contempt_overrun");
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert(
            "judicial_direction_summary".into(),
            json!("The court awarded compensation of Rs 77 crore."),
        );
        spec.insert(
            "contempt_quote".into(),
            json!("Compensation ordered at INR 77 crore."),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let rows=[make_rec("primary","Order in Crl.A. 1234/2025 directed the prisoner to be released forthwith. The jail at Ghaziabad delayed release for 28 days. The court issued contempt notice. Compensation of Rs 5 lakh was ordered. The prisoner was released on 2025-06-24.",None,None)];
        let out = run_p10(&rows, &ctx).unwrap();
        let lead = &out.leads[0];
        assert_eq!(lead.anomaly_metrics["compensation_inr"], Value::Null);
        assert!(!lead.summary.contains("77 crore"));
        assert!(!serde_json::to_string(&lead.anomaly_metrics)
            .unwrap()
            .contains("77 crore"));
    }

    #[test]
    fn finding51_compensation_rejects_bail_bonds_fines_and_non_monetary_counts() {
        let make_seg = |txt: &str| TextSegment {
            doc_role: "primary",
            locator: "p.1".into(),
            page: Some(1),
            raw_text: txt.to_string(),
            norm_text: norm_search(txt),
        };
        assert!(!verify_compensation_inr_in_segments(
            500_000.0,
            &[make_seg(
                "Released on furnishing a personal bond of Rs. 5,00,000/- with two sureties."
            )]
        ));
        assert!(!verify_compensation_inr_in_segments(
            100_000.0,
            &[make_seg(
                "Convict sentenced to pay a fine of Rs. 1,00,000/- in default of payment."
            )]
        ));
        assert!(!verify_compensation_inr_in_segments(
            500_000.0,
            &[make_seg(
                "Over five lakh undertrial prisoners remain in Indian jails pending trial."
            )]
        ));
        assert!(!verify_compensation_inr_in_segments(
            50_000.0,
            &[make_seg("Released on bail bond of Rs. 50,000/-; the State shall pay compensation of Rs. 5,00,000/-.")]
        ));
        // Genuine compensation in both directions must still verify
        assert!(verify_compensation_inr_in_segments(
            500_000.0,
            &[make_seg(
                "The State is directed to pay Rs. 5,00,000/- as compensation to the detenu."
            )]
        ));
        assert!(verify_compensation_inr_in_segments(
            500_000.0,
            &[make_seg(
                "Court awarded interim relief of five lakh rupees to the petitioner."
            )]
        ));
    }

    fn custody_segment(text: &str) -> TextSegment {
        TextSegment {
            doc_role: "primary",
            locator: "p.1".into(),
            page: Some(1),
            raw_text: text.to_string(),
            norm_text: norm_search(text),
        }
    }

    #[test]
    fn custody_release_needs_more_than_directions_or_a_nonperson_handover() {
        for text in [
            "The petitioner shall be released from custody tomorrow.",
            "The detenu is directed to be set at liberty forthwith.",
            "The petitioner is to be released on bail on 2025-06-24.",
            "The accused must be released on 2025-06-24.",
            "The prisoner was to have been released on 2025-06-24.",
            "If the detenu is released on 2025-06-24, the case will be closed.",
            "The order states he shall be immediately released from jail.",
            "We await actual release of the petitioner.",
            "A copy of the order was handed over to counsel on 2025-06-24.",
            "The petitioner was handed over to police custody on 2025-06-24.",
            "The compensation was released on 2025-06-24.",
            "The seized vehicle was released on 2025-06-24.",
            "The release order dated 2025-06-24 was sent to prison.",
        ] {
            let segments = [custody_segment(text)];
            let passage = verify_stage_passage(4, true, &[], &segments, None, None);
            assert!(!passage.verified, "{text}");
            assert!(
                extract_explicit_release_dates(&segments, None).is_empty(),
                "{text}"
            );
        }
    }

    #[test]
    fn custody_release_dates_belong_to_the_event() {
        for text in [
            "He was released from jail and appeared before this court on 2025-06-24.",
            "He was released, as recorded in the report filed on 2025-06-24.",
            "The prisoner was released. An application was handed over on 2025-06-24.",
            "The order directs that he be released from custody on 2025-06-24.",
        ] {
            assert!(
                extract_explicit_release_dates(&[custody_segment(text)], None).is_empty(),
                "{text}"
            );
        }
        for text in [
            "The petitioner was released from jail on 2025-06-24.",
            "He was set at liberty on 24 June 2025.",
            "The detenu was released on bail on 24.06.2025.",
            "The prison released the petitioner on 2025-06-24.",
            "Funds were released on 2025-06-13. He was released on 2025-06-24.",
        ] {
            let segments = [custody_segment(text)];
            assert!(
                verify_stage_passage(4, true, &[], &segments, None, None).verified,
                "{text}"
            );
            assert_eq!(
                extract_explicit_release_dates(&segments, None),
                vec![NaiveDate::from_ymd_opt(2025, 6, 24).unwrap()],
                "{text}"
            );
        }
    }

    #[test]
    fn custody_release_order_preserves_remedy_without_claiming_a_person_went_free() {
        let spec = base_spec("post_acquittal_contempt_overrun");
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let record = make_rec("primary",
            "Supreme Court order dated 2025-05-27 in Crl.A. 1234/2025 directed prisoner be released forthwith. District Jail Ghaziabad delayed release. The court ordered Rs 5 lakh compensation. The release order dated 2025-06-24 was issued.", None, None);
        let out = run_p10(&[record], &ctx).unwrap();
        let metrics = &out.leads[0].anomaly_metrics;
        assert_eq!(metrics["stage_4_release_verified"], true);
        assert_eq!(metrics["release_verified"], false);
        assert_eq!(metrics["release_date"], Value::Null);
        assert_eq!(metrics["release_date_verified"], false);
        assert_eq!(metrics["overrun_days"], Value::Null);
        assert_eq!(metrics["unverified_release_date_claimed"], "2025-06-24");
        assert_eq!(metrics["unverified_overrun_days_claimed"], 28);
    }

    #[test]
    fn custody_release_separates_order_from_later_release_and_honors_disclaimer() {
        let mut spec = base_spec("post_acquittal_contempt_overrun");
        spec.insert("overrun_days".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert("release_date".into(), json!("2025-06-21"));
        spec.insert(
            "judicial_direction_summary".into(),
            json!("The prisoner left on 2025-06-21."),
        );
        spec.insert("contempt_quote".into(), Value::Null);
        let records = [make_rec("primary",
            "In Crl.A. 1234/2025 the court directed that the prisoner be released forthwith. District Jail Ghaziabad delayed release. Compensation was denied. A release order dated 2025-06-21 was issued. The petitioner was released from prison on 2025-06-24.", None, None)];
        for claimed in [true, false] {
            spec.insert("release_verified".into(), json!(claimed));
            let mut ctx = Map::new();
            ctx.insert("innocent_but_locked_up".into(), Value::Object(spec.clone()));
            let out = run_p10(&records, &ctx).unwrap();
            let metrics = &out.leads[0].anomaly_metrics;
            assert_eq!(metrics["stage_4_release_verified"], true);
            assert_eq!(metrics["release_verified"], claimed);
            assert_eq!(metrics["release_date"], Value::Null);
            assert!(!out.leads[0].summary.contains("The prisoner left on"));
            if claimed {
                assert_eq!(
                    metrics["observed_release_dates_in_doc"],
                    json!(["2025-06-24"])
                );
            }
        }
    }

    #[test]
    fn custody_duration_rejects_unrelated_deadlines_and_sentence_lengths() {
        for text in [
            "The court recorded continued detention. The state sought 28 days to file a reply.",
            "Despite the delayed release, the hearing was postponed by 28 days.",
            "The prisoner had served 28 days before bail was granted. Continued detention was alleged.",
            "The prisoner remained in custody for 28 days before bail was granted.",
            "The prisoner was kept in jail for 28 days pending trial.",
            "The court reported a delay of almost 28 days in release.",
            "Counsel denied a 28-day custody overrun.",
            "No delay in release for 28 days was found.",
            "The custody overrun concerned another matter. A 28-day appeal period applied.",
        ] {
            assert!(!verify_overrun_days_in_segments(28, &[custody_segment(text)], None), "{text}");
        }
        let pages = [
            custody_segment("The court found continued detention for 28"),
            custody_segment("days to file an appeal."),
        ];
        assert!(!verify_overrun_days_in_segments(28, &pages, None));
    }

    #[test]
    fn custody_duration_never_turns_approximate_units_into_exact_days() {
        for (days, text) in [
            (350, "The prisoner remained in custody for one year."),
            (75, "The court found continued detention for two months."),
            (234, "Delayed release for 1,234 days was recorded."),
            (2, "A twenty two day custody overrun was recorded."),
        ] {
            assert!(
                !verify_overrun_days_in_segments(days, &[custody_segment(text)], None),
                "{text}"
            );
        }
        for text in [
            "Continued detention for 28 days was recorded.",
            "The release was delayed. The court confirmed a 28-day custody overrun.",
            "The court recorded twenty-eight days of continued detention.",
            "The district jail delayed release by 28 calendar days.",
            "The prisoner remained in custody for a further 28 days after the order.",
        ] {
            assert!(
                verify_overrun_days_in_segments(28, &[custody_segment(text)], None),
                "{text}"
            );
        }
    }

    #[test]
    fn custody_duration_rejects_an_unrelated_start_or_end_date() {
        let order = NaiveDate::from_ymd_opt(2025, 5, 1).unwrap();
        let check = |segment: TextSegment| {
            let segs = [segment];
            let release = extract_explicit_release_dates(&segs, Some(order));
            let pair = release
                .first()
                .filter(|_| order_date_is_documented(&segs, order))
                .map(|&d| (order, d));
            verify_overrun_days_in_segments(28, &segs, pair)
        };
        for text in [
            "Petition filed on 01.05.2025. The prisoner was released on 29.05.2025.",
            "The petition filed on 01.05.2025 challenges an earlier bail order. The prisoner was released on 29.05.2025.",
            "The petition was filed on 01.05.2025. The earlier bail order had been stayed. The prisoner was released on 29.05.2025.",
            "Bail granted on 01.05.2025. The continued detention was reviewed at a hearing on 29.05.2025.",
            "Bail order dated 01.05.2025. Continued detention was challenged by a petition filed on 29.05.2025.",
        ] {
            assert!(!check(custody_segment(text)), "{text}");
        }
        let good = custody_segment("The bail order dated 01.05.2025 directed immediate release. The prisoner remained in custody and was released on 29.05.2025.");
        assert!(check(good));
        assert!(check(custody_segment(
            "The court granted bail on 01.05.2025. The prisoner was released on 29.05.2025."
        )));
        assert!(!verify_overrun_days_in_segments(0, &[], None));
        assert!(verify_overrun_days_in_segments(
            0,
            &[],
            Some((order, order))
        ));
        assert!(!verify_overrun_days_in_segments(
            1,
            &[],
            Some((order, order))
        ));
    }

    #[test]
    fn custody_duration_does_not_copy_an_unverified_window_or_order_date() {
        let mut spec = base_spec("post_acquittal_contempt_overrun");
        spec.insert(
            "overrun_window".into(),
            json!("1990-01-01 to 1991-01-01 (365 days)"),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let records=[make_rec("primary",
            "Order in Crl.A. 1234/2025 directed the prisoner to be released forthwith. District Jail Ghaziabad delayed release for 28 days. The court ordered Rs 5 lakh compensation. The prisoner was released on 2025-06-24.", None,None)];
        let out = run_p10(&records, &ctx).unwrap();
        let lead = &out.leads[0];
        assert_eq!(lead.anomaly_metrics["overrun_days"], 28);
        assert_eq!(lead.anomaly_metrics["overrun_window"], "28 days documented");
        assert_eq!(lead.anomaly_metrics["acquittal_order_date"], Value::Null);
        assert_eq!(lead.anomaly_metrics["acquittal_order_date_verified"], false);
        assert!(!lead.summary.contains("365 days"));
    }

    #[test]
    fn finding52_overrun_days_rejects_calendar_dates_and_statute_sections() {
        let make_seg = |txt: &str| TextSegment {
            doc_role: "primary",
            locator: "p.1".into(),
            page: Some(1),
            raw_text: txt.to_string(),
            norm_text: norm_search(txt),
        };
        assert!(!verify_overrun_days_in_segments(
            30,
            &[make_seg("Order dated 30.05.2025: 2 days delay in release.")],
            None
        ));
        assert!(!verify_overrun_days_in_segments(
            30,
            &[make_seg("On 30.05.2025, the next day, he was released.")],
            None
        ));
        assert!(!verify_overrun_days_in_segments(
            302,
            &[make_seg("Under Section 302 IPC, 2 days delay in release.")],
            None
        ));
        // True 2-day and 28-day durations (including hyphenated and parenthetical) still verify
        assert!(verify_overrun_days_in_segments(
            2,
            &[make_seg("Order dated 30.05.2025: 2 days delay in release.")],
            None
        ));
        assert!(verify_overrun_days_in_segments(
            28,
            &[make_seg("Prisoner suffered a 28-day custody overrun.")],
            None
        ));
        assert!(verify_overrun_days_in_segments(
            28,
            &[make_seg(
                "Delayed release for 28 (twenty-eight) extra days."
            )],
            None
        ));
    }

    #[test]
    fn finding57_and_62_strict_dates_overrun_compliant_crosscheck_archive_and_tokens() {
        let base_recs = vec![make_rec(
            "primary",
            "Order Crl.A. 1234/2025 released forthwith at Ghaziabad with timely compliance.",
            None,
            None,
        )];

        // 1. Non-ISO date fails closed with invalid_dates
        let mut spec_bad_dt = base_spec("post_acquittal_contempt_overrun");
        spec_bad_dt.insert("document_date".into(), json!("2027/01/15"));
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec_bad_dt));
        let out_dt = run_p10(&base_recs, &ctx).expect("p10 bad date");
        assert_eq!(out_dt.unevaluable_count, 1);
        assert_eq!(
            out_dt.engine_meta.get("reason"),
            Some(&json!("invalid_dates"))
        );

        // 2. Negative overrun_days fails closed with invalid_overrun_days
        let mut spec_bad_od = base_spec("timely_release_or_compliant");
        spec_bad_od.insert("overrun_days".into(), json!(-5));
        spec_bad_od.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_bad_od.insert("stage_3_contempt_verified".into(), json!(false));
        let mut ctx_od = Map::new();
        ctx_od.insert("innocent_but_locked_up".into(), Value::Object(spec_bad_od));
        let out_od = run_p10(&base_recs, &ctx_od).expect("p10 neg overrun");
        assert_eq!(out_od.unevaluable_count, 1);
        assert_eq!(
            out_od.engine_meta.get("reason"),
            Some(&json!("invalid_overrun_days"))
        );

        // 3. Future contempt_order_date exceeds as_of_date even when claimed_stage_3=false
        let mut spec_fut = base_spec("timely_release_or_compliant");
        spec_fut.insert("overrun_days".into(), json!(0));
        spec_fut.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_fut.insert("stage_3_contempt_verified".into(), json!(false));
        spec_fut.insert("contempt_order_date".into(), json!("2027-01-15"));
        let mut ctx_fut = Map::new();
        ctx_fut.insert("as_of_date".into(), json!("2026-06-01"));
        ctx_fut.insert("innocent_but_locked_up".into(), Value::Object(spec_fut));
        let out_fut = run_p10(&base_recs, &ctx_fut).expect("p10 future contempt date");
        assert_eq!(out_fut.unevaluable_count, 1);
        assert_eq!(
            out_fut.engine_meta.get("reason"),
            Some(&json!("date_after_as_of_date"))
        );

        // 4. timely_release_or_compliant with claimed_stage_2/3=false fails closed if doc has unnegated Stage 2/3 or compensation
        let mut spec_comp = base_spec("timely_release_or_compliant");
        spec_comp.insert("overrun_days".into(), json!(0));
        spec_comp.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_comp.insert("stage_3_contempt_verified".into(), json!(false));
        spec_comp.insert("compensation_inr".into(), json!(500_000));
        let mut ctx_comp = Map::new();
        ctx_comp.insert("innocent_but_locked_up".into(), Value::Object(spec_comp));
        let comp_recs = vec![make_rec(
            "primary",
            "Order Crl.A. 1234/2025 at Ghaziabad: continued detention recorded; State directed to pay compensation of Rs. 5,00,000/-.",
            None,
            None,
        )];
        let out_comp = run_p10(&comp_recs, &ctx_comp).expect("p10 compliant contradiction");
        assert_eq!(out_comp.cleared_count, 0);
        assert_eq!(out_comp.unevaluable_count, 1);
        assert_eq!(
            out_comp.engine_meta.get("reason"),
            Some(&json!("contradictory_compliant_spec"))
        );

        // 5. Finding #62: dot/slash archive_member ("../") fails closed instead of failing open
        let arc_rec = make_rec(
            "primary",
            "Order Crl.A. 1234/2025 released forthwith at Ghaziabad.",
            Some("order1.pdf"),
            None,
        );
        let (filtered, failed) = apply_archive_member_filter(&[&arc_rec], "../");
        assert!(failed);
        assert!(filtered.is_empty());

        // 6. Finding #62: duplicated normalized tokens fail MIN_EVIDENCE_TOKENS; >10 distinct fail MAX_EVIDENCE_TOKENS
        let mut spec_dup = base_spec("post_acquittal_contempt_overrun");
        spec_dup.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Ghaziabad", "ghaziabad"]),
        );
        let mut ctx_dup = Map::new();
        ctx_dup.insert("innocent_but_locked_up".into(), Value::Object(spec_dup));
        let out_dup = run_p10(&base_recs, &ctx_dup).expect("p10 dup tokens");
        assert_eq!(out_dup.unevaluable_count, 1);
        assert_eq!(
            out_dup.engine_meta.get("reason"),
            Some(&json!("insufficient_evidence_tokens"))
        );

        let mut spec_many = base_spec("post_acquittal_contempt_overrun");
        let eleven: Vec<String> = (1..=11).map(|i| format!("tok-{i}")).collect();
        spec_many.insert("custody_order_evidence_tokens".into(), json!(eleven));
        let mut ctx_many = Map::new();
        ctx_many.insert("innocent_but_locked_up".into(), Value::Object(spec_many));
        let out_many = run_p10(&base_recs, &ctx_many).expect("p10 many tokens");
        assert_eq!(out_many.unevaluable_count, 1);
        assert_eq!(
            out_many.engine_meta.get("reason"),
            Some(&json!("too_many_evidence_tokens"))
        );
    }

    #[test]
    fn stack02_p10_digest_gate_numeric_caps_formatting_zero_comp_f004_prose_and_meta_scrub() {
        // 1. VB-L70: truncation never bisects [REDACTED_*] tokens
        let t1 = truncate_chars_with_ellipsis("Prisoner [REDACTED_AADHAAR] order", 18);
        assert!(
            !t1.contains("[REDACTED_") || t1.contains("[REDACTED_AADHAAR]"),
            "must not bisect redaction token: {t1}"
        );
        let t2 = truncate_chars("Prisoner [REDACTED_AADHAAR] order", 17);
        assert!(
            !t2.contains("[REDACTED_") || t2.contains("[REDACTED_AADHAAR]"),
            "must not bisect redaction token: {t2}"
        );

        // 2. VB-M107: f64 overflow & domain caps + string-based format_commas_f64_2
        assert_eq!(parse_optional_nonneg_float(Some(&json!(1e307))), None);
        assert_eq!(parse_optional_nonneg_float(Some(&json!(1e14))), None);
        assert_eq!(
            parse_optional_nonneg_float(Some(&json!(500_000.0))),
            Some(500_000.0)
        );
        assert_eq!(
            parse_optional_nonneg_int(Some(&json!(MAX_OVERRUN_DAYS + 1))),
            None
        );
        assert_eq!(
            parse_optional_nonneg_int(Some(&json!(MAX_OVERRUN_DAYS))),
            Some(MAX_OVERRUN_DAYS)
        );
        let big_fmt = format_commas_f64_2(1e20);
        assert!(
            big_fmt.starts_with("100,000,000,000,000,000,000.00"),
            "must not truncate >= u64::MAX to 0.00: {big_fmt}"
        );

        let valid_recs = vec![make_rec(
            "primary",
            "Supreme Court order dated 2025-05-27 in Crl.A. 1234/2025 directed prisoner be released forthwith. District Jail Ghaziabad delayed release for 28 days; Court ordered Rs 5 lakh compensation and recorded prisoner was subsequently released on 2025-06-24.",
            None,
            None,
        )];

        // 3. VB-H59: single-doc secondary_digest_verified=false does NOT fail closed,
        //    while string digest_verified="false" DOES fail closed.
        let spec_single = base_spec("post_acquittal_contempt_overrun");
        let mut ctx_single = Map::new();
        ctx_single.insert(
            "innocent_but_locked_up".into(),
            Value::Object(spec_single.clone()),
        );
        ctx_single.insert("secondary_digest_verified".into(), json!(false));
        let out_single = run_p10(&valid_recs, &ctx_single).expect("p10 single sec false");
        assert_eq!(out_single.leads.len(), 1);

        let mut ctx_str_false = Map::new();
        ctx_str_false.insert("innocent_but_locked_up".into(), Value::Object(spec_single));
        ctx_str_false.insert("digest_verified".into(), json!("false"));
        let out_str_false = run_p10(&valid_recs, &ctx_str_false).expect("p10 str false");
        assert_eq!(out_str_false.unevaluable_count, 1);
        assert_eq!(
            out_str_false.engine_meta.get("reason"),
            Some(&json!("digest_verification_failed"))
        );

        // 4. VB-M107: extreme compensation_inr and overrun_days fail closed
        let mut spec_big_comp = base_spec("post_acquittal_contempt_overrun");
        spec_big_comp.insert("compensation_inr".into(), json!(1e307));
        let mut ctx_big_comp = Map::new();
        ctx_big_comp.insert(
            "innocent_but_locked_up".into(),
            Value::Object(spec_big_comp),
        );
        let out_big_comp = run_p10(&valid_recs, &ctx_big_comp).expect("p10 big comp");
        assert_eq!(out_big_comp.unevaluable_count, 1);
        assert_eq!(
            out_big_comp.engine_meta.get("reason"),
            Some(&json!("invalid_compensation_inr"))
        );

        let mut spec_big_od = base_spec("post_acquittal_contempt_overrun");
        spec_big_od.insert("overrun_days".into(), json!(999_999));
        let mut ctx_big_od = Map::new();
        ctx_big_od.insert("innocent_but_locked_up".into(), Value::Object(spec_big_od));
        let out_big_od = run_p10(&valid_recs, &ctx_big_od).expect("p10 big od");
        assert_eq!(out_big_od.unevaluable_count, 1);
        assert_eq!(
            out_big_od.engine_meta.get("reason"),
            Some(&json!("invalid_overrun_days"))
        );

        // 5. VB-M107: compensation_inr=0.0 does NOT auto-verify, and F004 rejection suppresses
        //    untrusted contempt_quote / judicial_direction_summary prose in lead.summary.
        let mut spec_f004 = base_spec("bail_or_release_order_contempt");
        spec_f004.insert("is_anchor_case".into(), json!(false));
        spec_f004.insert("overrun_days".into(), Value::Null);
        spec_f004.insert("compensation_inr".into(), json!(0.0));
        spec_f004.insert(
            "contempt_quote".into(),
            json!("Unverified claim of 999-day detention and Rs 77 crore award."),
        );
        spec_f004.insert(
            "judicial_direction_summary".into(),
            json!("Unverified spec prose claiming Rs 77 crore payment."),
        );
        spec_f004.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Bail Order", "Ghaziabad"]),
        );
        spec_f004.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["continued detention", "contempt notice"]),
        );
        let mut ctx_f004 = Map::new();
        ctx_f004.insert("innocent_but_locked_up".into(), Value::Object(spec_f004));
        let recs_f004 = vec![make_rec(
            "primary",
            "Bail Order at Ghaziabad directed release forthwith; prisoner remained in continued detention and contempt notice was issued before release on 2025-06-24.",
            None,
            None,
        )];
        let out_f004 = run_p10(&recs_f004, &ctx_f004).expect("p10 zero comp f004");
        assert_eq!(out_f004.leads.len(), 1);
        let lead_f004 = &out_f004.leads[0];
        assert_eq!(
            lead_f004.anomaly_metrics.get("compensation_inr"),
            Some(&Value::Null)
        );
        assert_eq!(
            lead_f004.anomaly_metrics.get("compensation_inr_verified"),
            Some(&json!(false))
        );
        assert!(!lead_f004.summary.contains("77 crore"));
        assert!(!lead_f004.summary.contains("999-day"));

        // 6. VB-H57: dirty case_key with PII & forbidden terms is scrubbed in engine_meta & summary
        let mut spec_dirty = base_spec("post_acquittal_contempt_overrun");
        spec_dirty.insert("case_key".into(), json!("fraud-case-user@example.com"));
        let mut ctx_dirty = Map::new();
        ctx_dirty.insert("innocent_but_locked_up".into(), Value::Object(spec_dirty));
        let out_dirty = run_p10(&valid_recs, &ctx_dirty).expect("p10 dirty meta");
        let meta_ck = out_dirty.engine_meta["case_key"].as_str().unwrap_or("");
        let meta_sum = out_dirty.engine_meta["summary"].as_str().unwrap_or("");
        assert!(!meta_ck.to_ascii_lowercase().contains("fraud"));
        assert!(!meta_ck.contains("user@example.com"));
        assert!(!meta_sum.to_ascii_lowercase().contains("fraud"));
        assert!(!meta_sum.contains("user@example.com"));
    }

    #[test]
    fn vb2_h26_h27_h28_h37_m44_m45_p10_fixes() {
        // 1. VB2-AWD-H26: Punctuation / 1-char evidence tokens fail closed.
        let mut spec_punct = base_spec("post_acquittal_contempt_overrun");
        spec_punct.insert("custody_order_evidence_tokens".into(), json!([".", ","]));
        spec_punct.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["a", "b"]),
        );
        let mut ctx_punct = Map::new();
        ctx_punct.insert("innocent_but_locked_up".into(), Value::Object(spec_punct));
        let recs_any = vec![make_rec(
            "primary",
            "Notification of holiday schedule, effective immediately across all administrative offices a b.",
            None,
            None,
        )];
        let out_punct = run_p10(&recs_any, &ctx_punct).expect("p10 h26");
        assert_eq!(out_punct.unevaluable_count, 1);
        assert_eq!(
            out_punct.engine_meta.get("reason"),
            Some(&json!("invalid_evidence_tokens"))
        );

        // 2. VB2-AWD-H27: Left-edge PII anchor scrubbed BEFORE window slicing.
        let pad_left = "Court proceedings preamble record text for case file. ".repeat(10);
        let pad_right = " Subsequent administrative compliance registry entry.".repeat(10);
        let raw_pii = format!(
            "{pad_left}Petitioner Ramesh Verma S/o Mahesh Verma, R/o House No. 14, Sector 9, Lucknow; Bank A/c No. 123456789012; Crl.A. 1234/2025 released forthwith.{pad_right}"
        );
        let win = extract_verbatim_window(&raw_pii, "Crl.A. 1234/2025", 220);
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
            "A".repeat(425)
        );
        let cleaned_quote = clean_primary_quote_str(&stat_str, Some(450));
        assert!(
            aiwatchdogs_core::safety::scan_forbidden_terms(&cleaned_quote).is_empty(),
            "post-truncation quote must pass BNS neutrality lint: {cleaned_quote}"
        );

        // 4. VB2-AWD-H37: PDF ligatures / soft hyphens in Stage 2/3 passages and primary-doc
        //    Stage 3 contempt block timely_release_or_compliant false clearances.
        let mut spec_lig = base_spec("timely_release_or_compliant");
        spec_lig.insert("overrun_days".into(), json!(0));
        spec_lig.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_lig.insert("stage_3_contempt_verified".into(), json!(false));
        spec_lig.insert("acquittal_order_date".into(), json!("2025-05-27"));
        spec_lig.insert("release_date".into(), json!("2025-05-27"));
        spec_lig.insert("compensation_inr".into(), Value::Null);
        spec_lig.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Crl.A. 1234/2025", "Ghaziabad"]),
        );
        spec_lig.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["Ghaziabad", "2025-05-27"]),
        );
        let mut ctx_lig = Map::new();
        ctx_lig.insert(
            "innocent_but_locked_up".into(),
            Value::Object(spec_lig.clone()),
        );
        let recs_lig = vec![make_rec(
            "primary",
            "Supreme Court order in Crl.A. 1234/2025 at Ghaziabad recorded illegal con\u{FB01}nement and issued con\u{00AD}tempt notice before prisoner was released on 2025-05-27.",
            None,
            None,
        )];
        let out_lig = run_p10(&recs_lig, &ctx_lig).expect("p10 h37 ligature");
        assert_eq!(out_lig.cleared_count, 0);
        assert_eq!(out_lig.unevaluable_count, 1);
        assert_eq!(
            out_lig.engine_meta.get("reason"),
            Some(&json!("contradictory_compliant_spec"))
        );

        // Dual-doc where primary doc contains Stage 3 contempt notice while secondary doc is clean:
        let mut spec_dual = spec_lig;
        spec_dual.insert("secondary_role".into(), json!("contempt_order_document"));
        spec_dual.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["compliance report", "Ghaziabad"]),
        );
        let mut ctx_dual = Map::new();
        ctx_dual.insert("innocent_but_locked_up".into(), Value::Object(spec_dual));
        let recs_dual = vec![
            make_rec(
                "primary",
                "Supreme Court order in Crl.A. 1234/2025 at Ghaziabad initiated contempt proceedings against prison superintendent.",
                None,
                None,
            ),
            make_rec(
                "secondary",
                "Jail compliance report from Ghaziabad confirming administrative file closed on 2025-05-27.",
                None,
                None,
            ),
        ];
        let out_dual = run_p10(&recs_dual, &ctx_dual).expect("p10 h37 primary stage 3");
        assert_eq!(out_dual.cleared_count, 0);
        assert_eq!(out_dual.unevaluable_count, 1);
        assert_eq!(
            out_dual.engine_meta.get("reason"),
            Some(&json!("contradictory_compliant_spec"))
        );

        // 5. VB2-AWD-M44: Verified positive overrun_days (30) contradicting derived (release - acquittal = 2)
        //    is rejected and must not escalate to Severity::Critical or emit contradictory overrun_window.
        let mut spec_od = base_spec("bail_or_release_order_contempt");
        spec_od.insert("is_anchor_case".into(), json!(false));
        spec_od.insert("acquittal_order_date".into(), json!("2024-06-01"));
        spec_od.insert("release_date".into(), json!("2024-06-03"));
        spec_od.insert("overrun_days".into(), json!(30));
        spec_od.insert("overrun_window".into(), Value::Null);
        spec_od.insert("compensation_inr".into(), Value::Null);
        spec_od.insert("stage_3_contempt_verified".into(), json!(false));
        spec_od.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Bail Order", "Ghaziabad"]),
        );
        spec_od.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["continued detention", "released"]),
        );
        let mut ctx_od = Map::new();
        ctx_od.insert("innocent_but_locked_up".into(), Value::Object(spec_od));
        let recs_od = vec![make_rec(
            "primary",
            "Bail Order at Ghaziabad dated 01-06-2024 directed immediate release; petitioner remained in continued detention until released on 03-06-2024. The State sought 30 days to file an affidavit.",
            None,
            None,
        )];
        let out_od = run_p10(&recs_od, &ctx_od).expect("p10 m44 overrun mismatch");
        assert_eq!(out_od.leads.len(), 1);
        let lead_od = &out_od.leads[0];
        assert_eq!(
            lead_od.anomaly_metrics.get("overrun_days"),
            Some(&Value::Null)
        );
        assert_eq!(
            lead_od.anomaly_metrics.get("overrun_days_verified"),
            Some(&json!(false))
        );
        assert_eq!(lead_od.severity, Severity::High);
        assert!(!lead_od
            .anomaly_metrics
            .get("overrun_window")
            .and_then(Value::as_str)
            .unwrap_or("")
            .contains("30 days"));

        // 6. VB2-AWD-M45: Bail / personal bond following "costs" cue must NOT verify as compensation.
        let bond_segs = vec![TextSegment {
            doc_role: "primary",
            locator: "page=1".to_string(),
            page: Some(1),
            raw_text: "No order as to costs; petitioner shall be released on furnishing a personal bond of Rs. 5,00,000.".to_string(),
            norm_text: String::new(),
        }];
        assert!(!verify_compensation_inr_in_segments(500_000.0, &bond_segs));
        let bond_segs2 = vec![TextSegment {
            doc_role: "primary",
            locator: "page=1".to_string(),
            page: Some(1),
            raw_text: "Costs waived, subject to furnishing a personal bond of Rs. 5,00,000 to the satisfaction of the trial court.".to_string(),
            norm_text: String::new(),
        }];
        assert!(!verify_compensation_inr_in_segments(500_000.0, &bond_segs2));
    }

    #[test]
    fn w3_m09_p10_fails_closed_when_configured_secondary_unloaded() {
        let primary_only_flagged = vec![make_rec(
            "primary",
            "Supreme Court order Crl.A. 1234/2025 released forthwith at Ghaziabad; contempt order noted continued detention.",
            None,
            None,
        )];
        let primary_only_timely = vec![make_rec(
            "primary",
            "Supreme Court order Crl.A. 1234/2025 released forthwith at Ghaziabad; District Jail Ghaziabad verified timely release on same day.",
            None,
            None,
        )];

        let mut timely_spec = base_spec("timely_release_or_compliant");
        timely_spec.insert("overrun_days".into(), json!(0));
        timely_spec.insert("release_date".into(), json!("2025-05-27"));
        timely_spec.insert("overrun_window".into(), Value::Null);
        timely_spec.insert("stage_2_continued_detention_verified".into(), json!(false));
        timely_spec.insert("stage_3_contempt_verified".into(), json!(false));
        timely_spec.insert("compensation_inr".into(), Value::Null);
        timely_spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Ghaziabad", "released forthwith"]),
        );
        timely_spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["timely release", "Ghaziabad"]),
        );

        // Sanity check: without secondary config, timely_spec clears cleanly.
        let mut ctx_timely_ok = Map::new();
        ctx_timely_ok.insert(
            "innocent_but_locked_up".into(),
            Value::Object(timely_spec.clone()),
        );
        let out_timely_ok =
            run_p10(&primary_only_timely, &ctx_timely_ok).expect("p10 timely baseline");
        assert_eq!(out_timely_ok.cleared_count, 1);
        assert_eq!(out_timely_ok.unevaluable_count, 0);

        // 1. secondary_expected_sha256 without secondary records fails closed (never clears).
        let mut ctx_sha = Map::new();
        ctx_sha.insert("innocent_but_locked_up".into(), Value::Object(timely_spec));
        ctx_sha.insert("secondary_expected_sha256".into(), json!("c".repeat(64)));
        let out_sha = run_p10(&primary_only_timely, &ctx_sha).expect("p10 sec sha unloaded");
        assert!(out_sha.leads.is_empty());
        assert_eq!(out_sha.cleared_count, 0);
        assert_eq!(out_sha.unevaluable_count, 1);
        assert_eq!(
            out_sha.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );

        // 2. spec["secondary_role"] without secondary records fails closed.
        let mut spec_role = base_spec("bail_or_release_order_contempt");
        spec_role.insert("secondary_role".into(), json!("contempt_order_document"));
        spec_role.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Ghaziabad", "released forthwith"]),
        );
        spec_role.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["contempt order", "continued detention"]),
        );
        let mut ctx_role = Map::new();
        ctx_role.insert("innocent_but_locked_up".into(), Value::Object(spec_role));
        let out_role = run_p10(&primary_only_flagged, &ctx_role).expect("p10 sec role unloaded");
        assert!(out_role.leads.is_empty());
        assert_eq!(out_role.cleared_count, 0);
        assert_eq!(out_role.unevaluable_count, 1);
        assert_eq!(
            out_role.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );

        // 3. Rejected non-HTTPS secondary_url without secondary records fails closed.
        let mut spec_http = base_spec("bail_or_release_order_contempt");
        spec_http.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Ghaziabad", "released forthwith"]),
        );
        spec_http.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["contempt order", "continued detention"]),
        );
        let mut ctx_http = Map::new();
        ctx_http.insert(
            "innocent_but_locked_up".into(),
            Value::Object(spec_http.clone()),
        );
        ctx_http.insert(
            "retrieval_url".into(),
            json!("https://sci.gov.in/order.pdf"),
        );
        ctx_http.insert(
            "secondary_url".into(),
            json!("http://sci.gov.in/insecure-contempt.pdf"),
        );
        let out_http = run_p10(&primary_only_flagged, &ctx_http).expect("p10 sec http unloaded");
        assert!(out_http.leads.is_empty());
        assert_eq!(out_http.unevaluable_count, 1);
        assert_eq!(
            out_http.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );

        // 4. secondary_path without secondary records fails closed in direct run_p10.
        let mut ctx_path = Map::new();
        ctx_path.insert(
            "innocent_but_locked_up".into(),
            Value::Object(spec_http.clone()),
        );
        ctx_path.insert("secondary_path".into(), json!("/tmp/missing-sec-p10.pdf"));
        let out_path = run_p10(&primary_only_flagged, &ctx_path).expect("p10 sec path unloaded");
        assert!(out_path.leads.is_empty());
        assert_eq!(out_path.unevaluable_count, 1);
        assert_eq!(
            out_path.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );

        // 5. Same URL for secondary_url and retrieval_url with no other secondary config still works.
        let mut ctx_same = Map::new();
        ctx_same.insert("innocent_but_locked_up".into(), Value::Object(spec_http));
        ctx_same.insert(
            "retrieval_url".into(),
            json!("https://sci.gov.in/single-order.pdf"),
        );
        ctx_same.insert(
            "secondary_url".into(),
            json!("https://sci.gov.in/single-order.pdf"),
        );
        let out_same = run_p10(&primary_only_flagged, &ctx_same).expect("p10 same url");
        assert_eq!(out_same.leads.len(), 1);
        assert_eq!(out_same.unevaluable_count, 0);
    }

    #[test]
    fn dec13_audit_p10_pr275_276_278_real_indian_custody_cases() {
        // 1. PR #275: Flagship Anchor Case #1 phrasing ("remained under illegal confinement over a period of 98 days"),
        //    "kept under illegal confinement for 15 days", named prisons, and "delay of N days in releasing".
        for (days, text) in [
            (
                98,
                "Court recorded that detenu admittedly remained under illegal confinement over a period of 98 days and granted liberty to avail appropriate remedy.",
            ),
            (
                15,
                "The petitioner was kept under illegal confinement for 15 days after the bail order.",
            ),
            (
                28,
                "The prisoner remained in custody at Central Jail Tihar for 28 days after acquittal.",
            ),
            (
                28,
                "The detenu remained in custody at District Jail, Ghaziabad for 28 days.",
            ),
            (
                28,
                "There was a delay of 28 days in releasing the prisoner despite service of order.",
            ),
        ] {
            assert!(
                verify_overrun_days_in_segments(days, &[custody_segment(text)], None),
                "expected duration match ({days}d): {text}"
            );
        }

        // PR #275: OTHER_EVENT_DATE must NOT reject Indian case/FIR/petition numbers.
        let order_dt = NaiveDate::from_ymd_opt(2023, 12, 26).unwrap();
        for text in [
            "In Writ Petition 498/2022, the detention order was quashed on 26.12.2023.",
            "In CRL.A. 123/2021 arising from FIR No. 45/2020, the appellant was acquitted on 26.12.2023.",
            "In Writ Petition 498/2022, the impugned detention order dated 10.05.2023 was quashed on 26.12.2023.",
        ] {
            assert!(
                order_date_is_documented(&[custody_segment(text)], order_dt),
                "expected order date verified: {text}"
            );
        }

        // PR #275: span == 0 / days == 1 allows explicit "1 day" text fallback.
        let same_day = NaiveDate::from_ymd_opt(2025, 5, 1).unwrap();
        assert!(verify_overrun_days_in_segments(
            1,
            &[custody_segment("Delayed release for 1 day was recorded.")],
            Some((same_day, same_day))
        ));

        // PR #275: timely_release_or_compliant with overrun_days: 0 verifies cleanly even
        // when acq_dt / release_dt are omitted (124/134 real manifest control tasks).
        let mut timely_spec = base_spec("timely_release_or_compliant");
        timely_spec.insert("overrun_days".into(), json!(0));
        timely_spec.insert("acquittal_order_date".into(), Value::Null);
        timely_spec.insert("release_date".into(), json!("2024-11-27"));
        timely_spec.insert("stage_1_acquittal_verified".into(), json!(false));
        timely_spec.insert("stage_2_continued_detention_verified".into(), json!(false));
        timely_spec.insert("stage_3_contempt_verified".into(), json!(false));
        timely_spec.insert("stage_4_release_verified".into(), json!(true));
        timely_spec.insert("release_verified".into(), json!(true));
        timely_spec.insert("compensation_inr".into(), Value::Null);
        timely_spec.insert(
            "judicial_direction_summary".into(),
            json!("Accordingly, he has been released on bail in compliance with court order."),
        );
        timely_spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["HCP 2805/2024", "released on bail"]),
        );
        timely_spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["27.11.2024", "released on bail"]),
        );
        let mut ctx_timely = Map::new();
        ctx_timely.insert("innocent_but_locked_up".into(), Value::Object(timely_spec));
        let recs_timely = vec![make_rec(
            "primary",
            "In HCP 2805/2024 the detenu was released on bail on 27.11.2024 without delay.",
            None,
            None,
        )];
        let out_timely = run_p10(&recs_timely, &ctx_timely).expect("p10 timely od 0");
        assert_eq!(out_timely.cleared_count, 1);
        assert_eq!(out_timely.unevaluable_count, 0);
        assert!(
            out_timely.engine_meta["summary"]
                .as_str()
                .unwrap_or("")
                .contains("Accordingly, he has been released on bail"),
            "timely summary prose must not be wiped by overrun_days: 0: {}",
            out_timely.engine_meta["summary"]
        );

        // 2. PR #276: NHRC/SHRC "recommended", SC/HC "set aside", "should be"/"may be" paid,
        //    "State's objection was rejected and compensation awarded", "exemplary costs",
        //    co-located separate awards, and "twenty" in OTHER_AMOUNT_PREFIX.
        for (amt, text) in [
            (
                200_000.0,
                "The NHRC recommended monetary relief of Rs. 2,00,000 to the victim of unlawful detention.",
            ),
            (
                500_000.0,
                "The detention order is set aside and the State is directed to pay compensation of Rs. 5 lakh.",
            ),
            (
                200_000.0,
                "Compensation of Rs. 2,00,000 should be paid to the petitioner within four weeks.",
            ),
            (
                100_000.0,
                "Interim relief of Rs. 1,00,000 may be paid by the State to the detenu.",
            ),
            (
                500_000.0,
                "The State's objection was rejected and compensation of Rs. 5 lakh was awarded.",
            ),
            (
                200_000.0,
                "The High Court imposed exemplary costs of Rs. 2,00,000 on the State for illegal custody.",
            ),
            (
                150_000.0,
                "The court awarded compensation of Rs. 1,50,000 and one lakh costs to the petitioner.",
            ),
        ] {
            assert!(
                check_award(amt, text),
                "expected compensation verified ({amt}): {text}"
            );
        }
        assert!(
            !check_award(
                200_000.0,
                "The court awarded compensation of twenty two lakh rupees."
            ),
            "twenty two lakh must not match two lakh"
        );
        assert!(
            !check_award(
                500_000.0,
                "The award of compensation of Rs. 5 lakh is hereby set aside."
            ),
            "setting aside the compensation award itself must remain rejected"
        );

        // PR #276: verified compensation case must preserve non_release_reason!
        let mut comp_spec = base_spec("post_acquittal_contempt_overrun");
        comp_spec.insert("compensation_inr".into(), json!(500_000));
        let expected_reason = comp_spec["non_release_reason"]
            .as_str()
            .unwrap()
            .to_string();
        let mut ctx_comp = Map::new();
        ctx_comp.insert("innocent_but_locked_up".into(), Value::Object(comp_spec));
        let recs_comp = vec![make_rec(
            "primary",
            "Supreme Court order dated 2025-05-27 in Crl.A. 1234/2025 directed prisoner be released forthwith. District Jail Ghaziabad delayed release for 28 days; Court ordered Rs 5 lakh compensation and recorded prisoner was subsequently released on 2025-06-24.",
            None,
            None,
        )];
        let out_comp = run_p10(&recs_comp, &ctx_comp).expect("p10 verified comp reason");
        assert_eq!(out_comp.leads.len(), 1);
        assert_eq!(
            out_comp.leads[0].anomaly_metrics["compensation_inr_verified"],
            json!(true)
        );
        assert_eq!(
            out_comp.leads[0].anomaly_metrics["non_release_reason"],
            json!(expected_reason)
        );

        // 3. PR #278: Named prisons, judicial custody, preventive detention, regular/interim bail,
        //    handed over, pursuant to the bail order, and RELEASE_REMEDY without STAGE_4_NEGATION_RE
        //    plus textual dates and passive "release order was issued on <DATE>".
        let rel_dt = NaiveDate::from_ymd_opt(2025, 6, 24).unwrap();
        for text in [
            "The detenu was released from Central Jail, Ghaziabad on 24.06.2025.",
            "The prisoner was released from District Jail Aurangabad on 24.06.2025.",
            "He was released from judicial custody on 24 June 2025.",
            "The petitioner was released from preventive detention on 24.06.2025.",
            "He was released on regular bail on 24.06.2025.",
            "She was released on interim bail on 24th June 2025.",
            "The detenu was handed over to his legal heirs on 24.06.2025.",
            "The accused pursuant to the bail order was released on 2025-06-24.",
        ] {
            let segs = [custody_segment(text)];
            assert!(
                verify_stage_passage(4, true, &[], &segs, None, None).verified,
                "expected Stage 4 physical release verified: {text}"
            );
            assert_eq!(
                extract_explicit_release_dates(&segs, None),
                vec![rel_dt],
                "expected release date extracted: {text}"
            );
        }

        for remedy_text in [
            "The prisoner was not released until the release order dated 03.04.2024.",
            "Prison authorities failed to release him until the release order dated 15th August 2024.",
            "The release order was issued on 15th August 2024.",
            "The release order dated 15 August 2024 was issued.",
        ] {
            let ev = verify_passage(
                4,
                true,
                &[],
                &[custody_segment(remedy_text)],
                None,
                None,
                &RELEASE_REMEDY,
                true,
            );
            assert!(
                ev.verified,
                "expected RELEASE_REMEDY verified: {remedy_text}"
            );
        }
        assert!(
            !verify_passage(
                4,
                true,
                &[],
                &[custody_segment(
                    "No release order was issued on 15 August 2024."
                )],
                None,
                None,
                &RELEASE_REMEDY,
                true,
            )
            .verified,
            "negated release order must remain rejected"
        );
    }

    #[test]
    fn eng02_release_remedy_utf8_and_unicode_whitespace_no_panic() {
        // Must not panic on U+2028 (Line Separator), U+2029 (Paragraph Separator), U+1680 (Ogham Space),
        // or U+017F (Latin long s 'ſ').
        for text in [
            "Court sent\u{2028}release order on 2025-06-24.",
            "Court sent\u{2029}release order on 2025-06-24.",
            "Court sent\u{1680}release order on 2025-06-24.",
            "Court pa\u{017f}\u{017f}ed release order on 2025-06-24.",
        ] {
            let ev = verify_passage(
                4,
                true,
                &[],
                &[custody_segment(text)],
                None,
                None,
                &RELEASE_REMEDY,
                true,
            );
            assert!(
                ev.verified,
                "expected non-panicking verification for: {text:?}"
            );
        }
        assert_eq!(
            strip_invisible_and_nfkc("a\u{2028}b\u{2029}c\u{1680}d"),
            "a b c d"
        );
    }

    #[test]
    fn eng24_compound_compensation_amounts_reject_undercount_suffixes() {
        // Hyphenated tens ("twenty-two lakh"), 'and'-joined compound ("Rs 5 lakh and 25 thousand",
        // "Rs 1 crore and 5 lakh"), and multiplied hundred ("five hundred thousand") must NOT verify
        // their trailing sub-parts alone.
        let s1 = [custody_segment(
            "The High Court awarded twenty-two lakh rupees as compensation for illegal detention.",
        )];
        assert!(
            !verify_compensation_inr_in_segments(200_000.0, &s1),
            "twenty-two lakh must not verify 2 lakh"
        );

        let s2 = [custody_segment(
            "The High Court awarded compensation of Rs 5 lakh and 25 thousand for unlawful detention.",
        )];
        assert!(
            !verify_compensation_inr_in_segments(25_000.0, &s2),
            "Rs 5 lakh and 25 thousand must not verify 25,000"
        );
        assert!(
            !verify_compensation_inr_in_segments(500_000.0, &s2),
            "Rs 5 lakh and 25 thousand must not verify 5,00,000 alone"
        );

        let s3 = [custody_segment(
            "The Court directed payment of compensation of Rs 1 crore and 5 lakh to the petitioner.",
        )];
        assert!(
            !verify_compensation_inr_in_segments(500_000.0, &s3),
            "Rs 1 crore and 5 lakh must not verify 5 lakh"
        );

        let s4 = [custody_segment(
            "The Court awarded five hundred thousand rupees as compensation for illegal custody.",
        )];
        assert!(
            !verify_compensation_inr_in_segments(100_000.0, &s4),
            "five hundred thousand must not verify 100,000"
        );

        // Positive control: standalone twenty-five lakh still verifies cleanly.
        let s_ok = [custody_segment(
            "The High Court awarded twenty-five lakh rupees as compensation for illegal detention.",
        )];
        assert!(verify_compensation_inr_in_segments(2_500_000.0, &s_ok));
    }

    #[test]
    fn eng46_overrun_days_zero_blocked_by_interval_conflict() {
        let mut spec = base_spec("warrant_or_faster_transmission_delay");
        spec.insert("stage_1_acquittal_verified".into(), json!(true));
        spec.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec.insert("stage_3_contempt_verified".into(), json!(false));
        spec.insert("stage_4_release_verified".into(), json!(true));
        spec.insert("acquittal_order_date".into(), json!("2025-01-01"));
        spec.insert("release_date".into(), json!("2025-02-15"));
        spec.insert("contempt_filing_date".into(), Value::Null);
        spec.insert("contempt_order_date".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert("overrun_days".into(), json!(0));
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["bail order", "FASTER"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["without delay", "subsequently released"]),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let recs = vec![make_rec(
            "primary",
            "Bail order transmitted via FASTER on 01.01.2025. The State shall file a reply without delay. The prisoner was subsequently released.",
            None,
            None,
        )];
        let out = run_p10(&recs, &ctx).expect("p10 eng46");
        assert_eq!(out.leads.len(), 1, "expected lead: {:?}", out.engine_meta);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("overrun_days"),
            Some(&Value::Null),
            "overrun_days=0 must NOT verify when derived_overrun_days=45"
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("overrun_days_verified"),
            Some(&json!(false))
        );
    }

    #[test]
    fn eng47_timely_release_rejects_claimed_compensation_and_documented_release_overrun() {
        // 1. Spec claims compensation_inr > 0 alongside timely_release_or_compliant -> contradictory_compliant_spec.
        let mut spec_comp = base_spec("timely_release_or_compliant");
        spec_comp.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_comp.insert("stage_3_contempt_verified".into(), json!(false));
        spec_comp.insert("overrun_days".into(), Value::Null);
        spec_comp.insert("release_date".into(), Value::Null);
        spec_comp.insert("compensation_inr".into(), json!(500_000.0));
        let mut ctx_comp = Map::new();
        ctx_comp.insert("innocent_but_locked_up".into(), Value::Object(spec_comp));
        let recs_clean = vec![make_rec(
            "primary",
            "The accused was acquitted on 01.01.2025 and released from Central Jail on 01.01.2025.",
            None,
            None,
        )];
        let out_comp = run_p10(&recs_clean, &ctx_comp).expect("p10 eng47 comp");
        assert_eq!(out_comp.cleared_count, 0);
        assert_eq!(out_comp.unevaluable_count, 1);
        assert_eq!(
            out_comp.engine_meta.get("reason"),
            Some(&json!("contradictory_compliant_spec"))
        );

        // 2. Spec sets release_date=null but verified doc shows release 134 days after acquittal -> contradictory_compliant_spec.
        let mut spec_rel = base_spec("timely_release_or_compliant");
        spec_rel.insert("stage_1_acquittal_verified".into(), json!(true));
        spec_rel.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_rel.insert("stage_3_contempt_verified".into(), json!(false));
        spec_rel.insert("stage_4_release_verified".into(), json!(true));
        spec_rel.insert("acquittal_order_date".into(), json!("2025-01-01"));
        spec_rel.insert("release_date".into(), Value::Null);
        spec_rel.insert("contempt_filing_date".into(), Value::Null);
        spec_rel.insert("contempt_order_date".into(), Value::Null);
        spec_rel.insert("overrun_days".into(), Value::Null);
        spec_rel.insert("compensation_inr".into(), Value::Null);
        spec_rel.insert(
            "custody_order_evidence_tokens".into(),
            json!(["acquitted", "01.01.2025"]),
        );
        spec_rel.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["Central Jail", "15.05.2025"]),
        );
        let mut ctx_rel = Map::new();
        ctx_rel.insert("innocent_but_locked_up".into(), Value::Object(spec_rel));
        let recs_late = vec![make_rec(
            "primary",
            "The petitioner was acquitted on 01.01.2025 and was released from Central Jail on 15.05.2025.",
            None,
            None,
        )];
        let out_rel = run_p10(&recs_late, &ctx_rel).expect("p10 eng47 doc release overrun");
        assert_eq!(out_rel.cleared_count, 0);
        assert_eq!(out_rel.unevaluable_count, 1);
        assert_eq!(
            out_rel.engine_meta.get("reason"),
            Some(&json!("contradictory_compliant_spec"))
        );
    }

    #[test]
    fn eng48_blank_page_records_do_not_synthesize_fake_text() {
        let blank_pages: Vec<Record> = (1..=6)
            .map(|p| {
                serde_json::from_value(json!({
                    "page": p,
                    "raw_text": "   "
                }))
                .unwrap()
            })
            .collect();
        for rec in &blank_pages {
            assert!(
                flatten_record_text(rec, 0).is_empty(),
                "blank page record must flatten to empty string, not 'page: N'"
            );
        }
        let mut spec = base_spec("timely_release_or_compliant");
        spec.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec.insert("stage_3_contempt_verified".into(), json!(false));
        spec.insert("overrun_days".into(), Value::Null);
        spec.insert("release_date".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        let out = run_p10(&blank_pages, &ctx).expect("p10 eng48");
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("unreadable_or_empty_document"))
        );
    }

    #[test]
    fn eng58_fiscal_year_start_never_exceeds_fiscal_year_end() {
        // Release in Feb 2025 (FY2024-25), contempt/compliance order in May 2025 (FY2025-26),
        // with verified_order_dt = None (order date not printed in doc).
        let mut spec = base_spec("post_acquittal_contempt_overrun");
        spec.insert("year".into(), json!(2025));
        spec.insert("document_date".into(), json!("2025-05-15"));
        spec.insert("acquittal_order_date".into(), json!("2025-01-10"));
        spec.insert("contempt_filing_date".into(), json!("2025-03-01"));
        spec.insert("contempt_order_date".into(), json!("2025-05-15"));
        spec.insert("release_date".into(), json!("2025-02-10"));
        spec.insert("overrun_days".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["acquitted", "remained in jail"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["contempt petition", "10.02.2025"]),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        // Note: doc omits 10.01.2025 so verified_order_dt is None, while release 10.02.2025 is verified.
        let recs = vec![make_rec(
            "primary",
            "The accused was acquitted by the Sessions Court but remained in jail despite the order. In the contempt petition, the prisoner was released from District Jail on 10.02.2025.",
            None,
            None,
        )];
        let out = run_p10(&recs, &ctx).expect("p10 eng58");
        assert_eq!(out.leads.len(), 1, "expected lead: {:?}", out.engine_meta);
        assert_eq!(out.leads[0].fiscal_year_start.as_deref(), Some("FY2024-25"));
        assert_eq!(out.leads[0].fiscal_year_end.as_deref(), Some("FY2025-26"));
    }

    #[test]
    fn eng59_stage_3_matches_costs_of_rupee_symbol_amount() {
        let segs = [custody_segment(
            "The High Court imposed costs of ₹ 50,000 on the State for delayed release.",
        )];
        assert!(
            verify_stage_passage(3, true, &[], &segs, None, None).verified,
            "STAGE_3_PASSAGE_RE must match 'costs of ₹ 50,000'"
        );
        let segs_tight = [custody_segment(
            "The High Court imposed costs of ₹50,000 on the State.",
        )];
        assert!(verify_stage_passage(3, true, &[], &segs_tight, None, None).verified);
    }
}
