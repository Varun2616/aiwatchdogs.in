//! Canonical Indian government website conformity matrix (GIGW 3.0 + RTI Act 2005 + GoI statutory norms)
//! and strict W1 website observation report validator.
//!
//! Exposes:
//! - [`load_conformity_matrix`]: loads `projects/gov-in-public-information/conformity-matrix.json`
//!   cleanly when present on disk, with a deterministic structured fallback containing all 46 W1 checks.
//! - [`validate_website_report`]: enforces every W1 observation schema and consistency rule,
//!   including rejecting contradictory `contact_unavailable`/`rti_unavailable` page counts,
//!   `gov_email_domain == "observed"` when `email != "observed"`, invalid `not_applicable` /
//!   `unassessable` states, and non-public evidence URLs.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, RwLock};

use aiwatchdogs_core::evidence::{read_digest, PRIMARY_PINS};
use aiwatchdogs_projects::decode_url_path_checked;
use regex::Regex;
use serde_json::{json, Map, Value};
use url::Url;

pub use crate::website_directory::{
    is_valid_gov_domain, normalize_website_domain, website_batch_domains, website_domain_header,
};

/// Every supplied representation describes the same complete W1 batch.
/// Empty optional fields in older claims can defer to another source.
#[derive(Debug)]
pub struct WebsiteAssignment {
    domains: Option<HashSet<String>>,
    sha256: Option<String>,
}

impl WebsiteAssignment {
    pub fn from_payload(payload: &Value) -> Result<Self, String> {
        let mut domains = None;
        for key in ["expected_domains", "domains", "hosts"] {
            let Some(value) = payload.get(key).filter(|v| !v.is_null()) else {
                continue;
            };
            let values = value
                .as_array()
                .ok_or_else(|| format!("W1 {key} must be a list of hostnames"))?;
            if values.is_empty() {
                continue;
            }
            let mut hosts = crate::website_directory::WebsiteHosts::default();
            for (index, item) in values.iter().enumerate() {
                hosts.insert(item.as_str().unwrap_or_default(), index + 1)?;
            }
            let assigned = hosts.finish()?;
            if domains
                .as_ref()
                .is_some_and(|previous| previous != &assigned)
            {
                return Err("W1 host lists disagree".into());
            }
            domains = Some(assigned);
        }
        let sha256 = read_digest(&[payload, &payload["context"]], PRIMARY_PINS)
            .map_err(|e| format!("Invalid W1 batch CSV checksum: {e}"))?;
        Ok(Self { domains, sha256 })
    }

    /// Use the explicit list alone only for a list-only task.
    pub fn without_batch(self) -> Result<HashSet<String>, String> {
        if self.sha256.is_some() {
            return Err("W1 batch CSV checksum supplied without a batch".into());
        }
        self.domains.ok_or_else(|| "W1 assignment has neither explicit expected_domains nor a pinned batch CSV retrieval_url".into())
    }

    pub fn check_batch(
        &self,
        bytes: &[u8],
        input: Option<&Value>,
    ) -> Result<HashSet<String>, String> {
        let input_sha256 = read_digest(&[input.unwrap_or(&Value::Null)], &["sha256"])
            .map_err(|e| format!("Invalid W1 batch CSV checksum: {e}"))?;
        let pins = [self.sha256.as_deref(), input_sha256.as_deref()];
        if pins.iter().any(Option::is_some) {
            let digest = aiwatchdogs_core::compute_sha256(bytes);
            if pins
                .into_iter()
                .flatten()
                .any(|pin| !pin.eq_ignore_ascii_case(&digest))
            {
                return Err("Assigned W1 batch CSV checksum mismatch".into());
            }
        }
        let batch = website_batch_domains(bytes)?;
        if self
            .domains
            .as_ref()
            .is_some_and(|domains| domains != &batch)
        {
            return Err("W1 explicit host list disagrees with the assigned batch CSV".into());
        }
        Ok(batch)
    }
}

pub const MATRIX_VERSION: &str = "gigw-3.0-rti-2005-v1";
pub const TOTAL_DIRECTORY_HOSTS: usize = 12_537;

/// Original 7 W1 checks preserved first in exact order for backward compatibility.
pub const LEGACY_CHECKS: &[&str] = &[
    "contact_link",
    "email",
    "postal_address",
    "telephone",
    "about_link",
    "updated_date",
    "help_link",
];

/// Unified 46 deterministic, read-only, privacy-safe W1 automated checks:
/// 7 original + 28 GIGW 3.0 Annexure II/Ch. 5 + 11 RTI Act 2005 / GoI statutory checks.
pub const W1_CHECK_SPECS: &[(&str, &str, &str, &str, &str)] = &[
    // --- 7 preserved legacy checks ---
    ("contact_link", "Contact link", "quality", "GIGW 3.0", "Homepage navigation link to Contact Us, Who's Who, or Directory (multilingual)."),
    ("email", "Email indicator", "quality", "GIGW 3.0", "Published email indicator on homepage or linked contact page (presence only, zero PII retained)."),
    ("postal_address", "Postal address", "quality", "GIGW 3.0", "Published postal/office address indicator with PIN code (presence only, zero PII retained)."),
    ("telephone", "Telephone indicator", "quality", "GIGW 3.0", "Published telephone/helpline indicator on homepage or contact page (presence only, zero PII retained)."),
    ("about_link", "About Us link", "quality", "GIGW 3.0", "Homepage navigation link to About Us / organisation overview (multilingual)."),
    ("updated_date", "Last updated date", "quality", "GIGW 3.0", "Homepage displays a Last Updated / Last Reviewed date indicator (multilingual)."),
    ("help_link", "Help link", "quality", "GIGW 3.0", "Homepage link to a Help section (multilingual)."),
    // --- 28 GIGW 3.0 automated checks ---
    ("emblem_or_logo", "Govt emblem / logo", "quality", "GIGW 3.0", "Homepage displays State Emblem of India or official government logo markup (alt/src/title/aria-label)."),
    ("ownership_statement", "Ownership attribution", "quality", "GIGW 3.0", "Header/footer ownership text identifying the responsible government body or NIC hosting attribution."),
    ("download_metadata", "Download size/format", "quality", "GIGW 3.0", "Downloadable document links (.pdf/.doc/.xls/.zip) on homepage disclose format/size metadata."),
    ("feedback_link", "Feedback link / form", "quality", "GIGW 3.0", "Homepage links to a Feedback page or embeds a feedback form indicator (read-only, never submitted)."),
    ("national_portal_link", "National Portal link", "quality", "GIGW 3.0", "Homepage includes a prominent link to india.gov.in (National Portal of India)."),
    ("responsive_viewport", "Responsive CSS / viewport", "quality", "GIGW 3.0", "Homepage declares <meta name='viewport'> and loads CSS stylesheets."),
    ("page_title_meta", "Title & page metadata", "quality", "GIGW 3.0", "Homepage has a descriptive non-default <title> plus <meta name='description'> or keywords."),
    ("data_table_headers", "Data table markup", "quality", "GIGW 3.0", "HTML tables on sampled pages use semantic <th>/<thead>/<caption>/scope markup."),
    ("gov_domain_canonical", "Official .gov.in/.nic.in host", "quality", "GIGW 3.0", "Canonical final URL stays within official .gov.in / .nic.in namespace without redirecting off-government."),
    ("social_media_links", "Social media links", "quality", "GIGW 3.0", "Homepage links to official social media platforms (X/Twitter, Facebook, YouTube, Instagram, LinkedIn)."),
    ("wim_disclosure", "Web Information Manager", "lifecycle", "GIGW 3.0", "Public mention/disclosure of Web Information Manager (WIM) on homepage or linked contact/RTI page."),
    ("website_policies_link", "Website policies link", "lifecycle", "GIGW 3.0", "Homepage links to Website Policies (Copyright, Hyperlinking, Privacy, CAP/CRP/CMAP, Terms & Conditions)."),
    ("privacy_policy_link", "Privacy policy", "lifecycle", "GIGW 3.0", "Published Privacy Policy link or section on homepage / Website Policies page."),
    ("terms_copyright_link", "Terms & copyright policy", "lifecycle", "GIGW 3.0", "Published Terms & Conditions and/or Copyright Policy link or section."),
    ("external_link_notice", "External link indication", "lifecycle", "GIGW 3.0", "Hyperlinking policy or user-perceivable external-link notice/label on non-government links."),
    ("no_under_construction", "No under-construction stubs", "lifecycle", "GIGW 3.0", "Sampled pages are free from 'under construction' / 'coming soon' placeholder text."),
    ("bilingual_unicode", "Bilingual & Unicode", "lifecycle", "GIGW 3.0", "UTF-8/Unicode encoding declared and Hindi/regional language switcher or bilingual text present."),
    ("img_alt_text", "Image alt attributes (1.1.1)", "accessibility", "GIGW 3.0", "All <img> elements on homepage carry an alt attribute."),
    ("semantic_landmarks", "Semantic landmarks (1.3.1)", "accessibility", "GIGW 3.0", "Homepage uses semantic HTML5 landmarks (<main>/<nav>/<header>/<footer>) and heading tags (<h1>-<h6>)."),
    ("skip_to_main", "Skip to main content (2.4.1)", "accessibility", "GIGW 3.0", "Homepage provides a 'Skip to main content' bypass link targeting a valid fragment ID."),
    ("search_or_sitemap", "Search / Sitemap (2.4.5)", "accessibility", "GIGW 3.0", "Homepage provides a Site Search control/link and/or a Sitemap link."),
    ("html_lang_attr", "HTML lang attribute (3.1.1)", "accessibility", "GIGW 3.0", "Root <html> tag specifies a valid BCP-47 lang attribute."),
    ("form_input_labels", "Form input labels (3.3.2)", "accessibility", "GIGW 3.0", "Visible form inputs have programmatic <label>/aria-label/title attributes."),
    ("unique_dom_ids", "Unique DOM IDs (4.1.1)", "accessibility", "GIGW 3.0", "Parsed homepage HTML contains no duplicate id attributes."),
    ("https_valid_tls", "Valid HTTPS / TLS", "security", "GIGW 3.0", "Site serves valid verified HTTPS/TLS on its assigned .gov.in hostname (passive TLS verification)."),
    ("hsts_header", "HSTS header", "security", "GIGW 3.0", "HTTPS response sends Strict-Transport-Security (HSTS) header (GIGW 5.3.2)."),
    ("security_headers", "HTTP security headers", "security", "GIGW 3.0", "Response sends X-Content-Type-Options: nosniff and clickjacking protection (X-Frame-Options or CSP frame-ancestors)."),
    ("server_banner_obscured", "Server version obscured", "security", "GIGW 3.0", "Server / X-Powered-By HTTP headers do not disclose exact server/runtime version numbers."),
    // --- 11 RTI Act 2005 & GoI statutory/policy checks ---
    ("rti_link", "RTI / Proactive disclosure link", "rti_act", "RTI Act 2005", "Dedicated RTI / Right to Information / Suo Motu Disclosure link on homepage or navigation."),
    ("pio_faa_disclosure", "CPIO / SPIO / FAA disclosure", "rti_act", "RTI Act 2005", "Public Information Officer (CPIO/SPIO/CAPIO) or First Appellate Authority designation indicator (zero PII stored)."),
    ("citizen_charter_link", "Citizen's Charter link", "statutory_rights_governance", "GoI Statutory & Policy", "Published Citizen's Charter / Client's Charter / Sevottam navigation link."),
    ("grievance_link", "Public Grievance / CPGRAMS link", "statutory_rights_governance", "GoI Statutory & Policy", "Public Grievance Redressal / CPGRAMS (pgportal.gov.in) / PGO navigation link."),
    ("acts_tenders_link", "Acts, Rules, Tenders & Schemes", "rti_act", "RTI Act 2005", "Public governance disclosure links: Acts/Rules/Manuals, Tenders/Procurement, Budget/Annual Reports, Schemes, or Open Data."),
    ("gov_email_domain", "Official @gov.in / @nic.in email", "statutory_security_data", "GoI Statutory & Policy", "Observed public email uses official @gov.in / @nic.in government domain rather than commercial webmail (domain class only, zero email strings stored)."),
    ("accessibility_link", "Accessibility / Screen Reader link", "statutory_rights_governance", "GoI Statutory & Policy", "Screen Reader Access or Accessibility Statement link per RPwD Rule 15(1)(c)(i) and GIGW."),
    ("hindi_english_bilingual", "Hindi & English bilingual (OLA)", "statutory_rights_governance", "GoI Statutory & Policy", "UTF-8 homepage provides both English and identifiable Hindi (lang='hi' or explicit Hindi switcher) for Official Languages Act Sec 3(3) checks."),
    ("stqc_cqw_badge", "STQC CQW / GIGW badge", "statutory_security_data", "GoI Statutory & Policy", "Explicit STQC Certified Quality Website (CQW) or GIGW conformity certification badge/statement on homepage."),
    ("no_legacy_plugins", "No Flash / Silverlight / ActiveX", "statutory_security_data", "GoI Statutory & Policy", "Homepage markup is free of deprecated proprietary browser plugins (<applet>, Flash .swf, Silverlight, ActiveX clsid)."),
    ("open_data_link", "Open Data / machine-readable link", "statutory_security_data", "GoI Statutory & Policy", "Homepage links to data.gov.in, an Open Data / Datasets section, or machine-readable .csv/.json/.xml/.ods datasets (NDSAP)."),
];

pub const W1_CHECKS: &[&str] = &[
    "contact_link",
    "email",
    "postal_address",
    "telephone",
    "about_link",
    "updated_date",
    "help_link",
    "emblem_or_logo",
    "ownership_statement",
    "download_metadata",
    "feedback_link",
    "national_portal_link",
    "responsive_viewport",
    "page_title_meta",
    "data_table_headers",
    "gov_domain_canonical",
    "social_media_links",
    "wim_disclosure",
    "website_policies_link",
    "privacy_policy_link",
    "terms_copyright_link",
    "external_link_notice",
    "no_under_construction",
    "bilingual_unicode",
    "img_alt_text",
    "semantic_landmarks",
    "skip_to_main",
    "search_or_sitemap",
    "html_lang_attr",
    "form_input_labels",
    "unique_dom_ids",
    "https_valid_tls",
    "hsts_header",
    "security_headers",
    "server_banner_obscured",
    "rti_link",
    "pio_faa_disclosure",
    "citizen_charter_link",
    "grievance_link",
    "acts_tenders_link",
    "gov_email_domain",
    "accessibility_link",
    "hindi_english_bilingual",
    "stqc_cqw_badge",
    "no_legacy_plugins",
    "open_data_link",
];

pub const CONTACT_FIELDS: &[&str] = &["email", "postal_address", "telephone", "gov_email_domain"];
pub const CORE_CONTACT_FIELDS: &[&str] = &["email", "postal_address", "telephone"];
pub const CONTACT_UNASSESSABLE_FIELDS: &[&str] = &[
    "email",
    "postal_address",
    "telephone",
    "gov_email_domain",
    "wim_disclosure",
    "pio_faa_disclosure",
];
pub const RTI_UNASSESSABLE_FIELDS: &[&str] = &["pio_faa_disclosure", "wim_disclosure"];
pub const CONDITIONAL_NA_FIELDS: &[&str] = &[
    "download_metadata",
    "data_table_headers",
    "external_link_notice",
    "img_alt_text",
    "form_input_labels",
    "gov_email_domain",
    "rti_link",
    "pio_faa_disclosure",
    "hindi_english_bilingual",
];

pub const VALID_CHECK_STATES: &[&str] =
    &["observed", "not_observed", "unassessable", "not_applicable"];

pub const W1_REASON_KEYS: &[&str] = &[
    "robots_restricted",
    "fetch_failed",
    "unsupported_page",
    "contact_unavailable",
    "rti_unavailable",
];

/// Verified RTI Act, 2005 Section 24(1) & Second Schedule intelligence/security organisations.
pub const RTI_SEC24_EXEMPT_BASE_DOMAINS: &[&str] = &[
    "bsf.gov.in",
    "crpf.gov.in",
    "cisf.gov.in",
    "itbp.gov.in",
    "itbpolice.nic.in",
    "ssb.gov.in",
    "nsg.gov.in",
    "assamrifles.gov.in",
    "drdo.gov.in",
    "cbi.gov.in",
    "nia.gov.in",
    "enforcementdirectorate.gov.in",
    "fiuindia.gov.in",
    "ntro.gov.in",
    "narcoticsindia.nic.in",
    "dri.nic.in",
    "ceib.nic.in",
    "spg.gov.in",
    "bro.gov.in",
];

/// Canonical State, UT, municipal, and judiciary namespaces excluded from Union-only scope.
pub const NON_UNION_SUFFIXES: &[&str] = &[
    "andaman.gov.in",
    "andamannicobar.gov.in",
    "ap.gov.in",
    "arunachal.gov.in",
    "arunachalpradesh.gov.in",
    "assam.gov.in",
    "bihar.gov.in",
    "cg.gov.in",
    "cgg.gov.in",
    "cgstate.gov.in",
    "chandigarh.gov.in",
    "chhattisgarh.gov.in",
    "daman.gov.in",
    "dd.gov.in",
    "delhi.gov.in",
    "dnh.gov.in",
    "dnhdd.gov.in",
    "goa.gov.in",
    "gujarat.gov.in",
    "haryana.gov.in",
    "haryanapolice.gov.in",
    "hp.gov.in",
    "himachal.gov.in",
    "jharkhand.gov.in",
    "jk.gov.in",
    "jammukashmir.gov.in",
    "karnataka.gov.in",
    "kerala.gov.in",
    "lsgkerala.gov.in",
    "ladakh.gov.in",
    "lakshadweep.gov.in",
    "mahabhumi.gov.in",
    "maharashtra.gov.in",
    "mahaonline.gov.in",
    "manipur.gov.in",
    "meghalaya.gov.in",
    "mizoram.gov.in",
    "mn.gov.in",
    "mp.gov.in",
    "mponline.gov.in",
    "mppolice.gov.in",
    "nagaland.gov.in",
    "odisha.gov.in",
    "orissa.gov.in",
    "puducherry.gov.in",
    "punjab.gov.in",
    "py.gov.in",
    "rajasthan.gov.in",
    "sikkim.gov.in",
    "tamilnadu.gov.in",
    "telangana.gov.in",
    "tn.gov.in",
    "tripura.gov.in",
    "uk.gov.in",
    "up.gov.in",
    "upsdc.gov.in",
    "uttarakhand.gov.in",
    "uttarpradesh.gov.in",
    "wb.gov.in",
    "westbengal.gov.in",
    "dcourts.gov.in",
    "ecourts.gov.in",
    "mcgm.gov.in",
    "bbmp.gov.in",
    "ghmc.gov.in",
    // State, UT, and judiciary `.nic.in` namespaces
    "and.nic.in",
    "andaman.nic.in",
    "ap.nic.in",
    "arunachal.nic.in",
    "assam.nic.in",
    "bih.nic.in",
    "bihar.nic.in",
    "cg.nic.in",
    "chd.nic.in",
    "chandigarh.nic.in",
    "chhattisgarh.nic.in",
    "daman.nic.in",
    "dd.nic.in",
    "del.nic.in",
    "delhi.nic.in",
    "dnh.nic.in",
    "goa.nic.in",
    "guj.nic.in",
    "gujarat.nic.in",
    "har.nic.in",
    "hry.nic.in",
    "haryana.nic.in",
    "hp.nic.in",
    "himachal.nic.in",
    "jhar.nic.in",
    "jharkhand.nic.in",
    "jk.nic.in",
    "kar.nic.in",
    "karnataka.nic.in",
    "ker.nic.in",
    "kerala.nic.in",
    "ladakh.nic.in",
    "lakshadweep.nic.in",
    "mah.nic.in",
    "maharashtra.nic.in",
    "manipur.nic.in",
    "meg.nic.in",
    "meghalaya.nic.in",
    "mizoram.nic.in",
    "mp.nic.in",
    "nagaland.nic.in",
    "ori.nic.in",
    "odisha.nic.in",
    "orissa.nic.in",
    "pb.nic.in",
    "punjab.nic.in",
    "pon.nic.in",
    "puducherry.nic.in",
    "raj.nic.in",
    "rajasthan.nic.in",
    "sikkim.nic.in",
    "tn.nic.in",
    "tamilnadu.nic.in",
    "telangana.nic.in",
    "ts.nic.in",
    "tripura.nic.in",
    "ua.nic.in",
    "uk.nic.in",
    "up.nic.in",
    "uttarakhand.nic.in",
    "uttarpradesh.nic.in",
    "wb.nic.in",
    "westbengal.nic.in",
    "dcourts.nic.in",
    "ecourts.nic.in",
    "hc.nic.in",
];

static PATH_FORBIDDEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\s\x00-\x1f\x7f]|[0-9]{7,}").expect("valid static regex"));

static PUBLIC_NAVIGATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:en(?:-in|-us|-gb)?|eng|english|hi(?:-in)?|hindi|ta|te|mr|gu|ml|kn|bn|pa|or|as|ur|home(?:page)?|index|default|welcome|main|portal|page|pages|content|site|web|contact(?:[-_]?(?:us|info|details|information))?|contacts|directory|(?:staff|telephone|phone|officer)[-_]directory|who[-_]?s[-_]?who|about(?:[-_]?us)?|help|rti(?:[-_]?(?:act|cell|info|details|portal|disclosures?))?|right[-_]?to[-_]?information|suo[-_]?motu(?:[-_]?disclosures?)?|proactive[-_]?disclosures?|section[-_]?4|pio|cpio|spio|faa|citizen[-_]?s?[-_]?charter|charter|sevottam|grievances?|public[-_]?grievances?|cpgrams|web[-_]?information[-_]?manager|wim|privacy(?:[-_]?policy)?|website[-_]?polic(?:y|ies)|policies|terms(?:[-_]?and[-_]?conditions)?|copyright[-_]?policy|disclaimer|accessibility(?:[-_]?statement)?|screen[-_]?reader(?:[-_]?access)?|site[-_]?map|feedback|acts?[-_]?(?:and[-_]?)?rules?|rules|manuals|circulars|notifications|tenders|procurement|budget|schemes|annual[-_]?reports?|open[-_]?data|transparency[-_]?audit)(?:\.(?:html?|aspx?|php|jsp))?\z",
    )
    .expect("valid static regex")
});

static STAMP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z\z")
        .expect("valid static regex")
});

static MATRIX_CACHE: RwLock<Option<Arc<Value>>> = RwLock::new(None);
static NON_UNION_HOSTS: LazyLock<HashSet<String>> =
    LazyLock::new(|| directory_for_candidates(&candidate_gov_info_dirs()));

/// Fingerprint the exact directory snapshot used by `is_non_union_domain`.
/// The same exclusions can come from local batches or the standalone bundle.
pub fn non_union_hosts_sha256() -> &'static str {
    static DIGEST: LazyLock<String> = LazyLock::new(|| {
        let mut hosts: Vec<_> = NON_UNION_HOSTS.iter().map(String::as_str).collect();
        hosts.sort_unstable();
        aiwatchdogs_core::compute_sha256(hosts.join("\n").as_bytes())
    });
    DIGEST.as_str()
}

fn candidate_gov_info_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    dirs.push(aiwatchdogs_projects::default_projects_dir().join("gov-in-public-information"));
    dirs.push(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("projects")
            .join("gov-in-public-information"),
    );
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("projects").join("gov-in-public-information"));
    }
    dirs
}

fn directory_for_candidates(dirs: &[PathBuf]) -> HashSet<String> {
    for dir in dirs {
        if let Ok(hosts) = crate::website_directory::non_union_hosts(dir) {
            return hosts;
        }
    }

    // Standalone workers can outlive their source checkout. Embed only the
    // exact published exclusions so unrelated domains keep the usual rules.
    include_str!(concat!(env!("OUT_DIR"), "/w1-non-union.txt"))
        .lines()
        .map(str::to_owned)
        .collect()
}

fn is_valid_utc_timestamp(stamp: &str) -> bool {
    if !STAMP_RE.is_match(stamp) {
        return false;
    }
    let Ok(year) = stamp[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = stamp[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = stamp[8..10].parse::<u32>() else {
        return false;
    };
    let Ok(hour) = stamp[11..13].parse::<u32>() else {
        return false;
    };
    let Ok(minute) = stamp[14..16].parse::<u32>() else {
        return false;
    };
    let Ok(second) = stamp[17..19].parse::<u32>() else {
        return false;
    };
    if !(1970..=2100).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day) && hour <= 23 && minute <= 59 && second <= 59
}

/// Return true if `domain` matches a verified RTI Act Section 24 / Second Schedule host.
/// Strips leading/trailing whitespace, trailing `.` (FQDN dot), and leading `www.`.
pub fn is_rti_sec24_exempt(domain: &str) -> bool {
    let trimmed = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = trimmed.strip_prefix("www.").unwrap_or(&trimmed);
    if host.is_empty() {
        return false;
    }
    RTI_SEC24_EXEMPT_BASE_DOMAINS
        .iter()
        .any(|&base| host == base || host.ends_with(&format!(".{base}")))
}

/// Return true if `domain` belongs to a State, UT, municipal, or judiciary namespace
/// excluded from the Union-only Official Languages Act 1963 bilingual mandate.
pub fn is_non_union_domain(domain: &str) -> bool {
    let trimmed = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = trimmed.strip_prefix("www.").unwrap_or(&trimmed);
    if host.is_empty() {
        return false;
    }
    if NON_UNION_SUFFIXES
        .iter()
        .any(|&base| host == base || host.ends_with(&format!(".{base}")))
    {
        return true;
    }
    NON_UNION_HOSTS.contains(host)
}

/// Validate and normalize a candidate page URL belonging to `domain` (or `www.<domain>`).
pub fn page_url(base: &str, target: &str, domain: &str) -> Result<String, &'static str> {
    let base_parsed = Url::parse(base).map_err(|_| "unsupported_page")?;
    let mut resolved = base_parsed.join(target).map_err(|_| "unsupported_page")?;

    let bare_owned = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let bare = bare_owned.strip_prefix("www.").unwrap_or(&bare_owned);
    let www_bare = format!("www.{bare}");

    if resolved.scheme() != "https"
        || !resolved.username().is_empty()
        || resolved.password().is_some()
        || resolved.port().is_some()
    {
        return Err("unsupported_page");
    }

    let Some(host_raw) = resolved.host_str() else {
        return Err("unsupported_page");
    };
    let netloc = host_raw.to_ascii_lowercase();
    if (netloc != bare && netloc != www_bare) || !is_valid_gov_domain(&netloc) {
        return Err("unsupported_page");
    }
    if resolved.query().is_some_and(|q| !q.is_empty()) {
        return Err("unsupported_page");
    }
    if resolved.as_str().len() > 256 {
        return Err("unsupported_page");
    }

    let raw_path = resolved.path();
    if !raw_path.is_empty() && !raw_path.is_ascii() {
        return Err("unsupported_page");
    }
    if raw_path.contains("//") {
        return Err("unsupported_page");
    }
    let decoded = decode_url_path_checked(raw_path, 4).map_err(|_| "unsupported_page")?;
    if decoded.contains("//")
        || decoded
            .chars()
            .any(|c| matches!(c, '@' | '\\' | '?' | '#' | '\0'))
        || PATH_FORBIDDEN_RE.is_match(&decoded)
        || decoded.split('/').any(|seg| seg == "." || seg == "..")
    {
        return Err("unsupported_page");
    }

    resolved.set_fragment(None);
    resolved.set_query(None);
    if resolved.path().is_empty() {
        resolved.set_path("/");
    }
    Ok(resolved.to_string())
}

/// Publish generic navigation paths; keep the site origin `/` for arbitrary CMS paths.
pub fn public_evidence_url(url: &str, domain: &str) -> Result<String, &'static str> {
    let base = format!(
        "https://{}/",
        domain.trim().trim_end_matches('.').to_ascii_lowercase()
    );
    let checked = page_url(&base, url, domain)?;
    let mut parsed = Url::parse(&checked).map_err(|_| "unsupported_page")?;
    let all_nav = parsed
        .path()
        .split('/')
        .filter(|seg| !seg.is_empty())
        .all(|seg| PUBLIC_NAVIGATION_RE.is_match(seg));
    if all_nav {
        Ok(checked)
    } else {
        parsed.set_path("/");
        Ok(parsed.to_string())
    }
}

/// Compare public pages already checked against one assigned host. Keep the
/// original URL for publication. Language and index routes in the directory
/// are landing pages, never additional contact or disclosure evidence.
pub fn evidence_path_key(page: &str) -> Option<String> {
    static LANDING: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^(?:",
            r"(?:/(?:en(?:-in|-us|-gb)?|eng|english|hi(?:-in)?|hindi|ta|te|mr|gu|ml|kn|bn|pa|or|as|ur))?",
            r"(?:/(?:home(?:page)?|index|default|welcome|main|portal)(?:\.(?:html?|aspx?|php|jsp))?)?",
            r"|(?:/(?:en(?:-in|-us|-gb)?|eng|english|hi(?:-in)?|hindi|ta|te|mr|gu|ml|kn|bn|pa|or|as|ur))?",
            r"/(?:web|site|content|pages?|portal|home(?:page)?|welcome|main)",
            r"(?:/(?:en(?:-in|-us|-gb)?|eng|english|hi(?:-in)?|hindi|ta|te|mr|gu|ml|kn|bn|pa|or|as|ur))?",
            r"(?:/(?:home(?:page)?|welcome|main|portal))?",
            r"/(?:home(?:page)?|index|default|welcome|main|portal)(?:\.(?:html?|aspx?|php|jsp))?",
            r")\z",
        ))
        .expect("valid landing paths")
    });
    let parsed = Url::parse(page).ok()?;
    let path = parsed.path().trim_end_matches('/').to_ascii_lowercase();
    Some(if LANDING.is_match(&path) {
        "/".to_string()
    } else {
        path
    })
}

fn candidate_matrix_paths() -> Vec<PathBuf> {
    candidate_gov_info_dirs()
        .into_iter()
        .map(|d| d.join("conformity-matrix.json"))
        .collect()
}

fn fallback_conformity_matrix() -> Value {
    let w1_checks: Vec<Value> = W1_CHECK_SPECS
        .iter()
        .map(|(key, label, section, framework, description)| {
            json!({
                "key": key,
                "label": label,
                "section": section,
                "framework": framework,
                "description": description,
                "checkpoint_ids": [],
            })
        })
        .collect();
    json!({
        "matrix_version": MATRIX_VERSION,
        "version": MATRIX_VERSION,
        "title": "Indian Government Website Conformity Matrix (GIGW 3.0 + RTI Act 2005 + GoI Statutory Obligations)",
        "summary": {
            "total_checkpoints": 0,
            "w1_automated_checks_count": W1_CHECKS.len(),
        },
        "sections": [],
        "w1_checks": w1_checks,
        "checkpoints": [],
    })
}

/// Load the static read-only 159-checkpoint conformity matrix JSON as a shared `Arc<Value>`
/// (avoiding per-call 500 KB clones and never permanently caching a failed disk load).
pub fn load_conformity_matrix_arc() -> Arc<Value> {
    if let Ok(guard) = MATRIX_CACHE.read() {
        if let Some(ref cached) = *guard {
            return Arc::clone(cached);
        }
    }
    for path in candidate_matrix_paths() {
        if path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                    if parsed.is_object() {
                        let arc = Arc::new(parsed);
                        if let Ok(mut guard) = MATRIX_CACHE.write() {
                            *guard = Some(Arc::clone(&arc));
                        }
                        return arc;
                    }
                }
            }
        }
    }
    Arc::new(fallback_conformity_matrix())
}

/// Load the static read-only 159-checkpoint conformity matrix JSON when present on disk,
/// falling back to a deterministic structured matrix containing all 46 W1 check specs.
pub fn load_conformity_matrix() -> Value {
    (*load_conformity_matrix_arc()).clone()
}

fn validate_evidence_url(page: &str, domain: &str) -> bool {
    if page.len() > 256 || !page.is_ascii() || page.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
        return false;
    }
    public_evidence_url(page, domain).is_ok_and(|canon| canon == page)
}

fn validate_observation_row(row: &Map<String, Value>) -> Result<String, String> {
    let domain = row
        .get("domain")
        .and_then(Value::as_str)
        .map(normalize_website_domain)
        .filter(|s| is_valid_gov_domain(s))
        .ok_or_else(|| "Observation row requires a valid .gov.in or .nic.in domain".to_string())?;

    if let Some(obs_at) = row.get("observed_at") {
        if !obs_at.is_null() {
            let stamp = obs_at
                .as_str()
                .ok_or_else(|| "observed_at must be a UTC ISO-8601 string".to_string())?;
            if !is_valid_utc_timestamp(stamp) {
                return Err(
                    "observed_at must be a valid UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ)"
                        .to_string(),
                );
            }
        }
    }

    let outcome = row
        .get("outcome")
        .and_then(Value::as_str)
        .ok_or_else(|| "Observation row missing outcome".to_string())?;

    let reason = match row.get("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err("Observation reason must be null or a string".to_string()),
    };

    let checks = row
        .get("checks")
        .and_then(Value::as_object)
        .ok_or_else(|| "Invalid website check or page list".to_string())?;

    let pages_arr = row
        .get("pages")
        .and_then(Value::as_array)
        .ok_or_else(|| "Invalid website check or page list".to_string())?;

    if pages_arr.len() > 3 {
        return Err("Invalid website check or page list".to_string());
    }

    let mut pages: Vec<&str> = Vec::with_capacity(pages_arr.len());
    for p in pages_arr {
        let Some(ps) = p.as_str() else {
            return Err("Invalid website check or page list".to_string());
        };
        pages.push(ps);
    }

    // Exact 46-key check set and valid check states.
    if checks.len() != W1_CHECKS.len() || !W1_CHECKS.iter().all(|k| checks.contains_key(*k)) {
        return Err("Invalid website check or page list".to_string());
    }
    for (k, v) in checks {
        let Some(state) = v.as_str() else {
            return Err(format!("Check '{k}' must be a string state"));
        };
        if !VALID_CHECK_STATES.contains(&state) {
            return Err("Invalid website check or page list".to_string());
        }
    }

    if outcome == "unassessable" {
        if !pages.is_empty()
            || checks.values().any(|v| v.as_str() != Some("unassessable"))
            || !matches!(
                reason,
                Some("robots_restricted" | "fetch_failed" | "unsupported_page")
            )
        {
            return Err("Invalid unassessable site observation".to_string());
        }
        return Ok(domain);
    }

    if outcome != "observed"
        || pages.is_empty()
        || !matches!(
            reason,
            None | Some("contact_unavailable" | "rti_unavailable")
        )
    {
        return Err("Observed sites require page evidence".to_string());
    }

    let mut distinct_pages: HashSet<String> = HashSet::new();
    let mut has_homepage = false;
    for &page in &pages {
        if !validate_evidence_url(page, &domain) {
            return Err("Invalid evidence URL".to_string());
        }
        let canon_key = evidence_path_key(page).ok_or("Invalid evidence URL")?;
        has_homepage |= canon_key == "/";
        if !distinct_pages.insert(canon_key) {
            return Err("Sampled evidence pages must be distinct".to_string());
        }
    }
    if !has_homepage {
        return Err("Observed sites must include a homepage in pages".to_string());
    }

    let get_state = |k: &str| checks.get(k).and_then(Value::as_str).unwrap_or("");
    let contact_link = get_state("contact_link");
    let rti_link = get_state("rti_link");
    let email_state = get_state("email");
    let gov_email_state = get_state("gov_email_domain");
    let pio_faa_state = get_state("pio_faa_disclosure");

    if pages.len() == 2 && contact_link != "observed" && rti_link != "observed" {
        return Err(
            "Two distinct sampled pages require an observed contact or RTI link".to_string(),
        );
    }
    if pages.len() == 3 && (contact_link != "observed" || rti_link != "observed") {
        return Err(
            "Three distinct sampled pages require observed contact and RTI links".to_string(),
        );
    }

    if reason == Some("contact_unavailable") {
        if contact_link != "observed"
            || CORE_CONTACT_FIELDS
                .iter()
                .any(|&k| get_state(k) == "not_observed")
        {
            return Err("Inconsistent contact-page evidence".to_string());
        }
        if pages.len() > 2 || (rti_link != "observed" && pages.len() != 1) {
            return Err("Inconsistent contact-page evidence".to_string());
        }
    }

    if reason == Some("rti_unavailable") {
        if rti_link != "observed" || pio_faa_state == "not_observed" {
            return Err("Inconsistent RTI-page evidence".to_string());
        }
        if pages.len() > 2 || (contact_link != "observed" && pages.len() != 1) {
            return Err("Inconsistent RTI-page evidence".to_string());
        }
    }

    if gov_email_state == "observed" && email_state != "observed" {
        return Err("gov_email_domain cannot be observed when no email was observed".to_string());
    }
    if gov_email_state == "not_observed" && email_state != "observed" {
        return Err(
            "gov_email_domain cannot be not_observed when no email was observed".to_string(),
        );
    }
    if email_state == "unassessable" && gov_email_state != "unassessable" {
        return Err("gov_email_domain must be unassessable when email is unassessable".to_string());
    }

    let rti_exempt = is_rti_sec24_exempt(&domain);
    let non_union = is_non_union_domain(&domain);
    for (key, val) in checks {
        let state = val.as_str().unwrap_or("");
        if state == "unassessable" {
            let allowed_contact = reason == Some("contact_unavailable")
                && CONTACT_UNASSESSABLE_FIELDS.contains(&key.as_str());
            let allowed_rti = reason == Some("rti_unavailable")
                && RTI_UNASSESSABLE_FIELDS.contains(&key.as_str());
            if !allowed_contact && !allowed_rti {
                return Err("An unassessable check requires a corresponding reason".to_string());
            }
        } else if state == "not_applicable" {
            if !CONDITIONAL_NA_FIELDS.contains(&key.as_str()) {
                return Err(format!("Check '{key}' cannot be marked not_applicable"));
            }
            if matches!(key.as_str(), "rti_link" | "pio_faa_disclosure") && !rti_exempt {
                return Err(
                    "RTI checks may only be not_applicable for Section 24 exempt hosts".to_string(),
                );
            }
            if key == "hindi_english_bilingual" && !non_union {
                return Err(
                    "hindi_english_bilingual may only be not_applicable for non-Union State/UT/municipal/judiciary portals".to_string(),
                );
            }
            if key == "gov_email_domain" && email_state == "observed" {
                return Err(
                    "gov_email_domain cannot be not_applicable when an email was observed"
                        .to_string(),
                );
            }
        }
    }

    Ok(domain)
}

/// A read view for validated reports and older stored observations. Keep the
/// original row private so a new field cannot become public by default.
pub struct WebsiteObservation<'a> {
    pub domain: String,
    pub outcome: &'static str,
    pub reason: Option<&'a str>,
    checks: Option<&'a Map<String, Value>>,
    row: &'a Value,
}

impl<'a> WebsiteObservation<'a> {
    fn read(row: &'a Value, fallback: Option<&str>) -> Option<Self> {
        let raw = row
            .get("domain")
            .or_else(|| row.get("host"))
            .and_then(Value::as_str)
            .or(fallback)?;
        let domain = normalize_website_domain(raw);
        if !is_valid_gov_domain(&domain) {
            return None;
        }
        let outcome = match row
            .get("outcome")
            .or_else(|| row.get("status"))?
            .as_str()?
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "observed" => "observed",
            "unassessable" | "unreachable" => "unassessable",
            _ => return None,
        };
        let checks = match row.get("checks") {
            Some(Value::Object(map)) => Some(map),
            None | Some(Value::Null) if outcome == "unassessable" => None,
            _ => return None,
        };
        let reason = row
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|r| W1_REASON_KEYS.contains(r) || matches!(*r, "timeout" | "unreachable"));
        Some(Self {
            domain,
            outcome,
            reason,
            checks,
            row,
        })
    }

    pub fn indicators(&self) -> impl Iterator<Item = (&str, &'static str)> + '_ {
        self.checks
            .into_iter()
            .flatten()
            .filter_map(|(key, value)| {
                // Two pre-matrix names are still in historical reports.
                if !W1_CHECKS.contains(&key.as_str())
                    && !matches!(key.as_str(), "hindi_version" | "https_enabled")
                {
                    return None;
                }
                let state = match value {
                    Value::Bool(true) => "observed",
                    Value::Bool(false) => "not_observed",
                    Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                        "observed" | "present" | "pass" | "true" => "observed",
                        "not_observed" | "missing" | "absent" | "fail" | "false" => "not_observed",
                        "not_applicable" | "na" | "n/a" => "not_applicable",
                        _ => "unassessable",
                    },
                    _ => "unassessable",
                };
                Some((key.as_str(), state))
            })
    }

    fn public_value(&self) -> Value {
        let checks = self
            .indicators()
            .map(|(key, state)| (key.to_owned(), json!(state)))
            .collect::<Map<_, _>>();
        let pages: Vec<_> = self
            .row
            .get("pages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|page| validate_evidence_url(page, &self.domain))
            .take(3)
            .collect();
        let mut public = json!({
            "domain":self.domain,
            "outcome":self.outcome,
            "reason":self.reason,
            "pages":pages,
            "checks":checks,
        });
        if let Some(stamp) = self
            .row
            .get("observed_at")
            .and_then(Value::as_str)
            .filter(|s| is_valid_utc_timestamp(s))
        {
            public["observed_at"] = json!(stamp);
        }
        public
    }
}

/// Legacy outputs use arrays, single objects, wrappers or maps keyed by host.
/// New submissions still have to pass strict report validation before use.
pub fn website_rows(input: &Value) -> Vec<WebsiteObservation<'_>> {
    let rows = input
        .get("observations")
        .filter(|v| v.is_array())
        .unwrap_or(input);
    match rows {
        Value::Array(arr) => arr
            .iter()
            .filter_map(|row| WebsiteObservation::read(row, None))
            .collect(),
        Value::Object(map)
            if map.contains_key("domain")
                || map.contains_key("host")
                || map.contains_key("checks") =>
        {
            WebsiteObservation::read(rows, None).into_iter().collect()
        }
        Value::Object(map) => map
            .iter()
            .filter_map(|(host, row)| WebsiteObservation::read(row, Some(host)))
            .collect(),
        _ => vec![],
    }
}

pub fn public_website_observations(input: &Value) -> Vec<Value> {
    website_rows(input)
        .iter()
        .map(WebsiteObservation::public_value)
        .collect()
}

/// Validate a W1 website observation report (either a single observation object, a JSON array of
/// observation objects, or an object wrapping `{"observations": [...]}`).
pub fn validate_website_report(report: &Value) -> Result<(), String> {
    validated_website_domains(report).map(|_| ())
}

fn validated_website_domains(report: &Value) -> Result<HashSet<String>, String> {
    let rows = match report {
        Value::Array(rows) => rows.as_slice(),
        Value::Object(map) if map.contains_key("observations") => {
            if map.contains_key("domain") || map.contains_key("host") {
                return Err("Website report mixes a single host with a batch".into());
            }
            map["observations"]
                .as_array()
                .ok_or("Website observations must be an array")?
                .as_slice()
        }
        Value::Object(_) => std::slice::from_ref(report),
        _ => {
            return Err(
                "Website observation report must be an object or array of observations".into(),
            )
        }
    };
    if rows.is_empty() {
        return Err("Website observation report must contain at least one observation".into());
    }
    let mut domains = HashSet::new();
    let mut distinct = HashSet::new();
    for row in rows {
        let obj = row
            .as_object()
            .ok_or("Each website observation must be a JSON object")?;
        let domain = validate_observation_row(obj)?;
        if !distinct.insert(domain.strip_prefix("www.").unwrap_or(&domain).to_owned()) {
            return Err("Unexpected or repeated host".into());
        }
        domains.insert(domain);
    }
    Ok(domains)
}

/// Deduplicate equivalent `evidence_path_key` entries inside `pages` for legacy pre-#345
/// W1 CLI workers (e.g. `/` + `/en` or `/Contact` + `/contact/`), while keeping invalid/foreign
/// URLs, >3-entry lists, and missing-homepage payloads intact so `validate_website_report`
/// still rejects them.
fn deduplicate_w1_observation_pages(obs: &mut Value) {
    fn dedup_row(row: &mut Map<String, Value>) {
        let Some(domain) = row
            .get("domain")
            .and_then(Value::as_str)
            .map(normalize_website_domain)
            .filter(|s| !s.is_empty())
        else {
            return;
        };
        let Some(pages) = row.get_mut("pages").and_then(Value::as_array_mut) else {
            return;
        };
        if pages.len() <= 1 || pages.len() > 3 {
            return;
        }
        let mut seen = HashSet::new();
        pages.retain(|item| {
            let Some(raw) = item.as_str() else {
                return true;
            };
            if public_evidence_url(raw, &domain).as_deref() != Ok(raw) {
                return true;
            }
            let Some(key) = evidence_path_key(raw) else {
                return true;
            };
            seen.insert(key)
        });
    }

    if let Some(arr) = obs.as_array_mut() {
        for item in arr.iter_mut().filter_map(Value::as_object_mut) {
            dedup_row(item);
        }
    } else if let Some(obj) = obs.as_object_mut() {
        if let Some(arr) = obj.get_mut("observations").and_then(Value::as_array_mut) {
            for item in arr.iter_mut().filter_map(Value::as_object_mut) {
                dedup_row(item);
            }
        } else {
            dedup_row(obj);
        }
    }
}

/// Accept equivalent legacy landing pages at both submission entry points.
/// The deterministic observer still emits strictly distinct pages.
pub fn validate_website_submission(report: &mut Value) -> Result<HashSet<String>, String> {
    deduplicate_w1_observation_pages(report);
    validated_website_domains(report)
}

/// A partial report cannot earn completion for an entire website batch.
pub fn verify_website_coverage(
    submitted_domains: &HashSet<String>,
    expected_domains: &HashSet<String>,
) -> Result<(), String> {
    let mut missing: Vec<&str> = expected_domains
        .difference(submitted_domains)
        .map(String::as_str)
        .collect();
    let mut unexpected: Vec<&str> = submitted_domains
        .difference(expected_domains)
        .map(String::as_str)
        .collect();
    missing.sort_unstable();
    unexpected.sort_unstable();
    if !missing.is_empty() || !unexpected.is_empty() {
        let mut parts = Vec::new();
        if !missing.is_empty() {
            let preview: Vec<&str> = missing.iter().copied().take(5).collect();
            parts.push(format!(
                "missing {} assigned host(s) (e.g. {})",
                missing.len(),
                preview.join(", ")
            ));
        }
        if !unexpected.is_empty() {
            let preview: Vec<&str> = unexpected.iter().copied().take(5).collect();
            parts.push(format!(
                "{} unexpected host(s) not in batch (e.g. {})",
                unexpected.len(),
                preview.join(", ")
            ));
        }
        return Err(format!(
            "Incomplete website batch submission ({}/{} assigned hosts): {}.",
            submitted_domains.intersection(expected_domains).count(),
            expected_domains.len(),
            parts.join("; ")
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_observed_row(domain: &str) -> Map<String, Value> {
        let mut checks = Map::new();
        for &k in W1_CHECKS {
            checks.insert(k.to_string(), json!("not_observed"));
        }
        checks.insert("contact_link".into(), json!("observed"));
        checks.insert("email".into(), json!("observed"));
        checks.insert("gov_email_domain".into(), json!("observed"));
        checks.insert("rti_link".into(), json!("observed"));
        checks.insert("pio_faa_disclosure".into(), json!("observed"));
        let mut row = Map::new();
        row.insert("domain".into(), json!(domain));
        row.insert("observed_at".into(), json!("2026-11-28T10:00:00Z"));
        row.insert("outcome".into(), json!("observed"));
        row.insert("reason".into(), Value::Null);
        row.insert("pages".into(), json!([format!("https://{domain}/")]));
        row.insert("checks".into(), Value::Object(checks));
        row
    }

    #[test]
    fn website_submissions_validate_the_same_hosts_they_will_publish() {
        let mut row = valid_observed_row("alpha.gov.in");
        row.insert(
            "pages".into(),
            json!(["https://alpha.gov.in/", "https://alpha.gov.in/en"]),
        );
        let expected = HashSet::from(["alpha.gov.in".to_owned()]);
        for mut shape in [json!(row), json!([row]), json!({"observations":[row]})] {
            let domains = validate_website_submission(&mut shape).unwrap();
            verify_website_coverage(&domains, &expected).unwrap();
            let published = public_website_observations(&shape);
            assert_eq!(published.len(), 1);
            assert_eq!(published[0]["domain"], "alpha.gov.in");
            assert_eq!(published[0]["pages"].as_array().unwrap().len(), 1);
            let other = HashSet::from(["beta.nic.in".to_owned()]);
            let error = verify_website_coverage(&domains, &other).unwrap_err();
            assert!(error.contains("alpha.gov.in") && error.contains("beta.nic.in"));
        }
        let beta = valid_observed_row("beta.nic.in");
        row.insert("observations".into(), json!([beta]));
        assert!(validate_website_submission(&mut json!(row)).is_err());
        assert!(validate_website_submission(&mut json!({"observations":beta})).is_err());
    }

    #[test]
    fn website_public_fields_match_across_arrays_wrappers_and_legacy_maps() {
        let expected = Value::Object(valid_observed_row("dept.gov.in"));
        let mut raw = expected.clone();
        raw["private_notes"] = json!(["unpublished"]);
        for input in [
            raw.clone(),
            json!([raw]),
            json!({"observations":[raw],"run_notes":"extra"}),
        ] {
            let output = public_website_observations(&input);
            assert_eq!(output, vec![expected.clone()]);
            validate_website_report(&Value::Array(output)).unwrap();
        }
        let mut old = raw;
        old.as_object_mut().unwrap().remove("domain");
        old["observed_at"] = json!("unpublished");
        old["reason"] = json!("unpublished");
        old["checks"]["email"] = json!({"text":"unpublished"});
        let output = public_website_observations(&json!({"dept.gov.in":old}));
        assert_eq!(output.len(), 1);
        assert_eq!(output[0]["domain"], "dept.gov.in");
        assert_eq!(output[0]["checks"]["email"], "unassessable");
        assert!(!json!(output).to_string().contains("unpublished"));
    }

    #[test]
    fn landing_aliases_neither_replace_other_pages_nor_inflate_the_evidence() {
        let mut row = valid_observed_row("dept.gov.in");
        for landing in [
            "/home/",
            "/eng",
            "/en-us",
            "/Welcome.aspx",
            "/index.htm",
            "/English/index.html",
        ] {
            let url = format!("https://www.dept.gov.in{landing}");
            row.insert("pages".into(), json!([url, "https://dept.gov.in/contact"]));
            assert_eq!(
                validate_website_report(&Value::Object(row.clone())),
                Ok(()),
                "{landing}"
            );
            row.insert("pages".into(), json!(["https://dept.gov.in/", url]));
            assert!(
                validate_website_report(&Value::Object(row.clone())).is_err(),
                "{landing}"
            );
        }
        for path in [
            "/contact",
            "/en/rti",
            "/index/contact",
            "/home/about",
            "/help",
            "/pages",
        ] {
            row.insert(
                "pages".into(),
                json!([format!("https://dept.gov.in{path}")]),
            );
            assert!(
                validate_website_report(&Value::Object(row.clone())).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn loads_conformity_matrix_cleanly() {
        let matrix = load_conformity_matrix();
        assert!(matrix.is_object());
        assert_eq!(
            matrix.get("matrix_version").and_then(Value::as_str),
            Some(MATRIX_VERSION)
        );
        let cp_len = matrix
            .get("checkpoints")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        // Repo ships the full 159-checkpoint conformity-matrix.json.
        assert_eq!(cp_len, 159);
    }

    #[test]
    fn sec24_strips_trailing_dot_and_accepts_nic_in() {
        assert!(is_rti_sec24_exempt("bsf.gov.in."));
        assert!(is_rti_sec24_exempt("WWW.DRI.NIC.IN."));
        assert!(is_rti_sec24_exempt("sub.itbpolice.nic.in."));
        assert!(!is_rti_sec24_exempt("meity.gov.in."));
        assert!(is_valid_gov_domain("portal.nic.in"));
        assert!(is_valid_gov_domain("www.india.gov.in"));
        assert!(!is_valid_gov_domain("example.com"));
    }

    #[test]
    fn rejects_gov_email_domain_observed_when_email_not_observed() {
        let mut row = valid_observed_row("test.gov.in");
        let checks = row
            .get_mut("checks")
            .and_then(Value::as_object_mut)
            .expect("checks object");
        checks.insert("email".into(), json!("not_observed"));
        checks.insert("gov_email_domain".into(), json!("observed"));

        let err = validate_website_report(&Value::Object(row)).unwrap_err();
        assert!(err.contains("gov_email_domain"));
    }

    #[test]
    fn rejects_contradictory_contact_and_rti_unavailable_page_counts() {
        // contact_unavailable with rti_link != observed CANNOT have 2 pages
        let mut row = valid_observed_row("ministry.gov.in");
        row.insert("reason".into(), json!("contact_unavailable"));
        row.insert(
            "pages".into(),
            json!([
                "https://ministry.gov.in/",
                "https://ministry.gov.in/contact/"
            ]),
        );
        let checks = row
            .get_mut("checks")
            .and_then(Value::as_object_mut)
            .expect("checks object");
        checks.insert("rti_link".into(), json!("not_observed"));
        checks.insert("email".into(), json!("unassessable"));
        checks.insert("postal_address".into(), json!("unassessable"));
        checks.insert("telephone".into(), json!("unassessable"));
        checks.insert("gov_email_domain".into(), json!("unassessable"));
        assert!(validate_website_report(&Value::Object(row)).is_err());

        // rti_unavailable with contact_link != observed CANNOT have 2 pages
        let mut row2 = valid_observed_row("dept.nic.in");
        row2.insert("reason".into(), json!("rti_unavailable"));
        row2.insert(
            "pages".into(),
            json!(["https://dept.nic.in/", "https://dept.nic.in/rti/"]),
        );
        let checks2 = row2
            .get_mut("checks")
            .and_then(Value::as_object_mut)
            .expect("checks object");
        checks2.insert("contact_link".into(), json!("not_observed"));
        checks2.insert("pio_faa_disclosure".into(), json!("unassessable"));
        checks2.insert("wim_disclosure".into(), json!("unassessable"));
        assert!(validate_website_report(&Value::Object(row2)).is_err());
    }

    #[test]
    fn accepts_valid_observed_and_unassessable_reports() {
        let row = valid_observed_row("portal.nic.in");
        assert!(validate_website_report(&Value::Object(row)).is_ok());

        let mut unass_checks = Map::new();
        for &k in W1_CHECKS {
            unass_checks.insert(k.to_string(), json!("unassessable"));
        }
        let unass = json!({
            "domain": "portal.nic.in",
            "observed_at": "2026-11-28T10:00:00Z",
            "outcome": "unassessable",
            "reason": "robots_restricted",
            "pages": [],
            "checks": unass_checks,
        });
        assert!(validate_website_report(&unass).is_ok());
    }

    #[test]
    fn runtime_scope_reads_csv_columns_and_rejects_partial_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::write(
            dir.join("host-scopes.json"),
            r#"{"total_web_hosts":2,"union_hosts":["WWW.CENTRAL.GOV.IN."]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("batch-0001.csv"),
            "\u{feff}name,host\n\"Office, Local\",\"www.local.gov.in\"\nOther,central.gov.in.\n",
        )
        .unwrap();
        let candidates = std::slice::from_ref(&dir);
        assert_eq!(
            directory_for_candidates(candidates),
            HashSet::from(["local.gov.in".to_owned()])
        );
        std::fs::write(dir.join("batch-0001.csv"), "host\nlocal.gov.in\n").unwrap();
        assert_eq!(
            directory_for_candidates(candidates),
            directory_for_candidates(&[])
        );
    }

    #[test]
    fn standalone_scope_matches_every_host_in_the_pinned_directory() {
        // A distributed binary may no longer have its build tree or any project files.
        let standalone = directory_for_candidates(&[]);
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../projects/gov-in-public-information");
        let scopes: Value =
            serde_json::from_slice(&std::fs::read(dir.join("host-scopes.json")).unwrap()).unwrap();
        let union: HashSet<_> = scopes["union_hosts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                normalize_website_domain(h.as_str().unwrap())
                    .trim_start_matches("www.")
                    .to_owned()
            })
            .collect();
        let mut total = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            if !entry.file_name().to_string_lossy().starts_with("batch-") {
                continue;
            }
            for host in website_batch_domains(&std::fs::read(entry.path()).unwrap()).unwrap() {
                let bare = host.strip_prefix("www.").unwrap_or(&host);
                assert_eq!(standalone.contains(bare), !union.contains(bare), "{host}");
                total += 1;
            }
        }
        assert_eq!(total, TOTAL_DIRECTORY_HOSTS);
        assert_eq!(standalone.len() + union.len(), total);
        assert_eq!(standalone, directory_for_candidates(&[dir]));
        assert!(!standalone.contains("unknown.gov.in"));
    }

    #[test]
    fn f017_hindi_english_bilingual_na_restricted_to_non_union_domains() {
        assert!(is_non_union_domain("maharashtra.gov.in"));
        assert!(is_non_union_domain("www.sub.kerala.gov.in."));
        assert!(is_non_union_domain("ecourts.gov.in"));
        assert!(!is_non_union_domain("union.nic.in"));
        assert!(!is_non_union_domain("meity.gov.in"));

        let mut state_row = valid_observed_row("maharashtra.gov.in");
        state_row
            .get_mut("checks")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("hindi_english_bilingual".into(), json!("not_applicable"));
        assert!(validate_website_report(&Value::Object(state_row)).is_ok());

        let mut union_row = valid_observed_row("meity.gov.in");
        union_row
            .get_mut("checks")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("hindi_english_bilingual".into(), json!("not_applicable"));
        let err = validate_website_report(&Value::Object(union_row)).unwrap_err();
        assert!(err.contains("hindi_english_bilingual"));
    }

    #[test]
    fn ec20_double_encoded_traversal_www_duplicate_page_and_fqdn_trailing_dot_dedup() {
        // Double-encoded path traversal rejected
        assert_eq!(
            page_url("https://meity.gov.in/", "/%252e%252e/admin", "meity.gov.in"),
            Err("unsupported_page")
        );
        assert_eq!(
            page_url("https://meity.gov.in/", "/%255cadmin", "meity.gov.in"),
            Err("unsupported_page")
        );

        // Same path under bare and www host rejected as duplicate evidence pages
        let mut dup_pages_row = valid_observed_row("meity.gov.in");
        dup_pages_row.insert(
            "pages".into(),
            json!(["https://meity.gov.in/", "https://www.meity.gov.in/"]),
        );
        assert!(validate_website_report(&Value::Object(dup_pages_row)).is_err());

        // Trailing-dot FQDN duplicate in array report rejected
        let r1 = Value::Object(valid_observed_row("meity.gov.in"));
        let mut r2_map = valid_observed_row("meity.gov.in");
        r2_map.insert("domain".into(), json!("meity.gov.in."));
        let r2 = Value::Object(r2_map);
        let err = validate_website_report(&Value::Array(vec![r1, r2])).unwrap_err();
        assert!(err.contains("Unexpected or repeated host"));
    }

    #[test]
    fn finding58_rejects_contradictory_gov_email_domain_states() {
        // email=not_observed + gov_email_domain=not_observed must be rejected (must be not_applicable)
        let mut row = valid_observed_row("test.gov.in");
        let checks = row
            .get_mut("checks")
            .and_then(Value::as_object_mut)
            .expect("checks");
        checks.insert("email".into(), json!("not_observed"));
        checks.insert("gov_email_domain".into(), json!("not_observed"));
        let err = validate_website_report(&Value::Object(row.clone())).unwrap_err();
        assert!(err.contains("gov_email_domain"));

        // email=not_observed + gov_email_domain=not_applicable is valid
        row.get_mut("checks")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("gov_email_domain".into(), json!("not_applicable"));
        assert!(validate_website_report(&Value::Object(row)).is_ok());

        // email=unassessable + gov_email_domain=not_applicable must be rejected (must be unassessable)
        let mut row_unass = valid_observed_row("dept.gov.in");
        row_unass.insert("reason".into(), json!("contact_unavailable"));
        let checks_u = row_unass
            .get_mut("checks")
            .and_then(Value::as_object_mut)
            .expect("checks");
        checks_u.insert("email".into(), json!("unassessable"));
        checks_u.insert("postal_address".into(), json!("unassessable"));
        checks_u.insert("telephone".into(), json!("unassessable"));
        checks_u.insert("gov_email_domain".into(), json!("not_applicable"));
        let err_u = validate_website_report(&Value::Object(row_unass.clone())).unwrap_err();
        assert!(err_u.contains("gov_email_domain"));

        // email=unassessable + gov_email_domain=not_observed must also be rejected
        row_unass
            .get_mut("checks")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("gov_email_domain".into(), json!("not_observed"));
        assert!(validate_website_report(&Value::Object(row_unass.clone())).is_err());

        // email=unassessable + gov_email_domain=unassessable is valid
        row_unass
            .get_mut("checks")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("gov_email_domain".into(), json!("unassessable"));
        assert!(validate_website_report(&Value::Object(row_unass)).is_ok());
    }

    #[test]
    fn stack01_gigw_matrix_timestamps_non_union_slash_and_www_dedup() {
        // VB-M71: invalid calendar timestamps rejected (e.g., month 99, Feb 30, hour 25)
        for bad_ts in [
            "9999-99-99T99:99:99Z",
            "2026-02-30T10:00:00Z",
            "2025-02-29T10:00:00Z",
            "2026-11-28T25:00:00Z",
            "2026-04-31T10:00:00Z",
        ] {
            let mut row = valid_observed_row("dept.gov.in");
            row.insert("observed_at".into(), json!(bad_ts));
            assert!(
                validate_website_report(&Value::Object(row)).is_err(),
                "invalid timestamp must be rejected: {bad_ts}"
            );
        }
        // Leap day 2024-02-29 passes
        let mut leap_row = valid_observed_row("dept.gov.in");
        leap_row.insert("observed_at".into(), json!("2024-02-29T23:59:59Z"));
        assert!(validate_website_report(&Value::Object(leap_row)).is_ok());

        // VB-H41 & VB-H44: 4x percent-encoding traversal, // consecutive slashes, case/trailing-slash dedup, missing homepage `/`
        for bad_page in [
            "https://dept.gov.in//",
            "https://dept.gov.in///",
            "https://dept.gov.in/contact//info",
            "https://dept.gov.in/%2525252e%2525252e/secret",
            "https://dept.gov.in/%5cadmin",
        ] {
            let mut row = valid_observed_row("dept.gov.in");
            row.insert("pages".into(), json!(["https://dept.gov.in/", bad_page]));
            assert!(
                validate_website_report(&Value::Object(row)).is_err(),
                "malformed/consecutive-slash/4x-encoded page must be rejected: {bad_page}"
            );
        }
        // Duplicate pages differing only by case or trailing slash must fail distinct-page dedup
        let mut dup_case = valid_observed_row("dept.gov.in");
        dup_case.insert(
            "pages".into(),
            json!([
                "https://dept.gov.in/",
                "https://dept.gov.in/Contact",
                "https://dept.gov.in/contact/"
            ]),
        );
        assert!(
            validate_website_report(&Value::Object(dup_case)).is_err(),
            "case/trailing-slash duplicate page must be rejected"
        );
        // Observed row without homepage `/` must be rejected
        let mut no_home = valid_observed_row("dept.gov.in");
        no_home.insert("pages".into(), json!(["https://dept.gov.in/contact"]));
        assert!(
            validate_website_report(&Value::Object(no_home)).is_err(),
            "observed row without homepage '/' must be rejected"
        );
        // VB-H44: www.foo.gov.in and foo.gov.in in same report must collide
        let r1 = Value::Object(valid_observed_row("dept.gov.in"));
        let r2 = Value::Object(valid_observed_row("www.dept.gov.in"));
        assert!(
            validate_website_report(&json!([r1, r2])).is_err(),
            "www. vs bare duplicate host in same report must be rejected"
        );

        // VB-M71: .nic.in state/UT portals and directory non-Union hosts allowed hindi_english_bilingual=not_applicable
        for non_union_host in [
            "chennai.tn.nic.in",
            "revenue.kerala.nic.in",
            "hc.ap.nic.in",
            "andaman.gov.in",
            "mahabhumi.gov.in",
        ] {
            let mut row = valid_observed_row(non_union_host);
            row.get_mut("checks")
                .and_then(Value::as_object_mut)
                .unwrap()
                .insert("hindi_english_bilingual".into(), json!("not_applicable"));
            assert!(
                validate_website_report(&Value::Object(row)).is_ok(),
                "non-Union host {non_union_host} should allow hindi_english_bilingual=not_applicable"
            );
        }
        // Shared Arc loader returns same underlying matrix without per-call clone
        let arc1 = load_conformity_matrix_arc();
        let arc2 = load_conformity_matrix_arc();
        assert!(Arc::ptr_eq(&arc1, &arc2));
    }

    #[test]
    fn evidence_path_key_normalizes_gov_landing_redirects_and_preserves_subpages_pr345_c1() {
        for landing_url in [
            "https://dept.gov.in/",
            "https://dept.gov.in/web/home",
            "https://dept.gov.in/site/index.aspx",
            "https://dept.gov.in/content/home",
            "https://dept.gov.in/portal/index.php",
            "https://dept.gov.in/pages/home",
            "https://dept.gov.in/en/portal",
            "https://dept.gov.in/home/index.php",
            "https://dept.gov.in/en-gb/",
            "https://dept.gov.in/hi-in/",
            "https://dept.gov.in/en-in/web/home",
            "https://dept.gov.in/en-us/portal/default.aspx",
        ] {
            assert_eq!(
                evidence_path_key(landing_url).as_deref(),
                Some("/"),
                "landing redirect must normalize to '/': {landing_url}"
            );
        }

        for (subpage_url, expected) in [
            ("https://dept.gov.in/contact", "/contact"),
            ("https://dept.gov.in/rti", "/rti"),
            ("https://dept.gov.in/about", "/about"),
            ("https://dept.gov.in/tenders", "/tenders"),
            ("https://dept.gov.in/pages", "/pages"),
            ("https://dept.gov.in/web/contact", "/web/contact"),
            ("https://dept.gov.in/pages/rti/", "/pages/rti"),
            ("https://dept.gov.in/en-gb/contact", "/en-gb/contact"),
        ] {
            assert_eq!(
                evidence_path_key(subpage_url).as_deref(),
                Some(expected),
                "non-landing subpage must preserve path: {subpage_url}"
            );
        }
    }

    #[test]
    fn website_observation_read_preserves_legacy_unassessable_without_checks_pr345_l2() {
        let missing_checks = json!({
            "domain": "legacy.gov.in",
            "outcome": "unassessable",
            "reason": "fetch_failed"
        });
        let rows_missing = website_rows(&missing_checks);
        assert_eq!(rows_missing.len(), 1);
        assert_eq!(rows_missing[0].domain, "legacy.gov.in");
        assert_eq!(rows_missing[0].outcome, "unassessable");
        assert_eq!(rows_missing[0].reason, Some("fetch_failed"));
        assert_eq!(rows_missing[0].indicators().count(), 0);

        let null_checks = json!([{
            "host": "old.nic.in",
            "status": "unreachable",
            "reason": "timeout",
            "checks": null
        }]);
        let rows_null = website_rows(&null_checks);
        assert_eq!(rows_null.len(), 1);
        assert_eq!(rows_null[0].domain, "old.nic.in");
        assert_eq!(rows_null[0].outcome, "unassessable");
        assert_eq!(rows_null[0].reason, Some("timeout"));

        // Observed rows without `checks` are still dropped.
        let observed_missing_checks = json!({
            "domain": "observed-bad.gov.in",
            "outcome": "observed"
        });
        assert!(website_rows(&observed_missing_checks).is_empty());
    }

    #[test]
    fn ver13_public_navigation_re_accepts_en_gb_and_hi_in() {
        for url in [
            "https://dept.gov.in/en-gb/contact",
            "https://dept.gov.in/hi-in/rti",
            "https://dept.gov.in/en-gb/",
            "https://dept.gov.in/hi-in/",
        ] {
            assert_eq!(
                public_evidence_url(url, "dept.gov.in"),
                Ok(url.to_string()),
                "VER-13: public_evidence_url must preserve {url}"
            );
        }

        let mut row = valid_observed_row("dept.gov.in");
        row.insert(
            "pages".into(),
            json!([
                "https://dept.gov.in/en-gb/",
                "https://dept.gov.in/en-gb/contact",
                "https://dept.gov.in/hi-in/rti"
            ]),
        );
        assert!(
            validate_website_report(&Value::Object(row)).is_ok(),
            "VER-13: validate_website_report must accept /en-gb/ and /hi-in/ evidence URLs"
        );

        let mut row_hi_landing = valid_observed_row("dept.gov.in");
        row_hi_landing.insert(
            "pages".into(),
            json!([
                "https://dept.gov.in/hi-in/",
                "https://dept.gov.in/hi-in/contact"
            ]),
        );
        assert!(
            validate_website_report(&Value::Object(row_hi_landing)).is_ok(),
            "VER-13: validate_website_report must accept /hi-in/ landing + subpage"
        );
    }
}
