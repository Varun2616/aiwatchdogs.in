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
use std::sync::{LazyLock, OnceLock};

use percent_encoding::percent_decode_str;
use regex::Regex;
use serde_json::{json, Map, Value};
use url::Url;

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
    "andamannicobar.gov.in",
    "ap.gov.in",
    "arunachal.gov.in",
    "arunachalpradesh.gov.in",
    "assam.gov.in",
    "bihar.gov.in",
    "cg.gov.in",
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
    "maharashtra.gov.in",
    "mahaonline.gov.in",
    "manipur.gov.in",
    "meghalaya.gov.in",
    "mizoram.gov.in",
    "mn.gov.in",
    "mp.gov.in",
    "mponline.gov.in",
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
];

static GOV_OR_NIC_DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:gov|nic)\.in\z")
        .expect("valid static regex")
});

static PATH_FORBIDDEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\s\x00-\x1f\x7f]|[0-9]{7,}").expect("valid static regex"));

static PUBLIC_NAVIGATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:en(?:-in|-us)?|eng|english|hi|hindi|ta|te|mr|gu|ml|kn|bn|pa|or|as|ur|home(?:page)?|index|default|welcome|main|portal|page|pages|content|site|web|contact(?:[-_]?(?:us|info|details|information))?|contacts|directory|(?:staff|telephone|phone|officer)[-_]directory|who[-_]?s[-_]?who|about(?:[-_]?us)?|help|rti(?:[-_]?(?:act|cell|info|details|portal|disclosures?))?|right[-_]?to[-_]?information|suo[-_]?motu(?:[-_]?disclosures?)?|proactive[-_]?disclosures?|section[-_]?4|pio|cpio|spio|faa|citizen[-_]?s?[-_]?charter|charter|sevottam|grievances?|public[-_]?grievances?|cpgrams|web[-_]?information[-_]?manager|wim|privacy(?:[-_]?policy)?|website[-_]?polic(?:y|ies)|policies|terms(?:[-_]?and[-_]?conditions)?|copyright[-_]?policy|disclaimer|accessibility(?:[-_]?statement)?|screen[-_]?reader(?:[-_]?access)?|site[-_]?map|feedback|acts?[-_]?(?:and[-_]?)?rules?|rules|manuals|circulars|notifications|tenders|procurement|budget|schemes|annual[-_]?reports?|open[-_]?data|transparency[-_]?audit)(?:\.(?:html?|aspx?|php|jsp))?\z",
    )
    .expect("valid static regex")
});

static STAMP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z\z")
        .expect("valid static regex")
});

static MATRIX_CACHE: OnceLock<Value> = OnceLock::new();

/// Return true if `domain` is a valid lowercase `.gov.in` or `.nic.in` hostname (<= 253 chars).
pub fn is_valid_gov_domain(domain: &str) -> bool {
    let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    host.len() <= 253 && GOV_OR_NIC_DOMAIN_RE.is_match(&host)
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
    NON_UNION_SUFFIXES
        .iter()
        .any(|&base| host == base || host.ends_with(&format!(".{base}")))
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
    if (netloc != bare && netloc != www_bare) || !GOV_OR_NIC_DOMAIN_RE.is_match(&netloc) {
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
    let mut decoded = raw_path.to_string();
    for _ in 0..3 {
        let next = percent_decode_str(&decoded)
            .decode_utf8_lossy()
            .into_owned();
        if next == decoded {
            break;
        }
        decoded = next;
    }
    if decoded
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

fn candidate_matrix_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    paths.push(
        aiwatchdogs_projects::default_projects_dir()
            .join("gov-in-public-information")
            .join("conformity-matrix.json"),
    );
    paths.push(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("projects")
            .join("gov-in-public-information")
            .join("conformity-matrix.json"),
    );
    if let Ok(cwd) = std::env::current_dir() {
        paths.push(
            cwd.join("projects")
                .join("gov-in-public-information")
                .join("conformity-matrix.json"),
        );
    }
    paths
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

/// Load the static read-only 159-checkpoint conformity matrix JSON when present on disk,
/// falling back to a deterministic structured matrix containing all 46 W1 check specs.
pub fn load_conformity_matrix() -> Value {
    MATRIX_CACHE
        .get_or_init(|| {
            for path in candidate_matrix_paths() {
                if path.is_file() {
                    if let Ok(raw) = std::fs::read_to_string(&path) {
                        if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                            if parsed.is_object() {
                                return parsed;
                            }
                        }
                    }
                }
            }
            fallback_conformity_matrix()
        })
        .clone()
}

fn validate_evidence_url(page: &str, domain: &str) -> bool {
    if page.len() > 256 || !page.is_ascii() || page.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
        return false;
    }
    public_evidence_url(page, domain).is_ok_and(|canon| canon == page)
}

fn validate_observation_row(row: &Map<String, Value>) -> Result<(), String> {
    let domain = row
        .get("domain")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| is_valid_gov_domain(s))
        .ok_or_else(|| "Observation row requires a valid .gov.in or .nic.in domain".to_string())?;

    if let Some(obs_at) = row.get("observed_at") {
        if !obs_at.is_null() {
            let stamp = obs_at
                .as_str()
                .ok_or_else(|| "observed_at must be a UTC ISO-8601 string".to_string())?;
            if !STAMP_RE.is_match(stamp) {
                return Err("observed_at must match YYYY-MM-DDTHH:MM:SSZ".to_string());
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
        return Ok(());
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
    for &page in &pages {
        let canon_key = Url::parse(page)
            .ok()
            .and_then(|u| {
                let host = u.host_str()?.trim_end_matches('.').to_ascii_lowercase();
                let bare_host = host.strip_prefix("www.").unwrap_or(&host);
                Some(format!("{}://{}{}", u.scheme(), bare_host, u.path()))
            })
            .unwrap_or_else(|| page.to_string());
        if !distinct_pages.insert(canon_key) {
            return Err("Sampled evidence pages must be distinct".to_string());
        }
    }

    for &page in &pages {
        if !validate_evidence_url(page, &domain) {
            return Err("Invalid evidence URL".to_string());
        }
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

    Ok(())
}

/// Validate a W1 website observation report (either a single observation object, a JSON array of
/// observation objects, or an object wrapping `{"observations": [...]}`).
pub fn validate_website_report(report: &Value) -> Result<(), String> {
    match report {
        Value::Array(rows) => {
            if rows.is_empty() {
                return Err(
                    "Website observation report must contain at least one observation".to_string(),
                );
            }
            let mut seen_domains = HashSet::new();
            for row in rows {
                let obj = row
                    .as_object()
                    .ok_or_else(|| "Each website observation must be a JSON object".to_string())?;
                validate_observation_row(obj)?;
                if let Some(dom) = obj.get("domain").and_then(Value::as_str) {
                    let norm = dom.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !seen_domains.insert(norm) {
                        return Err("Unexpected or repeated host".to_string());
                    }
                }
            }
            Ok(())
        }
        Value::Object(map) => {
            if let Some(Value::Array(rows)) = map.get("observations") {
                return validate_website_report(&Value::Array(rows.clone()));
            }
            validate_observation_row(map)
        }
        _ => {
            Err("Website observation report must be an object or array of observations".to_string())
        }
    }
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
}
