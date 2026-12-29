//! W1: Indian Government Website Public Information & GIGW 3.0 / RTI Act 2005 Observer.
//!
//! Reads up to three citizen-facing pages (homepage, linked Contact/Directory page, and linked
//! RTI/Proactive Disclosure page) and emits strictly bounded, zero-PII observations across all
//! 46 canonical W1 checks (7 legacy + 28 GIGW 3.0 + 11 RTI Act 2005 / GoI statutory checks).
//!
//! Hardened guarantees:
//! - Uses `scraper` HTML5 DOM parsing + SSRF-safe DNS-pinned `reqwest` via `aiwatchdogs_connectors`.
//! - `download_metadata`: scores EVERY downloadable link requiring BOTH format AND file-size metadata.
//! - `hindi_english_bilingual`: requires `lang="hi"`, inline `lang="hi"`, or an explicit Hindi
//!   switcher/label/`hreflang="hi"` — NEVER treats bare Devanagari Marathi (`lang="mr"`) as Hindi.
//! - `external_link_notice`: requires a hyperlinking policy link OR user-perceivable external-link
//!   notice (`title` / `aria-label` / visible text), NEVER invisible `target="_blank"` or `rel="noopener"`.
//! - `form_input_labels`: resolves `aria-labelledby` IDs against actual non-empty DOM elements and
//!   verifies wrapping `<label>` elements contain non-empty accessible text.
//! - Accepts `.nic.in` alongside `.gov.in`; trims whitespace on `Content-Encoding`; handles
//!   `robots.txt` `Visit-time:` deterministically as `robots_restricted` (no wall-clock branching);
//!   strips trailing `.` on hostnames in Section 24 & canonical host checks.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, Instant};

use aiwatchdogs_connectors::http::{resolve_and_validate_url, RobotsRules};
use chrono::Utc;
use percent_encoding::percent_decode_str;
use regex::Regex;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, LOCATION};
use scraper::{ElementRef, Html, Node};
use serde_json::{json, Map, Value};
use url::Url;

use crate::gigw_matrix::{
    evidence_path_key, is_non_union_domain, is_rti_sec24_exempt, is_valid_gov_domain,
    normalize_website_domain, page_url, public_evidence_url, website_domain_header, CONTACT_FIELDS,
    W1_CHECKS,
};

pub const SITE_TIMEOUT_SECONDS: f64 = 15.0;
pub const SUBPAGE_BUDGET_SECONDS: f64 = 7.0;
pub const AGENT: &str = "AIWatchdogs";
pub const USER_AGENT: &str = "AIWatchdogs/1.0 (aiwatchdogs.in; public website content review)";
const MAX_PAGE_BYTES: usize = 512_000;
const MAX_DOM_DEPTH: usize = 256;
const MAX_DOM_NODES: usize = 50_000;
const MAX_ACCESSIBLE_TEXT_CHARS: usize = 512;
const MAX_ANCHOR_LABEL_CHARS: usize = 2_048;

const SOCIAL_HOSTS: &[&str] = &[
    "twitter.com",
    "x.com",
    "facebook.com",
    "fb.com",
    "youtube.com",
    "youtu.be",
    "instagram.com",
    "linkedin.com",
    "whatsapp.com",
    "t.me",
    "telegram.me",
    "kooapp.com",
];

const LANDMARK_TAGS: &[&str] = &["main", "nav", "header", "footer"];
const LANDMARK_ROLES: &[&str] = &["main", "navigation", "banner", "contentinfo"];
const HEADING_TAGS: &[&str] = &["h1", "h2", "h3", "h4", "h5", "h6"];
const IGNORED_INPUT_TYPES: &[&str] = &["hidden", "submit", "button", "reset", "image"];
const GENERIC_TITLES: &[&str] = &[
    "home", "homepage", "index", "untitled", "document", "welcome", "default", "page",
];

// --- Navigation & content link patterns (English + major Indian official languages) ---
static CONTACT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)contact|संपर्क|सम्पर्क|যোগাযোগ|தொடர்பு|సంప్రదించ|ಸಂಪರ್ಕ|સંપર્ક|ബന്ധപ്പെട|ਸੰਪਰਕ|ଯୋଗାଯୋଗ")
        .expect("valid static regex")
});
static DIRECTORY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)who[’']?s[\s_-]+who|(?:telephone|phone|staff|officer|contact)[\s_-]+directory|^directory\z")
        .expect("valid static regex")
});
static ABOUT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)about|परिचय|हमारे बारे|எங்களைப் பற்றி|మా గురించి|ನಮ್ಮ ಬಗ್ಗೆ|আমাদের সম্পর্কে|અમારા વિશે")
        .expect("valid static regex")
});
static HELP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bhelp\b|सहायता|मदद|உதவி|సహాయం|ಸಹಾಯ|সাহায্য|મદદ|സഹായം|ਮਦਦ|ସହାୟତା")
        .expect("valid static regex")
});
static FEEDBACK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bfeedback\b|suggestions?|प्रतिक्रिया|सुझाव|கருத்து|అభిప్రాయం|ಪ್ರತಿಕ್ರಿಯೆ|মতামত|પ્રતિભાવ")
        .expect("valid static regex")
});
static WIM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)web\s+information\s+manager|web[-_]?information[-_]?manager|वेब\s+सूचना\s+प्रबंधक")
        .expect("valid static regex")
});
static WEBSITE_POLICIES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)website\s+polic(?:y|ies)|web\s+polic(?:y|ies)|hyperlinking\s+policy|content\s+(?:archival|review)\s+policy|वेबसाइट\s+नीति")
        .expect("valid static regex")
});
static PRIVACY_POLICY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)privacy\s+policy|privacy[-_]?policy|गोपनीयता\s+नीति")
        .expect("valid static regex")
});
static TERMS_COPYRIGHT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)terms\s*(?:&|and)\s*conditions|terms[-_]?(?:of[-_]?use|and[-_]?conditions)|copyright\s+policy|copyright[-_]?policy|\bdisclaimer\b|नियम\s*(?:एवं|और)\s*शर्तें|कॉपीराइट\s+नीति|अस्वीकरण")
        .expect("valid static regex")
});
static HYPERLINK_POLICY_ONLY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)hyperlinking\s+policy").expect("valid static regex"));
static EXTERNAL_LINK_NOTICE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)external\s+(?:link|website|web\s*site|site|portal)|opens?\s+in\s+(?:a\s+)?new\s+(?:window|tab)|new\s+(?:window|tab)|बाहरी\s+(?:वेबसाइट|लिंक)|नई\s+(?:विंडो|टैब)")
        .expect("valid static regex")
});
static UNDER_CONSTRUCTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)under\s+construction|coming\s+soon|page\s+is\s+under\s+development|site\s+is\s+under\s+construction|निर्माणाधीन")
        .expect("valid static regex")
});
static SKIP_TO_MAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)skip\s+to\s+(?:main\s+)?content|skip\s+navigation|मुख्य\s+(?:सामग्री|विषय)\s+पर\s+जा",
    )
    .expect("valid static regex")
});
static SITEMAP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bsite\s*map\b|साइट\s*मैप").expect("valid static regex"));
static SEARCH_LINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bsearch\b|खोजें|खोज").expect("valid static regex"));
static ACCESSIBILITY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)screen\s+reader(?:\s+access)?|accessibility(?:\s+(?:statement|options|help|guidelines))?|screen[-_]?reader|स्क्रीन\s+रीडर|सुगम्यता")
        .expect("valid static regex")
});
static RTI_LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\brti\b|right\s+to\s+information|right[-_]?to[-_]?information|suo\s+motu|suo[-_]?motu|proactive\s+disclosure|proactive[-_]?disclosure|section\s*4\s*\(1\)\s*\(b\)|सूचना\s+का\s+अधिकार|आरटीआई")
        .expect("valid static regex")
});
static PIO_FAA_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:c\.?p\.?i\.?o\.?|s\.?p\.?i\.?o\.?|c\.?a\.?p\.?i\.?o\.?|s\.?a\.?p\.?i\.?o\.?|p\.?i\.?o\.?)\b|(?:central|state|assistant)?\s*public\s+information\s+officer(?:s)?|first\s+appellate\s+authority|\bfaa\b\s*(?:under\s+rti|details|contact|officer)|(?:केंद्रीय|केन्द्रीय|राज्य)?\s*(?:लोक|जन)\s+सूचना\s+अधिकारी|प्रथम\s+अपीलीय\s+प्राधिकारी")
        .expect("valid static regex")
});
static CITIZEN_CHARTER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)citizen[’']?s?\s+charter|client[’']?s?\s+charter|citizen[-_]?s?[-_]?charter|\bsevottam\b|goicharters\.nic\.in|नागरिक\s+चार्टर|सिटिजन\s+चार्टर|नागरिक\s+अधिकार\s+पत्र|सेवोत्तम")
        .expect("valid static regex")
});
static GRIEVANCE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)pgportal\.gov\.in|\bcpgrams\b|public\s+grievances?|grievance\s+redress(?:al)?|public[-_]?grievance|lodge\s+(?:a\s+)?grievance|लोक\s+शिकायत|जन\s+शिकायत|शिकायत\s+निवारण|जनसुनवाई")
        .expect("valid static regex")
});
static ACTS_TENDERS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bacts?\s*(?:&|and)\s*rules?\b|acts?[-_]?(?:and[-_]?)?rules?|\btenders?\b|\bprocurement\b|\bannual\s+reports?\b|\bbudgets?\b|\bschemes?\b|\bcirculars?\b|\bnotifications?\b|\bmanuals?\b|\bopen\s+data\b|data\.gov\.in|अधिनियम|निविदा|योजनाएं|परिपत्र|अधिसूचना|वार्षिक\s+रिपोर्ट")
        .expect("valid static regex")
});

// --- Content & document indicators ---
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)[\w.+-]{1,64}\s*(?:@|\[at\]|\(at\))\s*([\w-]+(?:\.[\w-]+|\s*(?:\[dot\]|\(dot\))\s*[\w-]+)+)")
        .expect("valid static regex")
});
static GOV_EMAIL_DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|\.|\[dot\]|\(dot\))\s*(?:gov|nic)\s*(?:\.|\[dot\]|\(dot\))\s*in\z")
        .expect("valid static regex")
});
static PHONE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:phone|tel(?:ephone)?|दूरभाष)\s*(?:no\.?)?\s*[:.-]?\s*(\+?[0-9(][0-9() -]{5,20}[0-9])")
        .expect("valid static regex")
});
static TEL_HREF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^tel:\+?[0-9() -]{7,22}\z").expect("valid static regex"));
static ADDRESS_ANCHOR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\b(?:postal|office|mailing|correspondence)\s+address\b|\baddress\s*:|पता|पत्ता|முகவரி|చిరునామా|ವಿಳಾಸ|ঠিকানা|સરનામું)")
        .expect("valid static regex")
});
static PIN_CODE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[1-9][0-9]{2}\s?[0-9]{3}\b").expect("valid static regex"));
static UPDATED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:last\s+(?:updated|reviewed)|(?:अंतिम|अन्तिम)\s+(?:अद्यतन|अपडेट))\s*(?:on|दिनांक)?\s*[:\-]?\s*(\w{1,16})[- ./,]+(\w{1,16})[- ./,]+([0-9०-९]{1,4})(?:\b|T(?:[01][0-9]|2[0-3]):[0-5][0-9](?::[0-5][0-9](?:\.[0-9]+)?)?(?:Z|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9])?\b)")
        .expect("valid static regex")
});

fn has_update_date(body: &str) -> bool {
    fn normalize(token: &str) -> String {
        token
            .chars()
            .map(|ch| match ch {
                '०'..='९' => char::from(b'0' + (ch as u32 - '०' as u32) as u8),
                _ => ch.to_ascii_lowercase(),
            })
            .collect()
    }
    fn parse_day(token: &str) -> Option<u32> {
        let digits = token
            .strip_suffix("st")
            .or_else(|| token.strip_suffix("nd"))
            .or_else(|| token.strip_suffix("rd"))
            .or_else(|| token.strip_suffix("th"))
            .unwrap_or(token);
        if digits.is_empty() || digits.len() > 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let day: u32 = digits.parse().ok()?;
        if token.len() != digits.len() {
            let expected = match day {
                1 | 21 | 31 => "st",
                2 | 22 => "nd",
                3 | 23 => "rd",
                _ => "th",
            };
            if !token.ends_with(expected) {
                return None;
            }
        }
        Some(day)
    }
    fn month(token: &str) -> Option<u32> {
        Some(match token {
            "jan" | "january" | "जनवरी" => 1,
            "feb" | "february" | "फ़रवरी" | "फरवरी" => 2,
            "mar" | "march" | "मार्च" => 3,
            "apr" | "april" | "अप्रैल" => 4,
            "may" | "मई" => 5,
            "jun" | "june" | "जून" => 6,
            "jul" | "july" | "जुलाई" => 7,
            "aug" | "august" | "अगस्त" => 8,
            "sep" | "sept" | "september" | "सितंबर" | "सितम्बर" => 9,
            "oct" | "october" | "अक्टूबर" => 10,
            "nov" | "november" | "नवंबर" | "नवम्बर" => 11,
            "dec" | "december" | "दिसंबर" | "दिसम्बर" => 12,
            _ if token.len() <= 2 => token.parse().ok()?,
            _ => return None,
        })
    }
    UPDATED_RE.captures_iter(body).any(|caps| {
        let [first, second, last] = [1, 2, 3].map(|i| normalize(&caps[i]));
        let (y, m, d) = if first.len() == 4 && first.bytes().all(|b| b.is_ascii_digit()) {
            (&first, &second, &last)
        } else if first.as_bytes()[0].is_ascii_digit() {
            (&last, &second, &first)
        } else {
            (&last, &first, &second)
        };
        if !matches!(y.len(), 2 | 4) {
            return false;
        }
        let (Ok(year), Some(month), Some(day)) = (y.parse::<i32>(), month(m), parse_day(d)) else {
            return false;
        };
        let year = if y.len() == 2 { 2000 + year } else { year };
        year > 0 && chrono::NaiveDate::from_ymd_opt(year, month, day).is_some()
    })
}

static EMBLEM_OR_LOGO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)emblem|ashoka|satyameva|national[-_\s]?logo|state[-_\s]?logo|gov[-_\s]?logo|govt[-_\s]?logo|ministry[-_\s]?logo|department[-_\s]?logo|\blogo\b|प्रतीक|अशोक\s+स्तंभ|सत्यमेव\s+जयते")
        .expect("valid static regex")
});
static OWNERSHIP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)content\s+owned|website\s+(?:belongs|designed|developed|maintained)|developed\s+and\s+hosted\s+by|national\s+informatics\s+centre|\bnic\b|government\s+of\s+india|govt\.?\s+of\s+|government\s+of\s+[a-z]{3,25}|ministry\s+of\s+[a-z]{3,25}|department\s+of\s+[a-z]{3,25}|all\s+rights\s+reserved|भारत\s+सरकार|राष्ट्रीय\s+सूचना\s+विज्ञान\s+केंद्र|राज्य\s+सरकार")
        .expect("valid static regex")
});
static DOWNLOAD_EXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(?:pdf|docx?|xlsx?|pptx?|zip|rar|odt|ods|csv)\z")
        .expect("valid static regex")
});
static DOWNLOAD_FORMAT_META_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:pdf|docx?|xlsx?|pptx?|zip|rar|csv|odt|ods)\b")
        .expect("valid static regex")
});
static DOWNLOAD_SIZE_META_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[0-9]+(?:\.[0-9]+)?\s*(?:kib|mib|gib|kb|mb|gb|bytes?)\b")
        .expect("valid static regex")
});
static LANGUAGE_SWITCH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:hindi|english|marathi|tamil|telugu|kannada|bengali|gujarati|malayalam|punjabi|odia|assamese|urdu|language)\b|हिन्दी|हिंदी|मराठी|தமிழ்|తెలుగు|ಕನ್ನಡ|বাংলা|ગુજરાતી|മലയാളം|ਪੰਜਾਬੀ|ଓଡ଼ିଆ|অসমীয়া|اردو")
        .expect("valid static regex")
});
static LANGUAGE_HREF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/(?:hi|hindi|ta|te|mr|gu|ml|kn|bn|pa|or|as|ur)(?:/|\z)")
        .expect("valid static regex")
});
static INDIC_WORD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{0900}-\u{0D7F}]{2,}").expect("valid static regex"));
static DEVANAGARI_WORD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{0900}-\u{097F}]{2,}").expect("valid static regex"));
static ENGLISH_PROSE_WORD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z]*[a-z]{2,}[A-Za-z]*\b").expect("valid static regex"));
static HINDI_SWITCH_LABEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bhindi\b|हिन्दी|हिंदी|राजभाषा\s*हिन्दी").expect("valid static regex")
});
static HINDI_SWITCH_HREF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|/)(?:hi|hindi)(?:/|[.?#]|\z)|[?&]lang=hi\b").expect("valid static regex")
});
static ENGLISH_SWITCH_LABEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\benglish\b|अंग्रेजी|अंग्रेज़ी").expect("valid static regex"));
static STQC_CQW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bstqc\b.{0,80}\b(?:certif[a-z]*|cqw|quality|gigw|compliant|badge)\b|\b(?:certif[a-z]*|cqw|quality|gigw)\b.{0,80}\bstqc\b|certified\s+quality\s+website|\bcqw\s+(?:certif[a-z]*|badge|compliant|logo)\b|stqc\.gov\.in|gigw\s+(?:certified|compliant|conformity\s+certificate)")
        .expect("valid static regex")
});
static OPEN_DATA_LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bopen\s+(?:government\s+)?data\b|\bopen[-_]?data\b|\bdatasets?\b|ओपन\s+डेटा")
        .expect("valid static regex")
});
static OPEN_DATA_EXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(?:csv|json|xml|ods)(?:[?#]|\z)").expect("valid static regex")
});
static LEGACY_PLUGIN_MIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)application/(?:x-shockwave-flash|x-silverlight(?:-[0-9]+)?|x-java-applet|x-oleobject|futuresplash)")
        .expect("valid static regex")
});
static LEGACY_PLUGIN_EXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(?:swf|xap|class|jar|cab)(?:[?#]|\z)").expect("valid static regex")
});
static BCP47_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[a-z]{2,3}(?:-[a-z0-9]{2,8})*\z").expect("valid static regex")
});
static SERVER_VERSION_LEAK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:apache|nginx|iis|microsoft-iis|tomcat|jetty|openresty|lighttpd|caddy|php|asp\.net|express|gunicorn|uvicorn|werkzeug|openssl|mod_ssl|python|java|node|ruby|perl|jboss|wildfly|weblogic|websphere)[/\s-]+[0-9]+(?:\.[0-9]+)*")
        .expect("valid static regex")
});
static HIDDEN_STYLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:display\s*:\s*none|visibility\s*:\s*hidden)\b").expect("valid static regex")
});
static TITLE_ERROR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:404\b|page not found\b|access denied\b|service unavailable\b)")
        .expect("valid static regex")
});
static TITLE_LOGIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:log[ -]?in|sign[ -]?in)\b").expect("valid static regex")
});
static BOT_WALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)verify (?:that )?you are human|checking your browser|enable javascript to (?:continue|run this app)|access denied|just a moment\.\.\.")
        .expect("valid static regex")
});

#[derive(Debug, Clone, Default)]
struct LinkAttrs {
    title: String,
    aria_label: String,
    hreflang: String,
    lang: String,
}

#[derive(Debug, Clone)]
struct FormControl {
    id: String,
    has_direct_label: bool,
    aria_labelledby_ids: Vec<String>,
    wrapped_by_label_with_text: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ParsedPage {
    links: Vec<(String, String)>,
    link_attrs: Vec<LinkAttrs>,
    text_chunks: Vec<String>,
    title_chunks: Vec<String>,
    body: String,
    title_text: String,
    ids: HashSet<String>,
    duplicate_ids: bool,
    base: String,
    has_password: bool,
    html_lang: String,
    has_utf8_meta: bool,
    has_viewport_meta: bool,
    has_stylesheet: bool,
    has_meta_desc_or_keywords: bool,
    has_emblem_or_logo_img: bool,
    has_stqc_cqw_markup: bool,
    has_legacy_plugin: bool,
    img_count: usize,
    imgs_with_alt: usize,
    has_landmark: bool,
    has_heading: bool,
    has_search_control: bool,
    has_feedback_form: bool,
    table_count: usize,
    semantic_table_count: usize,
    label_for_ids: HashSet<String>,
    element_text_by_id: HashMap<String, String>,
    has_hindi_lang_element: bool,
    form_controls: Vec<FormControl>,
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_inert_element(el: &scraper::node::Element) -> bool {
    matches!(el.name(), "script" | "style" | "template" | "noscript")
}

fn is_hidden_element(el: &scraper::node::Element) -> bool {
    if is_inert_element(el) {
        return true;
    }
    if el.attr("hidden").is_some() {
        return true;
    }
    if let Some(style) = el.attr("style") {
        if HIDDEN_STYLE_RE.is_match(style) {
            return true;
        }
    }
    false
}

/// Iteratively collect accessible text of an element subtree (`aria-label`/`alt`/`title` on root
/// when `include_root_alt_title` is true, plus descendant text, `aria-label`, and `<img alt>`),
/// bounded by `MAX_DOM_DEPTH`, `MAX_DOM_NODES`, and `MAX_ACCESSIBLE_TEXT_CHARS`.
/// When `allow_hidden` is true (used for `aria-labelledby` targets per W3C AccName 1.2),
/// hidden CSS/HTML subtrees are traversed while inert `<script>`/`<style>`/`<template>`/`<noscript>` remain skipped.
fn collect_accessible_text(
    root: ElementRef<'_>,
    include_root_alt_title: bool,
    allow_hidden: bool,
    skip_form_controls: bool,
    remaining_budget: &mut usize,
) -> String {
    enum AccFrame<'a> {
        Element {
            elem: ElementRef<'a>,
            is_root: bool,
            depth: usize,
        },
        Text(&'a str),
    }

    let mut chunks: Vec<String> = Vec::new();
    let mut collected_chars: usize = 0;
    let mut stack: Vec<AccFrame<'_>> = vec![AccFrame::Element {
        elem: root,
        is_root: true,
        depth: 0,
    }];

    let push_chunk = |text: &str, out: &mut Vec<String>, count: &mut usize| {
        if *count >= MAX_ACCESSIBLE_TEXT_CHARS {
            return;
        }
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }
        let remaining = MAX_ACCESSIBLE_TEXT_CHARS - *count;
        let snippet: String = trimmed.chars().take(remaining).collect();
        *count += snippet.chars().count();
        out.push(snippet);
    };

    while let Some(frame) = stack.pop() {
        if collected_chars >= MAX_ACCESSIBLE_TEXT_CHARS || *remaining_budget == 0 {
            break;
        }
        match frame {
            AccFrame::Text(t) => push_chunk(t, &mut chunks, &mut collected_chars),
            AccFrame::Element {
                elem,
                is_root,
                depth,
            } => {
                if depth > MAX_DOM_DEPTH {
                    continue;
                }
                *remaining_budget = remaining_budget.saturating_sub(1);
                let el = elem.value();
                if is_inert_element(el) {
                    continue;
                }
                if skip_form_controls
                    && !is_root
                    && matches!(el.name(), "input" | "select" | "textarea")
                {
                    continue;
                }
                if !is_root && !allow_hidden && is_hidden_element(el) {
                    continue;
                }
                if let Some(al) = el
                    .attr("aria-label")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    push_chunk(al, &mut chunks, &mut collected_chars);
                }
                if is_root && include_root_alt_title {
                    for k in ["alt", "title"] {
                        if let Some(v) = el.attr(k).map(str::trim).filter(|s| !s.is_empty()) {
                            push_chunk(v, &mut chunks, &mut collected_chars);
                        }
                    }
                } else if el.name() == "img" {
                    if let Some(alt) = el.attr("alt").map(str::trim).filter(|s| !s.is_empty()) {
                        push_chunk(alt, &mut chunks, &mut collected_chars);
                    }
                }
                if depth < MAX_DOM_DEPTH && collected_chars < MAX_ACCESSIBLE_TEXT_CHARS {
                    let children: Vec<_> = elem.children().collect();
                    for child in children.into_iter().rev() {
                        match child.value() {
                            Node::Text(t) => stack.push(AccFrame::Text(t.text.as_ref())),
                            Node::Element(_) => {
                                if let Some(child_el) = ElementRef::wrap(child) {
                                    stack.push(AccFrame::Element {
                                        elem: child_el,
                                        is_root: false,
                                        depth: depth + 1,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    collapse_ws(&chunks.join(" "))
}

fn collect_anchor_label(
    elem: ElementRef<'_>,
    el: &scraper::node::Element,
    remaining_budget: &mut usize,
) -> String {
    enum AnchorFrame<'a> {
        Element { elem: ElementRef<'a>, depth: usize },
        Text(&'a str),
    }

    let mut parts = Vec::new();
    let mut collected_chars: usize = 0;

    let push_part = |text: &str, out: &mut Vec<String>, count: &mut usize| {
        if *count >= MAX_ANCHOR_LABEL_CHARS || text.is_empty() {
            return;
        }
        let remaining = MAX_ANCHOR_LABEL_CHARS - *count;
        let snippet: String = text.chars().take(remaining).collect();
        *count += snippet.chars().count();
        out.push(snippet);
    };

    push_part(
        el.attr("aria-label").unwrap_or(""),
        &mut parts,
        &mut collected_chars,
    );
    push_part(
        el.attr("title").unwrap_or(""),
        &mut parts,
        &mut collected_chars,
    );

    let mut stack: Vec<AnchorFrame<'_>> = Vec::new();
    let root_children: Vec<_> = elem.children().collect();
    for child in root_children.into_iter().rev() {
        match child.value() {
            Node::Text(t) => stack.push(AnchorFrame::Text(t.text.as_ref())),
            Node::Element(_) => {
                if let Some(child_el) = ElementRef::wrap(child) {
                    stack.push(AnchorFrame::Element {
                        elem: child_el,
                        depth: 1,
                    });
                }
            }
            _ => {}
        }
    }

    while let Some(frame) = stack.pop() {
        if collected_chars >= MAX_ANCHOR_LABEL_CHARS || *remaining_budget == 0 {
            break;
        }
        match frame {
            AnchorFrame::Text(t) => push_part(t, &mut parts, &mut collected_chars),
            AnchorFrame::Element {
                elem: child_el,
                depth,
            } => {
                if depth > MAX_DOM_DEPTH {
                    continue;
                }
                *remaining_budget = remaining_budget.saturating_sub(1);
                let cel = child_el.value();
                if is_hidden_element(cel) {
                    continue;
                }
                if cel.name() == "img" {
                    if let Some(alt) = cel.attr("alt") {
                        push_part(alt, &mut parts, &mut collected_chars);
                    }
                }
                if depth < MAX_DOM_DEPTH && collected_chars < MAX_ANCHOR_LABEL_CHARS {
                    let children: Vec<_> = child_el.children().collect();
                    for child in children.into_iter().rev() {
                        match child.value() {
                            Node::Text(t) => stack.push(AnchorFrame::Text(t.text.as_ref())),
                            Node::Element(_) => {
                                if let Some(grandchild_el) = ElementRef::wrap(child) {
                                    stack.push(AnchorFrame::Element {
                                        elem: grandchild_el,
                                        depth: depth + 1,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    parts.join(" ")
}

/// Split an `href` into `(scheme, host, path, fragment)` matching Python's `urlsplit`.
fn split_href(href: &str) -> Option<(String, String, String, String)> {
    let trimmed = href.trim();
    if trimmed.is_empty() {
        return Some((String::new(), String::new(), String::new(), String::new()));
    }
    if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        let parsed = Url::parse(trimmed).ok()?;
        return Some((
            parsed.scheme().to_ascii_lowercase(),
            parsed.host_str().unwrap_or("").to_ascii_lowercase(),
            parsed.path().to_string(),
            parsed.fragment().unwrap_or("").to_string(),
        ));
    }
    if trimmed.starts_with("//") {
        let with_scheme = format!("https:{trimmed}");
        let parsed = Url::parse(&with_scheme).ok()?;
        return Some((
            String::new(),
            parsed.host_str().unwrap_or("").to_ascii_lowercase(),
            parsed.path().to_string(),
            parsed.fragment().unwrap_or("").to_string(),
        ));
    }
    if let Some((before, _after)) = trimmed.split_once(':') {
        let valid_scheme = !before.is_empty()
            && before
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && before
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if valid_scheme {
            let (before_frag, frag) = match trimmed.split_once('#') {
                Some((b, f)) => (b, f.to_string()),
                None => (trimmed, String::new()),
            };
            let rest = before_frag.split_once(':').map(|(_, r)| r).unwrap_or("");
            let path = rest.split_once('?').map(|(p, _)| p).unwrap_or(rest);
            return Some((
                before.to_ascii_lowercase(),
                String::new(),
                path.to_string(),
                frag,
            ));
        }
    }

    let (before_frag, frag) = match trimmed.split_once('#') {
        Some((b, f)) => (b, f.to_string()),
        None => (trimmed, String::new()),
    };
    let path = before_frag
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(before_frag);
    Some((String::new(), String::new(), path.to_string(), frag))
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = suffix.as_bytes();
    hb.len() >= sb.len() && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

/// Detect postal address + Indian 6-digit PIN code within 200 chars without regex lookbehind
/// or O(N^2) prefix allocations.
fn has_postal_address(body: &str) -> bool {
    for m in ADDRESS_ANCHOR_RE.find_iter(body) {
        let matched = m.as_str().as_bytes();
        if matched.len() >= 7 && matched[..7].eq_ignore_ascii_case(b"address") {
            let prefix = &body[..m.start()];
            if ends_with_ignore_ascii_case(prefix, "email ")
                || ends_with_ignore_ascii_case(prefix, "e-mail ")
            {
                continue;
            }
        }
        let after = &body[m.end()..];
        // Take up to 215 chars so a PIN starting within the first 200 chars is completely inside the slice.
        let window: String = after.chars().take(215).collect();
        for pm in PIN_CODE_RE.find_iter(&window) {
            let chars_before_pin = window[..pm.start()].chars().count();
            if chars_before_pin <= 200 {
                return true;
            }
        }
    }
    false
}

impl ParsedPage {
    pub fn parse(html: &str) -> Result<Self, &'static str> {
        let doc = Html::parse_document(html);
        let mut page = Self::default();
        page.walk_document(doc.root_element());

        page.body = collapse_ws(&page.text_chunks.join(" "));
        page.title_text = collapse_ws(&page.title_chunks.join(" "));

        if TITLE_ERROR_RE.is_match(&page.title_text)
            || (page.has_password && TITLE_LOGIN_RE.is_match(&page.title_text))
        {
            return Err("unsupported_page");
        }
        let body_char_count = page.body.chars().count();
        let body_prefix: String = page.body.chars().take(1200).collect();
        if body_char_count < 40 || BOT_WALL_RE.is_match(&body_prefix) {
            return Err("unsupported_page");
        }
        Ok(page)
    }

    fn walk_document<'a>(&mut self, root: ElementRef<'a>) {
        enum WalkFrame<'a> {
            EnterElement {
                elem: ElementRef<'a>,
                in_title: bool,
                in_label_with_text: bool,
                in_hidden: bool,
                depth: usize,
            },
            Text {
                text: &'a str,
                in_title: bool,
            },
            ExitTable,
        }

        struct TableState {
            is_layout: bool,
            has_semantic_header: bool,
            truncated: bool,
        }

        let mut table_stack: Vec<TableState> = Vec::new();
        let mut id_elements: HashMap<String, (ElementRef<'a>, bool, bool)> = HashMap::new();
        let mut nodes_visited: usize = 0;
        let mut aux_node_budget: usize = MAX_DOM_NODES;
        let mut stack: Vec<WalkFrame<'a>> = vec![WalkFrame::EnterElement {
            elem: root,
            in_title: false,
            in_label_with_text: false,
            in_hidden: false,
            depth: 0,
        }];

        while let Some(frame) = stack.pop() {
            match frame {
                WalkFrame::ExitTable => {
                    if let Some(ts) = table_stack.pop() {
                        if !ts.is_layout && (ts.has_semantic_header || !ts.truncated) {
                            self.table_count += 1;
                            if ts.has_semantic_header {
                                self.semantic_table_count += 1;
                            }
                        }
                    }
                }
                WalkFrame::Text { text, in_title } => {
                    if nodes_visited >= MAX_DOM_NODES {
                        continue;
                    }
                    let s = text.to_string();
                    self.text_chunks.push(s.clone());
                    if in_title {
                        self.title_chunks.push(s);
                    }
                }
                WalkFrame::EnterElement {
                    elem,
                    in_title,
                    in_label_with_text,
                    in_hidden,
                    depth,
                } => {
                    if depth > MAX_DOM_DEPTH || nodes_visited >= MAX_DOM_NODES {
                        for ts in &mut table_stack {
                            ts.truncated = true;
                        }
                        continue;
                    }
                    nodes_visited += 1;

                    let el = elem.value();
                    let tag = el.name();

                    // Capture root <html> / <meta> / <link> / <style> metadata regardless of visibility.
                    if tag == "html" && self.html_lang.is_empty() {
                        let lang = el
                            .attr("lang")
                            .or_else(|| el.attr("xml:lang"))
                            .unwrap_or("")
                            .trim();
                        self.html_lang = lang.to_string();
                    } else if tag == "meta" {
                        let charset = el.attr("charset").unwrap_or("").trim().to_ascii_lowercase();
                        let http_equiv = el
                            .attr("http-equiv")
                            .unwrap_or("")
                            .trim()
                            .to_ascii_lowercase();
                        let name = el.attr("name").unwrap_or("").trim().to_ascii_lowercase();
                        let content = el.attr("content").unwrap_or("").trim();
                        if charset == "utf-8"
                            || (http_equiv == "content-type"
                                && content.to_ascii_lowercase().contains("utf-8"))
                        {
                            self.has_utf8_meta = true;
                        }
                        if name == "viewport" && !content.is_empty() {
                            self.has_viewport_meta = true;
                        }
                        if matches!(name.as_str(), "description" | "keywords")
                            && content.chars().count() >= 3
                        {
                            self.has_meta_desc_or_keywords = true;
                        }
                    } else if tag == "link" {
                        let rel = el.attr("rel").unwrap_or("").to_ascii_lowercase();
                        if rel.split_whitespace().any(|r| r == "stylesheet") {
                            self.has_stylesheet = true;
                        }
                    } else if tag == "style" {
                        self.has_stylesheet = true;
                    }

                    if is_inert_element(el) {
                        continue;
                    }
                    let elem_hidden = in_hidden || is_hidden_element(el);

                    // Record DOM IDs and defer accessible-text extraction lazily to only IDs
                    // referenced by `aria-labelledby` (prevents O(N^2) subtree walks).
                    if let Some(id_val) = el.attr("id").map(str::trim).filter(|s| !s.is_empty()) {
                        if !self.ids.insert(id_val.to_string()) {
                            self.duplicate_ids = true;
                        }
                        id_elements.entry(id_val.to_string()).or_insert((
                            elem,
                            elem_hidden,
                            tag == "label",
                        ));
                    }

                    let mut label_has_text = false;
                    if tag == "label" {
                        let lbl_text = collect_accessible_text(
                            elem,
                            false,
                            elem_hidden,
                            true,
                            &mut aux_node_budget,
                        );
                        if !lbl_text.is_empty() {
                            label_has_text = true;
                            if let Some(for_id) =
                                el.attr("for").map(str::trim).filter(|s| !s.is_empty())
                            {
                                self.label_for_ids.insert(for_id.to_string());
                            }
                        }
                    }

                    if elem_hidden {
                        if depth < MAX_DOM_DEPTH && nodes_visited < MAX_DOM_NODES {
                            let children: Vec<_> = elem.children().collect();
                            for child in children.into_iter().rev() {
                                if child.value().is_element() {
                                    if let Some(child_el) = ElementRef::wrap(child) {
                                        stack.push(WalkFrame::EnterElement {
                                            elem: child_el,
                                            in_title: false,
                                            in_label_with_text: false,
                                            in_hidden: true,
                                            depth: depth + 1,
                                        });
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    // Track explicit Hindi language metadata on inline elements.
                    let elem_lang = el
                        .attr("lang")
                        .or_else(|| el.attr("xml:lang"))
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    if !elem_lang.is_empty() && elem_lang.split('-').next() == Some("hi") {
                        self.has_hindi_lang_element = true;
                    }

                    if tag == "base" && self.base.is_empty() {
                        if let Some(href) = el.attr("href").map(str::trim).filter(|s| !s.is_empty())
                        {
                            self.base = href.to_string();
                        }
                    }

                    let child_in_title = in_title || tag == "title";

                    // Landmarks & headings
                    let role = el.attr("role").unwrap_or("").trim().to_ascii_lowercase();
                    if LANDMARK_TAGS.contains(&tag) || LANDMARK_ROLES.contains(&role.as_str()) {
                        self.has_landmark = true;
                    }
                    if HEADING_TAGS.contains(&tag) {
                        self.has_heading = true;
                    }
                    if role == "search" {
                        self.has_search_control = true;
                    }

                    // Forms, labels, and controls (strictly read-only)
                    let mut child_in_label = in_label_with_text;
                    if tag == "form" {
                        let form_blob = format!(
                            "{} {} {} {}",
                            el.attr("id").unwrap_or(""),
                            el.attr("name").unwrap_or(""),
                            el.attr("action").unwrap_or(""),
                            el.attr("aria-label").unwrap_or("")
                        );
                        if SEARCH_LINK_RE.is_match(&form_blob) {
                            self.has_search_control = true;
                        }
                        if FEEDBACK_RE.is_match(&form_blob) {
                            self.has_feedback_form = true;
                        }
                    } else if tag == "label" {
                        if label_has_text {
                            child_in_label = true;
                        }
                    } else if tag == "input" {
                        let itype = el
                            .attr("type")
                            .unwrap_or("text")
                            .trim()
                            .to_ascii_lowercase();
                        if itype == "password" {
                            self.has_password = true;
                        }
                        let search_blob = format!(
                            "{} {} {} {}",
                            el.attr("name").unwrap_or(""),
                            el.attr("id").unwrap_or(""),
                            el.attr("placeholder").unwrap_or(""),
                            el.attr("aria-label").unwrap_or("")
                        );
                        if itype == "search" || SEARCH_LINK_RE.is_match(&search_blob) {
                            self.has_search_control = true;
                        }
                        if !IGNORED_INPUT_TYPES.contains(&itype.as_str()) {
                            self.form_controls.push(FormControl {
                                id: el.attr("id").unwrap_or("").trim().to_string(),
                                has_direct_label: !el
                                    .attr("aria-label")
                                    .unwrap_or("")
                                    .trim()
                                    .is_empty()
                                    || !el.attr("title").unwrap_or("").trim().is_empty(),
                                aria_labelledby_ids: el
                                    .attr("aria-labelledby")
                                    .unwrap_or("")
                                    .split_whitespace()
                                    .map(str::to_string)
                                    .collect(),
                                wrapped_by_label_with_text: in_label_with_text,
                            });
                        }
                    } else if matches!(tag, "select" | "textarea") {
                        self.form_controls.push(FormControl {
                            id: el.attr("id").unwrap_or("").trim().to_string(),
                            has_direct_label: !el
                                .attr("aria-label")
                                .unwrap_or("")
                                .trim()
                                .is_empty()
                                || !el.attr("title").unwrap_or("").trim().is_empty(),
                            aria_labelledby_ids: el
                                .attr("aria-labelledby")
                                .unwrap_or("")
                                .split_whitespace()
                                .map(str::to_string)
                                .collect(),
                            wrapped_by_label_with_text: in_label_with_text,
                        });
                    }

                    // Deprecated/proprietary browser plugins (Flash, Silverlight, ActiveX, Java Applets)
                    if tag == "applet" {
                        self.has_legacy_plugin = true;
                    } else if matches!(tag, "object" | "embed") {
                        let ptype = el.attr("type").unwrap_or("").trim();
                        let classid = el.attr("classid").unwrap_or("").trim().to_ascii_lowercase();
                        let res_attrs = [
                            el.attr("src").unwrap_or("").trim(),
                            el.attr("data").unwrap_or("").trim(),
                            el.attr("codebase").unwrap_or("").trim(),
                        ];
                        if LEGACY_PLUGIN_MIME_RE.is_match(ptype)
                            || classid.starts_with("clsid:")
                            || res_attrs
                                .iter()
                                .any(|v| !v.is_empty() && LEGACY_PLUGIN_EXT_RE.is_match(v))
                        {
                            self.has_legacy_plugin = true;
                        }
                    } else if tag == "param" {
                        let pname = el.attr("name").unwrap_or("").trim().to_ascii_lowercase();
                        let pval = el.attr("value").unwrap_or("").trim();
                        if matches!(pname.as_str(), "movie" | "src" | "source")
                            && LEGACY_PLUGIN_EXT_RE.is_match(pval)
                        {
                            self.has_legacy_plugin = true;
                        }
                    }

                    // Images & emblem/logo markup
                    if tag == "img" {
                        self.img_count += 1;
                        if el.attr("alt").is_some() {
                            self.imgs_with_alt += 1;
                        }
                        let img_blob = format!(
                            "{} {} {} {} {} {}",
                            el.attr("alt").unwrap_or(""),
                            el.attr("title").unwrap_or(""),
                            el.attr("aria-label").unwrap_or(""),
                            el.attr("src").unwrap_or(""),
                            el.attr("class").unwrap_or(""),
                            el.attr("id").unwrap_or("")
                        );
                        if EMBLEM_OR_LOGO_RE.is_match(&img_blob) {
                            self.has_emblem_or_logo_img = true;
                        }
                        if STQC_CQW_RE.is_match(&img_blob) {
                            self.has_stqc_cqw_markup = true;
                        }
                    } else if tag == "svg" {
                        let svg_blob = format!(
                            "{} {} {} {}",
                            el.attr("aria-label").unwrap_or(""),
                            el.attr("title").unwrap_or(""),
                            el.attr("class").unwrap_or(""),
                            el.attr("id").unwrap_or("")
                        );
                        if EMBLEM_OR_LOGO_RE.is_match(&svg_blob) {
                            self.has_emblem_or_logo_img = true;
                        }
                        if STQC_CQW_RE.is_match(&svg_blob) {
                            self.has_stqc_cqw_markup = true;
                        }
                    }

                    // Tables: track semantic header markup per data table (nested-table safe; ignore layout tables).
                    // Avoid pushing tables whose children cannot be inspected due to depth/node caps.
                    let can_descend = depth < MAX_DOM_DEPTH && nodes_visited < MAX_DOM_NODES;
                    let is_table = tag == "table";
                    if is_table {
                        if can_descend {
                            let is_layout_table = el.attr("role").is_some_and(|r| {
                                r.split_whitespace().any(|tok| {
                                    tok.eq_ignore_ascii_case("presentation")
                                        || tok.eq_ignore_ascii_case("none")
                                })
                            });
                            table_stack.push(TableState {
                                is_layout: is_layout_table,
                                has_semantic_header: false,
                                truncated: false,
                            });
                            stack.push(WalkFrame::ExitTable);
                        }
                    } else if matches!(tag, "th" | "thead" | "caption")
                        || (matches!(tag, "td" | "th")
                            && el.attr("scope").is_some_and(|s| !s.trim().is_empty()))
                    {
                        if let Some(ts) = table_stack.last_mut() {
                            if !ts.is_layout {
                                ts.has_semantic_header = true;
                            }
                        }
                    }

                    // Anchors
                    if tag == "a" {
                        if let Some(href) = el.attr("href").map(str::trim).filter(|s| !s.is_empty())
                        {
                            let label = collect_anchor_label(elem, el, &mut aux_node_budget);
                            self.links.push((href.to_string(), label));
                            self.link_attrs.push(LinkAttrs {
                                title: el.attr("title").unwrap_or("").to_string(),
                                aria_label: el.attr("aria-label").unwrap_or("").to_string(),
                                hreflang: el.attr("hreflang").unwrap_or("").to_string(),
                                lang: el.attr("lang").unwrap_or("").to_string(),
                            });
                        }
                    }

                    if can_descend {
                        let children: Vec<_> = elem.children().collect();
                        for child in children.into_iter().rev() {
                            match child.value() {
                                Node::Text(t) => stack.push(WalkFrame::Text {
                                    text: t.text.as_ref(),
                                    in_title: child_in_title,
                                }),
                                Node::Element(_) => {
                                    if let Some(child_el) = ElementRef::wrap(child) {
                                        stack.push(WalkFrame::EnterElement {
                                            elem: child_el,
                                            in_title: child_in_title,
                                            in_label_with_text: child_in_label,
                                            in_hidden: false,
                                            depth: depth + 1,
                                        });
                                    }
                                }
                                _ => {}
                            }
                        }
                    } else if !table_stack.is_empty()
                        && elem.children().any(|c| c.value().is_element())
                    {
                        for ts in &mut table_stack {
                            ts.truncated = true;
                        }
                    }
                }
            }
        }

        // Compute accessible text lazily ONLY for element IDs referenced by `aria-labelledby`.
        // Preserve deterministic DOM order so shared `aux_node_budget` exhaustion cannot flip output across runs.
        let mut referenced_ids: Vec<&str> = Vec::new();
        let mut seen_ref_ids: HashSet<&str> = HashSet::new();
        for ctrl in &self.form_controls {
            for ref_id in &ctrl.aria_labelledby_ids {
                if seen_ref_ids.insert(ref_id.as_str()) {
                    referenced_ids.push(ref_id.as_str());
                }
            }
        }
        for ref_id in referenced_ids {
            if aux_node_budget == 0 {
                break;
            }
            if let Some(&(elem, elem_hidden, is_label)) = id_elements.get(ref_id) {
                let acc_text = collect_accessible_text(
                    elem,
                    true,
                    elem_hidden,
                    is_label,
                    &mut aux_node_budget,
                );
                if !acc_text.is_empty() {
                    self.element_text_by_id.insert(ref_id.to_string(), acc_text);
                }
            }
        }
    }

    fn matching_links<'a>(&'a self, pattern: &'a Regex) -> Vec<&'a str> {
        let mut out = Vec::new();
        for (href, label) in &self.links {
            let Some((scheme, netloc, path, fragment)) = split_href(href) else {
                continue;
            };
            if !matches!(scheme.as_str(), "" | "http" | "https") {
                continue;
            }
            if href.starts_with('#') {
                let decoded_frag = percent_decode_str(&fragment).decode_utf8_lossy();
                if !self.ids.contains(decoded_frag.as_ref()) {
                    continue;
                }
            }
            let decoded_path = percent_decode_str(&path).decode_utf8_lossy();
            let target_text = format!("{netloc} {}", decoded_path.trim_matches('/'));
            if pattern.is_match(label.trim()) || pattern.is_match(&target_text) {
                out.push(href.as_str());
            }
        }
        out
    }

    fn has_matching_link(&self, pattern: &Regex) -> bool {
        !self.matching_links(pattern).is_empty()
    }

    fn first_local_link(
        &self,
        home: &str,
        domain: &str,
        patterns: &[&Regex],
    ) -> (bool, Option<String>) {
        let mut linked = false;
        let resolved_base = Url::parse(home)
            .ok()
            .and_then(|u| u.join(&self.base).ok())
            .map(|u| u.to_string())
            .unwrap_or_else(|| home.to_string());
        for pat in patterns {
            for href in self.matching_links(pat) {
                linked = true;
                if let Ok(local) = page_url(&resolved_base, href, domain) {
                    return (true, Some(local));
                }
            }
        }
        (linked, None)
    }

    fn contact_link(&self, home: &str, domain: &str) -> (bool, Option<String>) {
        self.first_local_link(home, domain, &[&CONTACT_RE, &DIRECTORY_RE])
    }

    fn rti_page_link(&self, home: &str, domain: &str) -> (bool, Option<String>) {
        self.first_local_link(home, domain, &[&RTI_LINK_RE])
    }

    fn email_classification(&self) -> (bool, bool) {
        let mut has_any = false;
        let mut has_gov = false;
        for caps in EMAIL_RE.captures_iter(&self.body) {
            has_any = true;
            if let Some(dom) = caps.get(1) {
                if GOV_EMAIL_DOMAIN_RE.is_match(dom.as_str()) {
                    has_gov = true;
                    break;
                }
            }
        }
        if !has_gov {
            for (href, _) in &self.links {
                if let Some(rest) = href
                    .get(..7)
                    .filter(|p| p.eq_ignore_ascii_case("mailto:"))
                    .and_then(|_| href.get(7..))
                {
                    if let Some(caps) = EMAIL_RE.captures(rest) {
                        if caps.get(0).is_some_and(|m| m.start() == 0) {
                            has_any = true;
                            if let Some(dom) = caps.get(1) {
                                if GOV_EMAIL_DOMAIN_RE.is_match(dom.as_str()) {
                                    has_gov = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        (has_any, has_gov)
    }

    fn contact_fields(&self) -> (bool, bool, bool) {
        let (has_email, _) = self.email_classification();
        let has_addr = has_postal_address(&self.body);
        let has_phone = PHONE_RE.captures_iter(&self.body).any(|caps| {
            caps.get(1)
                .is_some_and(|m| m.as_str().chars().filter(|c| c.is_ascii_digit()).count() >= 7)
        }) || self.links.iter().any(|(h, _)| {
            TEL_HREF_RE.is_match(h) && h.chars().filter(|c| c.is_ascii_digit()).count() >= 7
        });
        (has_email, has_addr, has_phone)
    }

    /// Score EVERY downloadable link requiring BOTH format AND file-size metadata.
    pub fn download_metadata_state(&self) -> &'static str {
        let mut total = 0usize;
        let mut complete = 0usize;
        for (href, label) in &self.links {
            let Some((_, _, path, _)) = split_href(href) else {
                continue;
            };
            if DOWNLOAD_EXT_RE.is_match(&path) {
                total += 1;
                let has_fmt = DOWNLOAD_FORMAT_META_RE.is_match(label);
                let has_sz = DOWNLOAD_SIZE_META_RE.is_match(label);
                if has_fmt && has_sz {
                    complete += 1;
                }
            }
        }
        if total == 0 {
            "not_applicable"
        } else if complete == total {
            "observed"
        } else {
            "not_observed"
        }
    }

    /// Require a hyperlinking policy link OR user-perceivable external-link notice/label
    /// (`title` / `aria-label` / visible link text), never invisible `target="_blank"` or `rel="noopener"`.
    pub fn external_link_notice_state(&self, domain: &str) -> &'static str {
        let trimmed = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let bare = trimmed.strip_prefix("www.").unwrap_or(&trimmed);

        let has_policy = self.has_matching_link(&HYPERLINK_POLICY_ONLY_RE);
        let mut has_external = false;
        let mut external_indicated = false;

        for ((href, label), attrs) in self.links.iter().zip(self.link_attrs.iter()) {
            let Some((scheme, host_raw, _, _)) = split_href(href) else {
                continue;
            };
            if (!scheme.is_empty() && !matches!(scheme.as_str(), "http" | "https"))
                || host_raw.is_empty()
            {
                continue;
            }
            let host_nodot = host_raw.trim_end_matches('.');
            let host = host_nodot.strip_prefix("www.").unwrap_or(host_nodot);
            if host == bare {
                continue;
            }
            has_external = true;
            let perceivable = format!("{} {} {}", label, attrs.title, attrs.aria_label);
            if EXTERNAL_LINK_NOTICE_RE.is_match(&perceivable) {
                external_indicated = true;
                break;
            }
        }

        if has_policy || external_indicated {
            "observed"
        } else if !has_external {
            "not_applicable"
        } else {
            "not_observed"
        }
    }

    fn links_to_host(&self, hosts: &[&str]) -> bool {
        for (href, _) in &self.links {
            let Some((_, host_raw, _, _)) = split_href(href) else {
                continue;
            };
            let host_nodot = host_raw.trim_end_matches('.');
            let host = host_nodot.strip_prefix("www.").unwrap_or(host_nodot);
            if hosts
                .iter()
                .any(|&sh| host == sh || host.ends_with(&format!(".{sh}")))
            {
                return true;
            }
        }
        false
    }

    fn has_skip_to_main(&self) -> bool {
        for (href, label) in &self.links {
            if let Some(frag_raw) = href.strip_prefix('#').filter(|f| !f.is_empty()) {
                let frag = percent_decode_str(frag_raw).decode_utf8_lossy();
                if self.ids.contains(frag.as_ref()) && SKIP_TO_MAIN_RE.is_match(label) {
                    return true;
                }
            }
        }
        false
    }

    /// Verify every visible form control has a real accessible label (direct `aria-label`/`title`,
    /// wrapping `<label>` with non-empty text, `<label for="...">` with non-empty text, or
    /// `aria-labelledby` resolving to an actual non-empty DOM element).
    pub fn form_labels_state(&self) -> &'static str {
        if self.form_controls.is_empty() {
            return "not_applicable";
        }
        for ctrl in &self.form_controls {
            if ctrl.has_direct_label || ctrl.wrapped_by_label_with_text {
                continue;
            }
            if !ctrl.id.is_empty() && self.label_for_ids.contains(&ctrl.id) {
                continue;
            }
            if ctrl.aria_labelledby_ids.iter().any(|ref_id| {
                self.element_text_by_id
                    .get(ref_id)
                    .is_some_and(|t| !t.trim().is_empty())
            }) {
                continue;
            }
            return "not_observed";
        }
        "observed"
    }

    fn has_substantive_english_prose(&self) -> bool {
        ENGLISH_PROSE_WORD_RE.find_iter(&self.body).take(3).count() >= 3
    }

    fn has_bilingual_unicode(&self, content_type: &str) -> bool {
        let utf8 = self.has_utf8_meta || content_type.to_ascii_lowercase().contains("utf-8");
        if !utf8 {
            return false;
        }
        let has_switcher = self.links.iter().any(|(href, label)| {
            LANGUAGE_SWITCH_RE.is_match(label) || LANGUAGE_HREF_RE.is_match(href)
        });
        if has_switcher {
            return true;
        }
        let has_indic_words = INDIC_WORD_RE.find_iter(&self.body).take(2).count() >= 2;
        has_indic_words && self.has_substantive_english_prose()
    }

    /// Return true iff the UTF-8 page exposes BOTH substantive English prose/switcher and
    /// identifiable Hindi (`lang="hi"` / inline `lang="hi"` with substantive Devanagari text, or
    /// explicit Hindi switcher/label/`hreflang="hi"`). Bare Devanagari (e.g. Marathi `lang="mr"`)
    /// does NOT establish Hindi, and isolated acronyms like `PDF`/`NIC`/`RTI` do NOT establish English.
    pub fn has_hindi_english_bilingual(&self, content_type: &str) -> bool {
        let utf8 = self.has_utf8_meta || content_type.to_ascii_lowercase().contains("utf-8");
        if !utf8 {
            return false;
        }
        let lang_primary = self
            .html_lang
            .trim()
            .to_ascii_lowercase()
            .split('-')
            .next()
            .unwrap_or("")
            .to_string();
        let has_english = self.has_substantive_english_prose()
            || self
                .links
                .iter()
                .any(|(_, label)| ENGLISH_SWITCH_LABEL_RE.is_match(label));
        let has_hindi_switch =
            self.links
                .iter()
                .zip(self.link_attrs.iter())
                .any(|((href, label), attrs)| {
                    HINDI_SWITCH_LABEL_RE.is_match(label)
                        || HINDI_SWITCH_HREF_RE.is_match(href)
                        || attrs.hreflang.trim().to_ascii_lowercase().split('-').next()
                            == Some("hi")
                        || attrs.lang.trim().to_ascii_lowercase().split('-').next() == Some("hi")
                });
        let has_devanagari_words = DEVANAGARI_WORD_RE.find_iter(&self.body).take(2).count() >= 2;
        let has_hindi = has_hindi_switch
            || ((lang_primary == "hi" || self.has_hindi_lang_element) && has_devanagari_words);
        has_english && has_hindi
    }

    fn has_stqc_cqw_badge(&self) -> bool {
        if self.has_stqc_cqw_markup || STQC_CQW_RE.is_match(&self.body) {
            return true;
        }
        self.links
            .iter()
            .any(|(href, label)| STQC_CQW_RE.is_match(&format!("{href} {label}")))
    }

    fn has_open_data_link(&self) -> bool {
        if self.links_to_host(&["data.gov.in", "apisetu.gov.in"])
            || self.has_matching_link(&OPEN_DATA_LINK_RE)
        {
            return true;
        }
        for (href, _) in &self.links {
            let Some((scheme, _, path, _)) = split_href(href) else {
                continue;
            };
            if !matches!(scheme.as_str(), "" | "http" | "https") {
                continue;
            }
            if OPEN_DATA_EXT_RE.is_match(&path) {
                return true;
            }
        }
        false
    }
}

fn headers_to_map(headers: &[(String, String)]) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for (k, v) in headers {
        let key = k.trim().to_ascii_lowercase();
        if key == "location" {
            map.entry(key).or_insert_with(|| v.clone());
        } else {
            map.entry(key)
                .and_modify(|existing| {
                    if !existing.is_empty() && !v.is_empty() {
                        existing.push_str(", ");
                        existing.push_str(v);
                    } else if existing.is_empty() {
                        *existing = v.clone();
                    }
                })
                .or_insert_with(|| v.clone());
        }
    }
    map
}

/// Check `Content-Encoding` header after trimming whitespace on every comma-separated token.
/// Rejects any non-empty encoding token other than `"identity"`.
pub fn has_unsupported_content_encoding(headers: &HashMap<String, String>) -> bool {
    let Some(raw_ce) = headers.get("content-encoding") else {
        return false;
    };
    let tokens: Vec<String> = raw_ce
        .split(',')
        .map(|tok| tok.trim().to_ascii_lowercase())
        .filter(|tok| !tok.is_empty())
        .collect();
    !tokens.is_empty() && tokens.iter().any(|tok| tok != "identity")
}

fn extract_content_type_medias(ct: &str) -> Vec<String> {
    ct.split(',')
        .map(|part| {
            part.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|m| !m.is_empty())
        .collect()
}

fn has_unsupported_content_type(headers: &HashMap<String, String>) -> bool {
    let Some(ct) = headers.get("content-type") else {
        return false;
    };
    let medias = extract_content_type_medias(ct);
    !medias.is_empty()
        && !medias
            .iter()
            .all(|m| matches!(m.as_str(), "text/html" | "application/xhtml+xml"))
}

// Network and snapshot lookups preserve path case and trailing slashes.
// Public evidence has a stricter, shared identity after URL redaction.
fn record_evidence(pages: &mut Vec<String>, url: &str, domain: &str) -> Result<(), &'static str> {
    let public = public_evidence_url(url, domain)?;
    let key = evidence_path_key(&public).ok_or("unsupported_page")?;
    if pages.is_empty() && key != "/" {
        return Err("unsupported_page");
    }
    if !pages
        .iter()
        .any(|prior| evidence_path_key(prior).as_ref() == Some(&key))
    {
        pages.push(public);
    }
    Ok(())
}

/// Live homepage fetches start at the assigned landing URL and may legitimately redirect
/// (e.g. `/` -> `/about` or `/welcome-to-dept`). If the redirected URL's public path is not
/// classified as a landing root (`evidence_path_key != Some("/")`), redact the recorded homepage
/// evidence URL to `https://{host}/` instead of failing the whole site as `unsupported_page`.
fn record_live_homepage_evidence(
    pages: &mut Vec<String>,
    home_url: &str,
    domain: &str,
) -> Result<(), &'static str> {
    let mut public = public_evidence_url(home_url, domain)?;
    let key = evidence_path_key(&public).ok_or("unsupported_page")?;
    if key != "/" {
        let mut parsed = Url::parse(&public).map_err(|_| "unsupported_page")?;
        parsed.set_path("/");
        public = parsed.to_string();
    }
    record_evidence(pages, &public, domain)
}

fn canonical_page_key(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| {
            let host = u.host_str()?.trim_end_matches('.').to_ascii_lowercase();
            let bare_host = host.strip_prefix("www.").unwrap_or(&host);
            let path = if u.path().is_empty() { "/" } else { u.path() };
            Some(format!(
                "{}://{}{}",
                u.scheme().to_ascii_lowercase(),
                bare_host,
                path
            ))
        })
        .unwrap_or_else(|| url.to_string())
}

/// Deterministically detect whether `robots.txt` specifies any `Visit-time:` directive for
/// `user_agent` (or fallback `*`) — never branching on wall-clock time.
pub fn robots_has_visit_time(robots_body: &str, user_agent: &str) -> bool {
    let robots_body = robots_body.strip_prefix('\u{feff}').unwrap_or(robots_body);
    let ua_lower = user_agent.trim().to_ascii_lowercase();
    let product_token = ua_lower
        .split(|c: char| c.is_whitespace() || c == '/')
        .next()
        .unwrap_or(&ua_lower);

    let mut groups: Vec<(Vec<String>, bool)> = Vec::new();
    let mut cur_agents: Vec<String> = Vec::new();
    let mut cur_has_vt = false;
    let mut seen_non_agent = false;

    for raw_line in robots_body.lines() {
        let trimmed_raw = raw_line.trim();
        if trimmed_raw.is_empty() {
            if seen_non_agent && !cur_agents.is_empty() {
                groups.push((std::mem::take(&mut cur_agents), cur_has_vt));
                cur_has_vt = false;
                seen_non_agent = false;
            }
            continue;
        }
        if trimmed_raw.starts_with('#') {
            continue;
        }
        let line = match trimmed_raw.find('#') {
            Some(i) => trimmed_raw[..i].trim(),
            None => trimmed_raw,
        };
        if line.is_empty() {
            continue;
        }
        let Some((raw_field, raw_val)) = line.split_once(':') else {
            continue;
        };
        let field = raw_field.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        if field == "user-agent" {
            if seen_non_agent && !cur_agents.is_empty() {
                groups.push((std::mem::take(&mut cur_agents), cur_has_vt));
                cur_has_vt = false;
                seen_non_agent = false;
            }
            if !val.is_empty() {
                cur_agents.push(val.to_ascii_lowercase());
            }
        } else if !cur_agents.is_empty() && field != "sitemap" {
            seen_non_agent = true;
            if field == "visit-time" && !val.is_empty() {
                cur_has_vt = true;
            }
        }
    }
    if !cur_agents.is_empty() {
        groups.push((cur_agents, cur_has_vt));
    }

    let mut best_len = 0usize;
    let mut matched_vt = false;
    let mut wildcard_vt = false;
    let mut has_specific = false;

    for (agents, has_vt) in groups {
        let mut group_best = 0usize;
        let mut is_wild = false;
        for agent in &agents {
            if agent == "*" {
                is_wild = true;
            } else if !agent.is_empty() {
                let agent_token = agent
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or(agent.as_str());
                if !agent_token.is_empty()
                    && (product_token == agent_token
                        || product_token
                            .strip_prefix(agent_token)
                            .is_some_and(|rest| rest.starts_with('-') || rest.starts_with('_')))
                {
                    group_best = group_best.max(agent_token.len());
                }
            }
        }
        if group_best > 0 {
            has_specific = true;
            if group_best > best_len {
                best_len = group_best;
                matched_vt = has_vt;
            } else if group_best == best_len {
                matched_vt = matched_vt || has_vt;
            }
        } else if is_wild {
            wildcard_vt = wildcard_vt || has_vt;
        }
    }

    if has_specific {
        matched_vt
    } else {
        wildcard_vt
    }
}

enum CspFrameAncestors {
    Absent,
    Restrictive,
    Permissive,
}

fn is_restrictive_frame_ancestor_source(token: &str) -> bool {
    let tok = token.trim().to_ascii_lowercase();
    if tok.is_empty() {
        return false;
    }
    if tok == "'none'" || tok == "'self'" {
        return true;
    }
    if tok.starts_with('\'') || tok.ends_with('\'') {
        return false;
    }
    if tok == "*" || tok.starts_with("*:") || tok.ends_with(':') {
        return false;
    }
    let without_scheme = if let Some(idx) = tok.find("://") {
        let scheme = &tok[..idx];
        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return false;
        }
        &tok[idx + 3..]
    } else {
        tok.as_str()
    };
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    let host = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return false;
        };
        &authority[..=end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() || host == "*" {
        return false;
    }
    if let Some(rest) = host.strip_prefix("*.") {
        let labels: Vec<&str> = rest.split('.').collect();
        return !rest.contains('*') && labels.len() >= 2 && labels.iter().all(|l| !l.is_empty());
    }
    !host.contains('*')
}

fn inspect_csp_frame_ancestors(csp: &str) -> CspFrameAncestors {
    let mut saw_directive = false;
    for policy in csp.split(',') {
        for raw_dir in policy.split(';') {
            let mut parts = raw_dir.split_whitespace();
            let Some(name) = parts.next() else {
                continue;
            };
            if !name.eq_ignore_ascii_case("frame-ancestors") {
                continue;
            }
            saw_directive = true;
            let sources: Vec<&str> = parts.collect();
            if !sources.is_empty()
                && sources
                    .iter()
                    .all(|s| is_restrictive_frame_ancestor_source(s))
            {
                return CspFrameAncestors::Restrictive;
            }
            break;
        }
    }
    if saw_directive {
        CspFrameAncestors::Permissive
    } else {
        CspFrameAncestors::Absent
    }
}

fn parse_first_hsts_header_value(hsts_val: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, b) in hsts_val.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => return &hsts_val[..idx],
            _ => {}
        }
    }
    hsts_val
}

fn has_valid_hsts_max_age(hsts_val: &str) -> bool {
    let first_header = parse_first_hsts_header_value(hsts_val);
    let mut found_max_age: Option<u64> = None;
    for directive in first_header.split(';') {
        let trimmed = directive.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_name, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        if !raw_name.trim().eq_ignore_ascii_case("max-age") {
            continue;
        }
        if found_max_age.is_some() {
            // RFC 6797 §6.1: duplicate max-age directive invalidates the HSTS header.
            return false;
        }
        let val = raw_val.trim();
        let unquoted = if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
            &val[1..val.len() - 1]
        } else {
            val
        };
        if unquoted.is_empty() || !unquoted.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        match unquoted.parse::<u64>() {
            Ok(secs) => found_max_age = Some(secs),
            Err(_) => return false,
        }
    }
    found_max_age.is_some_and(|v| v > 0)
}

fn header_security_checks(
    headers: &HashMap<String, String>,
    home_url: &str,
) -> [(&'static str, &'static str); 4] {
    let https_ok = home_url
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    let hsts_val = headers
        .get("strict-transport-security")
        .map(String::as_str)
        .unwrap_or("");
    let hsts_ok = has_valid_hsts_max_age(hsts_val);

    let nosniff = headers.get("x-content-type-options").is_some_and(|v| {
        v.split(',')
            .map(str::trim)
            .find(|tok| !tok.is_empty())
            .is_some_and(|tok| tok.eq_ignore_ascii_case("nosniff"))
    });
    let xfo_ok = headers.get("x-frame-options").is_some_and(|v| {
        let tokens: Vec<String> = v
            .split(',')
            .map(|tok| tok.trim().to_ascii_lowercase())
            .filter(|tok| !tok.is_empty())
            .collect();
        !tokens.is_empty()
            && tokens
                .iter()
                .all(|tok| matches!(tok.as_str(), "deny" | "sameorigin"))
    });
    let csp = headers
        .get("content-security-policy")
        .map(String::as_str)
        .unwrap_or("");
    let clickjack_ok = match inspect_csp_frame_ancestors(csp) {
        CspFrameAncestors::Restrictive => true,
        CspFrameAncestors::Permissive => false,
        CspFrameAncestors::Absent => xfo_ok,
    };

    let server_hdr = headers.get("server").map(String::as_str).unwrap_or("");
    let powered_hdr = headers
        .get("x-powered-by")
        .map(String::as_str)
        .unwrap_or("");
    let banner_leaked =
        SERVER_VERSION_LEAK_RE.is_match(server_hdr) || SERVER_VERSION_LEAK_RE.is_match(powered_hdr);

    [
        (
            "https_valid_tls",
            if https_ok { "observed" } else { "not_observed" },
        ),
        (
            "hsts_header",
            if https_ok && hsts_ok {
                "observed"
            } else {
                "not_observed"
            },
        ),
        (
            "security_headers",
            if nosniff && clickjack_ok {
                "observed"
            } else {
                "not_observed"
            },
        ),
        (
            "server_banner_obscured",
            if banner_leaked {
                "not_observed"
            } else {
                "observed"
            },
        ),
    ]
}

fn all_unassessable_checks() -> Map<String, Value> {
    let mut map = Map::new();
    for &k in W1_CHECKS {
        map.insert(k.to_string(), json!("unassessable"));
    }
    map
}

fn utc_now_iso() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn unassessable_result_with_observed_at(
    domain: &str,
    reason: &str,
    observed_at: Option<&str>,
) -> Value {
    let mut obj = Map::new();
    obj.insert("domain".into(), json!(domain));
    obj.insert("outcome".into(), json!("unassessable"));
    if let Some(ts) = observed_at {
        obj.insert("observed_at".into(), json!(ts));
    }
    obj.insert("pages".into(), json!([]));
    obj.insert("checks".into(), Value::Object(all_unassessable_checks()));
    obj.insert("reason".into(), json!(reason));
    Value::Object(obj)
}

fn unassessable_result(domain: &str, reason: &str) -> Value {
    let now = utc_now_iso();
    unassessable_result_with_observed_at(domain, reason, Some(&now))
}

struct EvalState {
    checks: Map<String, Value>,
    any_email: bool,
    gov_email: bool,
    table_count: usize,
    semantic_table_count: usize,
    rti_exempt: bool,
    contact_found: bool,
    contact_url: Option<String>,
    rti_found: bool,
    rti_url: Option<String>,
    policy_url: Option<String>,
}

impl EvalState {
    fn from_homepage(
        domain: &str,
        home_url: &str,
        home: &ParsedPage,
        home_headers: &HashMap<String, String>,
    ) -> Self {
        let rti_exempt = is_rti_sec24_exempt(domain);
        let (contact_found, contact_url) = home.contact_link(home_url, domain);
        let (rti_found, rti_url) = home.rti_page_link(home_url, domain);

        let (_, policy_url) = home.first_local_link(home_url, domain, &[&WEBSITE_POLICIES_RE]);
        let (home_email, home_addr, home_phone) = home.contact_fields();
        let (home_any_email, home_gov_email) = home.email_classification();
        let home_wim = WIM_RE.is_match(&home.body) || home.has_matching_link(&WIM_RE);
        let home_pio_faa = PIO_FAA_RE.is_match(&home.body) || home.has_matching_link(&PIO_FAA_RE);
        let home_updated = has_update_date(&home.body);
        let home_under_construction = UNDER_CONSTRUCTION_RE.is_match(&home.body);
        let home_privacy =
            PRIVACY_POLICY_RE.is_match(&home.body) || home.has_matching_link(&PRIVACY_POLICY_RE);
        let home_charter = home.has_matching_link(&CITIZEN_CHARTER_RE);
        let home_grievance = home.has_matching_link(&GRIEVANCE_RE);
        let home_acts = home.has_matching_link(&ACTS_TENDERS_RE);

        let title_descriptive = home.title_text.chars().count() >= 4
            && !GENERIC_TITLES.contains(&home.title_text.to_ascii_lowercase().as_str())
            && home.has_meta_desc_or_keywords;

        let img_state = if home.img_count == 0 {
            "not_applicable"
        } else if home.imgs_with_alt == home.img_count {
            "observed"
        } else {
            "not_observed"
        };

        let table_count = home.table_count;
        let semantic_table_count = home.semantic_table_count;
        let content_type = home_headers
            .get("content-type")
            .map(String::as_str)
            .unwrap_or("");

        let canonical_host_ok = Url::parse(home_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .is_some_and(|h| is_valid_gov_domain(&h));

        let mut checks = Map::new();
        let mut put = |k: &str, v: &str| {
            checks.insert(k.to_string(), json!(v));
        };
        let obs = |b: bool| if b { "observed" } else { "not_observed" };

        // 7 legacy checks
        put("contact_link", obs(contact_found));
        put("email", obs(home_email));
        put("postal_address", obs(home_addr));
        put("telephone", obs(home_phone));
        put("about_link", obs(home.has_matching_link(&ABOUT_RE)));
        put("updated_date", obs(home_updated));
        put("help_link", obs(home.has_matching_link(&HELP_RE)));

        // 28 GIGW 3.0 automated checks
        put("emblem_or_logo", obs(home.has_emblem_or_logo_img));
        put(
            "ownership_statement",
            obs(OWNERSHIP_RE.is_match(&home.body)),
        );
        put("download_metadata", home.download_metadata_state());
        put(
            "feedback_link",
            obs(home.has_feedback_form || home.has_matching_link(&FEEDBACK_RE)),
        );
        put(
            "national_portal_link",
            obs(home.links_to_host(&["india.gov.in"])),
        );
        put(
            "responsive_viewport",
            obs(home.has_viewport_meta && home.has_stylesheet),
        );
        put("page_title_meta", obs(title_descriptive));
        put(
            "data_table_headers",
            if table_count == 0 {
                "not_applicable"
            } else {
                obs(semantic_table_count == table_count)
            },
        );
        put("gov_domain_canonical", obs(canonical_host_ok));
        put("social_media_links", obs(home.links_to_host(SOCIAL_HOSTS)));
        put("wim_disclosure", obs(home_wim));
        put(
            "website_policies_link",
            obs(home.has_matching_link(&WEBSITE_POLICIES_RE)),
        );
        put("privacy_policy_link", obs(home_privacy));
        put(
            "terms_copyright_link",
            obs(home.has_matching_link(&TERMS_COPYRIGHT_RE)),
        );
        put(
            "external_link_notice",
            home.external_link_notice_state(domain),
        );
        put("no_under_construction", obs(!home_under_construction));
        put(
            "bilingual_unicode",
            obs(home.has_bilingual_unicode(content_type)),
        );
        put("img_alt_text", img_state);
        put(
            "semantic_landmarks",
            obs(home.has_landmark && home.has_heading),
        );
        put("skip_to_main", obs(home.has_skip_to_main()));
        put(
            "search_or_sitemap",
            obs(home.has_search_control
                || home.has_matching_link(&SITEMAP_RE)
                || home.has_matching_link(&SEARCH_LINK_RE)),
        );
        put("html_lang_attr", obs(BCP47_RE.is_match(&home.html_lang)));
        put("form_input_labels", home.form_labels_state());
        put("unique_dom_ids", obs(!home.duplicate_ids));
        for (k, v) in header_security_checks(home_headers, home_url) {
            put(k, v);
        }

        // 11 RTI Act 2005 & GoI statutory checks
        put(
            "rti_link",
            if rti_found {
                "observed"
            } else if rti_exempt {
                "not_applicable"
            } else {
                "not_observed"
            },
        );
        put(
            "pio_faa_disclosure",
            if home_pio_faa {
                "observed"
            } else if rti_exempt {
                "not_applicable"
            } else {
                "not_observed"
            },
        );
        put("citizen_charter_link", obs(home_charter));
        put("grievance_link", obs(home_grievance));
        put("acts_tenders_link", obs(home_acts));
        put(
            "gov_email_domain",
            if home_gov_email {
                "observed"
            } else if home_any_email {
                "not_observed"
            } else {
                "not_applicable"
            },
        );
        put(
            "accessibility_link",
            obs(home.has_matching_link(&ACCESSIBILITY_RE)),
        );
        let non_union = is_non_union_domain(domain);
        put(
            "hindi_english_bilingual",
            if non_union {
                "not_applicable"
            } else {
                obs(home.has_hindi_english_bilingual(content_type))
            },
        );
        put("stqc_cqw_badge", obs(home.has_stqc_cqw_badge()));
        put("no_legacy_plugins", obs(!home.has_legacy_plugin));
        put("open_data_link", obs(home.has_open_data_link()));

        Self {
            checks,
            any_email: home_any_email,
            gov_email: home_gov_email,
            table_count,
            semantic_table_count,
            rti_exempt,
            contact_found,
            contact_url,
            rti_found,
            rti_url,
            policy_url,
        }
    }

    fn merge_contact(&mut self, sub: &ParsedPage) {
        // The matrix limits contact indicators to the homepage or the linked
        // contact / directory page. An RTI-only page can list a different officer.
        let (sub_email, sub_addr, sub_phone) = sub.contact_fields();
        if sub_email {
            self.checks.insert("email".into(), json!("observed"));
        }
        if sub_addr {
            self.checks
                .insert("postal_address".into(), json!("observed"));
        }
        if sub_phone {
            self.checks.insert("telephone".into(), json!("observed"));
        }
        let (s_any, s_gov) = sub.email_classification();
        self.any_email = self.any_email || s_any;
        self.gov_email = self.gov_email || s_gov;
    }

    fn merge_subpage(&mut self, sub: &ParsedPage, url: &str) {
        let page_key = canonical_page_key(url);
        let matches_page = |candidate: &Option<String>| {
            candidate
                .as_deref()
                .is_some_and(|u| canonical_page_key(u) == page_key)
        };
        if matches_page(&self.contact_url) {
            self.merge_contact(sub);
        }
        // A single page can serve more than one navigation link.
        if matches_page(&self.policy_url)
            && (PRIVACY_POLICY_RE.is_match(&sub.body) || sub.has_matching_link(&PRIVACY_POLICY_RE))
        {
            self.checks
                .insert("privacy_policy_link".into(), json!("observed"));
        }
        // Only checks defined over sampled pages can change here. Homepage
        // checks (update date, legacy plugins, open data) stay as observed.
        if WIM_RE.is_match(&sub.body) || sub.has_matching_link(&WIM_RE) {
            self.checks
                .insert("wim_disclosure".into(), json!("observed"));
        }
        if PIO_FAA_RE.is_match(&sub.body) || sub.has_matching_link(&PIO_FAA_RE) {
            self.checks
                .insert("pio_faa_disclosure".into(), json!("observed"));
        }
        if sub.has_matching_link(&CITIZEN_CHARTER_RE) {
            self.checks
                .insert("citizen_charter_link".into(), json!("observed"));
        }
        if sub.has_matching_link(&GRIEVANCE_RE) {
            self.checks
                .insert("grievance_link".into(), json!("observed"));
        }
        if sub.has_matching_link(&ACTS_TENDERS_RE) {
            self.checks
                .insert("acts_tenders_link".into(), json!("observed"));
        }
        if UNDER_CONSTRUCTION_RE.is_match(&sub.body) {
            self.checks
                .insert("no_under_construction".into(), json!("not_observed"));
        }
        self.table_count += sub.table_count;
        self.semantic_table_count += sub.semantic_table_count;
        if self.table_count > 0 {
            self.checks.insert(
                "data_table_headers".into(),
                json!(if self.semantic_table_count == self.table_count {
                    "observed"
                } else {
                    "not_observed"
                }),
            );
        }
    }

    fn reconcile(&mut self, contact_failed: bool, rti_failed: bool) -> Option<&'static str> {
        let gov_email_state = if self.gov_email {
            "observed"
        } else if self.any_email {
            "not_observed"
        } else {
            "not_applicable"
        };
        self.checks
            .insert("gov_email_domain".into(), json!(gov_email_state));

        if contact_failed {
            for &key in CONTACT_FIELDS {
                if self.checks.get(key).and_then(Value::as_str) != Some("observed") {
                    self.checks.insert(key.to_string(), json!("unassessable"));
                }
            }
            if self.checks.get("wim_disclosure").and_then(Value::as_str) != Some("observed") {
                self.checks
                    .insert("wim_disclosure".into(), json!("unassessable"));
            }
            if rti_failed
                && !self.rti_exempt
                && self
                    .checks
                    .get("pio_faa_disclosure")
                    .and_then(Value::as_str)
                    != Some("observed")
            {
                self.checks
                    .insert("pio_faa_disclosure".into(), json!("unassessable"));
            }
            return Some("contact_unavailable");
        }
        if rti_failed {
            if !self.rti_exempt
                && self
                    .checks
                    .get("pio_faa_disclosure")
                    .and_then(Value::as_str)
                    != Some("observed")
            {
                self.checks
                    .insert("pio_faa_disclosure".into(), json!("unassessable"));
            }
            if self.checks.get("wim_disclosure").and_then(Value::as_str) != Some("observed") {
                self.checks
                    .insert("wim_disclosure".into(), json!("unassessable"));
            }
            return Some("rti_unavailable");
        }
        None
    }
}

pub type HtmlPageInput = (String, String, Vec<(String, String)>);
type SubpageEntry<'a> = (&'a str, &'a [(String, String)]);

/// Offline / deterministic W1 evaluator over pre-fetched `(url, html, headers)` page tuples.
///
/// Used for reproducible verification suites, unit tests, and cached snapshot analysis.
/// Omits non-deterministic wall-clock `observed_at` unless injected via
/// [`observe_html_pages_with_observed_at`].
pub fn observe_html_pages(domain: &str, pages: &[HtmlPageInput]) -> Value {
    observe_html_pages_with_observed_at(domain, pages, None)
}

/// Offline / deterministic W1 evaluator allowing callers to supply an explicit `observed_at`
/// ISO-8601 UTC timestamp (or `None` to omit `observed_at` for deterministic snapshot comparison).
pub fn observe_html_pages_with_observed_at(
    domain: &str,
    pages: &[HtmlPageInput],
    observed_at: Option<&str>,
) -> Value {
    let norm_domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if !is_valid_gov_domain(&norm_domain) {
        return unassessable_result_with_observed_at("", "invalid_domain", observed_at);
    }
    let Some((raw_home_url, home_html, home_hdr_vec)) = pages.first() else {
        return unassessable_result_with_observed_at(&norm_domain, "fetch_failed", observed_at);
    };

    let base = format!("https://{norm_domain}/");
    let home_url = match page_url(&base, raw_home_url, &norm_domain) {
        Ok(u) => u,
        Err(reason) => {
            return unassessable_result_with_observed_at(&norm_domain, reason, observed_at)
        }
    };
    let home_headers = headers_to_map(home_hdr_vec);
    if has_unsupported_content_encoding(&home_headers)
        || has_unsupported_content_type(&home_headers)
    {
        return unassessable_result_with_observed_at(&norm_domain, "unsupported_page", observed_at);
    }

    let home = match ParsedPage::parse(home_html) {
        Ok(p) => p,
        Err(reason) => {
            return unassessable_result_with_observed_at(&norm_domain, reason, observed_at)
        }
    };

    let mut state = EvalState::from_homepage(&norm_domain, &home_url, &home, &home_headers);
    let mut evidence_pages = Vec::new();
    if let Err(reason) = record_evidence(&mut evidence_pages, &home_url, &norm_domain) {
        return unassessable_result_with_observed_at(&norm_domain, reason, observed_at);
    }

    // Index supplied subpages by normalized URL and canonical bare-host key.
    let mut subpages_by_url: HashMap<String, SubpageEntry<'_>> = HashMap::new();
    let mut subpages_by_canon: HashMap<String, SubpageEntry<'_>> = HashMap::new();
    for (u, html, hdrs) in &pages[1..] {
        if let Ok(norm_u) = page_url(&base, u, &norm_domain) {
            let entry = (html.as_str(), hdrs.as_slice());
            subpages_by_canon
                .entry(canonical_page_key(&norm_u))
                .or_insert(entry);
            subpages_by_url.insert(norm_u, entry);
        }
    }

    let home_key = canonical_page_key(&home_url);
    let contact_key = state.contact_url.as_deref().map(canonical_page_key);

    let mut contact_failed = false;
    let mut rti_failed = false;

    // Page 2: Contact / Directory subpage
    if state.contact_found {
        match state.contact_url.clone() {
            None => contact_failed = true,
            Some(cu) if canonical_page_key(&cu) != home_key => {
                let cu_key = canonical_page_key(&cu);
                if let Some((html, hdrs)) = subpages_by_url
                    .get(&cu)
                    .or_else(|| subpages_by_canon.get(&cu_key))
                {
                    let hmap = headers_to_map(hdrs);
                    if has_unsupported_content_encoding(&hmap)
                        || has_unsupported_content_type(&hmap)
                    {
                        contact_failed = true;
                    } else if let Ok(sub) = ParsedPage::parse(html) {
                        if record_evidence(&mut evidence_pages, &cu, &norm_domain).is_ok() {
                            state.merge_subpage(&sub, &cu);
                        } else {
                            contact_failed = true;
                        }
                    } else {
                        contact_failed = true;
                    }
                } else {
                    contact_failed = true;
                }
            }
            Some(_) => {}
        }
    }

    // Page 3: RTI / Proactive Disclosure subpage
    if state.rti_found {
        match state.rti_url.clone() {
            None => rti_failed = true,
            Some(ru)
                if contact_key.as_deref() == Some(canonical_page_key(&ru).as_str())
                    && contact_failed =>
            {
                rti_failed = true;
            }
            Some(ru)
                if canonical_page_key(&ru) != home_key
                    && contact_key.as_deref() != Some(canonical_page_key(&ru).as_str()) =>
            {
                let ru_key = canonical_page_key(&ru);
                if let Some((html, hdrs)) = subpages_by_url
                    .get(&ru)
                    .or_else(|| subpages_by_canon.get(&ru_key))
                {
                    let hmap = headers_to_map(hdrs);
                    if has_unsupported_content_encoding(&hmap)
                        || has_unsupported_content_type(&hmap)
                    {
                        rti_failed = true;
                    } else if let Ok(sub) = ParsedPage::parse(html) {
                        if record_evidence(&mut evidence_pages, &ru, &norm_domain).is_ok() {
                            state.merge_subpage(&sub, &ru);
                        } else {
                            rti_failed = true;
                        }
                    } else {
                        rti_failed = true;
                    }
                } else {
                    rti_failed = true;
                }
            }
            Some(_) => {}
        }
    }

    let reason = state.reconcile(contact_failed, rti_failed);
    let mut obj = Map::new();
    obj.insert("domain".into(), json!(norm_domain));
    obj.insert("outcome".into(), json!("observed"));
    if let Some(ts) = observed_at {
        obj.insert("observed_at".into(), json!(ts));
    }
    obj.insert("pages".into(), json!(evidence_pages));
    obj.insert("checks".into(), Value::Object(state.checks));
    obj.insert("reason".into(), json!(reason));
    Value::Object(obj)
}

struct PinnedDnsResolver {
    addresses: Arc<RwLock<HashMap<String, Vec<SocketAddr>>>>,
}

impl Resolve for PinnedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        let addrs_opt = self
            .addresses
            .read()
            .ok()
            .and_then(|map| map.get(&host).cloned());
        Box::pin(async move {
            match addrs_opt {
                Some(addrs) if !addrs.is_empty() => {
                    let iter: Addrs = Box::new(addrs.into_iter());
                    Ok(iter)
                }
                _ => Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("unpinned host '{host}' rejected by SSRF resolver"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>),
            }
        })
    }
}

struct LiveReader {
    domain: String,
    addresses: Arc<RwLock<HashMap<String, Vec<SocketAddr>>>>,
    client: Option<reqwest::Client>,
    rules: HashMap<String, (RobotsRules, bool)>,
    last_request: HashMap<String, Instant>,
    page_headers: HashMap<String, HashMap<String, String>>,
}

impl LiveReader {
    fn new(domain: String) -> Self {
        Self {
            domain,
            addresses: Arc::new(RwLock::new(HashMap::new())),
            client: None,
            rules: HashMap::new(),
            last_request: HashMap::new(),
            page_headers: HashMap::new(),
        }
    }

    fn get_or_init_client(&mut self) -> Result<&reqwest::Client, &'static str> {
        if self.client.is_none() {
            let resolver = Arc::new(PinnedDnsResolver {
                addresses: Arc::clone(&self.addresses),
            });
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(3))
                .user_agent(USER_AGENT)
                .dns_resolver(resolver)
                .build()
                .map_err(|_| "fetch_failed")?;
            self.client = Some(client);
        }
        self.client.as_ref().ok_or("fetch_failed")
    }

    async fn request(
        &mut self,
        url: &str,
        limit: usize,
    ) -> Result<(u16, HashMap<String, String>, Vec<u8>), &'static str> {
        let parsed = Url::parse(url).map_err(|_| "fetch_failed")?;
        let host = parsed
            .host_str()
            .ok_or("fetch_failed")?
            .trim_end_matches('.')
            .to_ascii_lowercase();

        let already_pinned = self
            .addresses
            .read()
            .map_err(|_| "fetch_failed")?
            .contains_key(&host);
        if !already_pinned {
            let (_, _, addrs) = tokio::time::timeout(
                Duration::from_secs(3),
                resolve_and_validate_url(url, true, false),
            )
            .await
            .map_err(|_| "fetch_failed")?
            .map_err(|_| "fetch_failed")?;
            if addrs.is_empty() {
                return Err("fetch_failed");
            }
            // Keep IPv4 first (already sorted by resolve_and_validate_url).
            self.addresses
                .write()
                .map_err(|_| "fetch_failed")?
                .insert(host.clone(), addrs);
        }

        let client = self.get_or_init_client()?.clone();

        self.last_request.insert(host.clone(), Instant::now());
        let mut resp = client
            .get(url)
            .header(ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|_| "fetch_failed")?;

        let status = resp.status().as_u16();
        let mut hdr_map: HashMap<String, String> = HashMap::new();
        for (k, v) in resp.headers() {
            if let Ok(vs) = v.to_str() {
                let key = k.as_str().to_ascii_lowercase();
                if key == "location" {
                    hdr_map.entry(key).or_insert_with(|| vs.to_string());
                } else {
                    hdr_map
                        .entry(key)
                        .and_modify(|existing| {
                            if !existing.is_empty() && !vs.is_empty() {
                                existing.push_str(", ");
                                existing.push_str(vs);
                            } else if existing.is_empty() {
                                *existing = vs.to_string();
                            }
                        })
                        .or_insert_with(|| vs.to_string());
                }
            }
        }
        if status != 200 {
            return Ok((status, hdr_map, Vec::new()));
        }

        for raw_ce_val in resp.headers().get_all(CONTENT_ENCODING) {
            let Ok(raw_ce) = raw_ce_val.to_str() else {
                return Err("unsupported_page");
            };
            let ce_tokens: Vec<String> = raw_ce
                .split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect();
            if !ce_tokens.is_empty() && ce_tokens.iter().any(|t| t != "identity") {
                return Err("unsupported_page");
            }
        }
        if has_unsupported_content_encoding(&hdr_map) {
            return Err("unsupported_page");
        }

        let mut raw = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| "fetch_failed")? {
            if raw.len().saturating_add(chunk.len()) > limit {
                return Err("unsupported_page");
            }
            raw.extend_from_slice(&chunk);
        }
        Ok((200, hdr_map, raw))
    }

    async fn permission(&mut self, url: &str) -> Result<(), &'static str> {
        let parsed = Url::parse(url).map_err(|_| "robots_restricted")?;
        let host = parsed
            .host_str()
            .ok_or("robots_restricted")?
            .trim_end_matches('.')
            .to_ascii_lowercase();

        if !self.rules.contains_key(&host) {
            let robots_url = format!("https://{host}/robots.txt");
            let (mut status, mut headers, mut raw_body) =
                self.request(&robots_url, MAX_PAGE_BYTES).await?;
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some(loc) = headers.get(LOCATION.as_str()).cloned() {
                    let target = page_url(&robots_url, &loc, &self.domain)
                        .map_err(|_| "robots_restricted")?;
                    let target_path = Url::parse(&target)
                        .map(|u| u.path().to_string())
                        .unwrap_or_default();
                    if target_path != "/robots.txt" {
                        return Err("robots_restricted");
                    }
                    let (st2, h2, b2) = self.request(&target, MAX_PAGE_BYTES).await?;
                    status = st2;
                    headers = h2;
                    raw_body = b2;
                }
            }
            if !matches!(status, 200 | 404 | 410) {
                return Err("robots_restricted");
            }
            let body = if status == 200 {
                decode_robots_txt_body(&raw_body, &headers)?
            } else {
                String::new()
            };
            let parsed_rules = if status == 200 {
                RobotsRules::parse(&body)
            } else {
                RobotsRules::default()
            };
            let has_vt = status == 200 && robots_has_visit_time(&body, AGENT);
            self.rules.insert(host.clone(), (parsed_rules, has_vt));
        }

        let (rules, has_vt) = self.rules.get(&host).ok_or("robots_restricted")?;
        if !rules.can_fetch(url, AGENT) || *has_vt {
            return Err("robots_restricted");
        }
        let mut delay = rules.crawl_delay(AGENT).unwrap_or(0.0).max(0.15);
        if let Some((reqs, secs)) = rules.request_rate(AGENT) {
            if reqs > 0 {
                delay = delay.max(secs as f64 / reqs as f64);
            }
        }
        if delay > 3.0 {
            return Err("robots_restricted");
        }
        if let Some(&last) = self.last_request.get(&host) {
            let target = last + Duration::from_secs_f64(delay);
            let now = Instant::now();
            if target > now {
                tokio::time::sleep(target.duration_since(now)).await;
            }
        }
        Ok(())
    }

    async fn fetch_page(
        &mut self,
        initial_url: &str,
    ) -> Result<(String, ParsedPage), &'static str> {
        let mut current = initial_url.to_string();
        for _ in 0..3 {
            self.permission(&current).await?;
            let (status, headers, raw_body) = self.request(&current, MAX_PAGE_BYTES).await?;
            let ct_ok = headers
                .get(CONTENT_TYPE.as_str())
                .map(|s| extract_content_type_medias(s))
                .is_some_and(|medias| {
                    !medias.is_empty()
                        && medias
                            .iter()
                            .all(|m| matches!(m.as_str(), "text/html" | "application/xhtml+xml"))
                });
            if status == 200 && ct_ok {
                if raw_body.starts_with(&[0x1f, 0x8b]) {
                    return Err("unsupported_page");
                }
                let body = String::from_utf8_lossy(&raw_body).into_owned();
                self.page_headers.insert(current.clone(), headers);
                let parsed = tokio::task::spawn_blocking(move || ParsedPage::parse(&body))
                    .await
                    .map_err(|_| "unsupported_page")??;
                return Ok((current, parsed));
            }
            if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                return Err(if status == 200 {
                    "unsupported_page"
                } else {
                    "fetch_failed"
                });
            }
            let Some(loc) = headers.get(LOCATION.as_str()) else {
                return Err("fetch_failed");
            };
            current = page_url(&current, loc, &self.domain)?;
        }
        Err("fetch_failed")
    }
}

fn decode_robots_txt_body(
    raw: &[u8],
    headers: &HashMap<String, String>,
) -> Result<String, &'static str> {
    if raw.starts_with(&[0x1f, 0x8b]) || raw.contains(&0u8) {
        return Err("robots_restricted");
    }
    let body = std::str::from_utf8(raw).map_err(|_| "robots_restricted")?;
    let ct = headers
        .get(CONTENT_TYPE.as_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let body_no_bom = body.trim_start_matches('\u{feff}');
    if ct.contains("html") || body_no_bom.trim_start().starts_with('<') {
        return Err("robots_restricted");
    }
    Ok(body.to_string())
}

fn sanitize_live_timeout(timeout_secs: f64) -> Duration {
    let clamped = if timeout_secs.is_finite() {
        timeout_secs.clamp(0.2, 3600.0)
    } else {
        SITE_TIMEOUT_SECONDS
    };
    Duration::from_secs_f64(clamped)
}

async fn observe_live(
    domain: &str,
    start_url: &str,
    timeout_secs: f64,
) -> Result<Value, &'static str> {
    let timeout_dur = sanitize_live_timeout(timeout_secs);
    let deadline = Instant::now()
        .checked_add(timeout_dur)
        .ok_or("fetch_failed")?;
    let mut reader = LiveReader::new(domain.to_string());

    let home_budget = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(100));
    let (home_url, home) = tokio::time::timeout(home_budget, reader.fetch_page(start_url))
        .await
        .map_err(|_| "fetch_failed")??;

    let home_headers = reader
        .page_headers
        .get(&home_url)
        .cloned()
        .unwrap_or_default();
    let mut state = EvalState::from_homepage(domain, &home_url, &home, &home_headers);
    let mut evidence_pages = Vec::new();
    record_live_homepage_evidence(&mut evidence_pages, &home_url, domain)?;

    let home_key = canonical_page_key(&home_url);
    let contact_key = state.contact_url.as_deref().map(canonical_page_key);

    let needs_rti_fetch = state.rti_found
        && state.rti_url.as_deref().is_some_and(|ru| {
            let rk = canonical_page_key(ru);
            rk != home_key && contact_key.as_deref() != Some(rk.as_str())
        });

    let mut contact_failed = false;
    let mut rti_failed = false;

    // Page 2: Contact / Directory subpage
    if state.contact_found {
        match state.contact_url.clone() {
            None => contact_failed = true,
            Some(cu) if canonical_page_key(&cu) != home_key => {
                let rem = deadline.saturating_duration_since(Instant::now());
                let budget = if needs_rti_fetch {
                    rem.min(Duration::from_secs_f64(SUBPAGE_BUDGET_SECONDS))
                } else {
                    rem
                };
                if budget <= Duration::from_millis(50) {
                    contact_failed = true;
                } else {
                    match tokio::time::timeout(budget, reader.fetch_page(&cu)).await {
                        Ok(Ok((resolved_contact, contact_page))) => {
                            if record_evidence(&mut evidence_pages, &resolved_contact, domain)
                                .is_ok()
                            {
                                state.merge_subpage(&contact_page, &cu);
                            } else {
                                contact_failed = true;
                            }
                        }
                        _ => contact_failed = true,
                    }
                }
            }
            Some(_) => {}
        }
    }

    // Page 3: RTI / Proactive Disclosure subpage
    if state.rti_found {
        match state.rti_url.clone() {
            None => rti_failed = true,
            Some(ru)
                if contact_key.as_deref() == Some(canonical_page_key(&ru).as_str())
                    && contact_failed =>
            {
                rti_failed = true;
            }
            Some(ru)
                if canonical_page_key(&ru) != home_key
                    && contact_key.as_deref() != Some(canonical_page_key(&ru).as_str()) =>
            {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem <= Duration::from_millis(50) {
                    rti_failed = true;
                } else {
                    match tokio::time::timeout(rem, reader.fetch_page(&ru)).await {
                        Ok(Ok((resolved_rti, rti_page))) => {
                            if record_evidence(&mut evidence_pages, &resolved_rti, domain).is_ok() {
                                state.merge_subpage(&rti_page, &ru);
                            } else {
                                rti_failed = true;
                            }
                        }
                        _ => rti_failed = true,
                    }
                }
            }
            Some(_) => {}
        }
    }

    let reason = state.reconcile(contact_failed, rti_failed);
    Ok(json!({
        "domain": domain,
        "outcome": "observed",
        "observed_at": utc_now_iso(),
        "pages": evidence_pages,
        "checks": Value::Object(state.checks),
        "reason": reason,
    }))
}

// Match the verifier's named CSV columns, including case variants.
fn website_assignment(spec: &Value) -> Option<(String, Option<&Value>)> {
    let fields = spec.as_object()?;
    let mut domains = fields.iter().filter(|(key, _)| website_domain_header(key));
    let domain = normalize_website_domain(domains.next()?.1.as_str()?);
    if domains.next().is_some() || !is_valid_gov_domain(&domain) {
        return None;
    }
    let mut urls = fields
        .iter()
        .filter(|(key, _)| key.trim().eq_ignore_ascii_case("url"));
    let url = urls.next().map(|(_, v)| v);
    urls.next().is_none().then_some((domain, url))
}

/// Observe one inventory `.gov.in` / `.nic.in` domain over SSRF-safe pinned HTTPS with
/// strict robots.txt, content-encoding, timeout, and zero-PII enforcement.
pub async fn observe_site(spec: &Value) -> Value {
    let Some((domain, url)) = website_assignment(spec) else {
        return unassessable_result("", "invalid_domain");
    };

    let base = format!("https://{domain}/");
    let assigned_url = match url {
        None | Some(Value::Null) => base.clone(),
        Some(Value::String(s))
            if s.trim()
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://")) =>
        {
            s.trim().to_string()
        }
        Some(_) => return unassessable_result(&domain, "unsupported_page"),
    };

    let start_url = match page_url(&base, &assigned_url, &domain) {
        Ok(u) => u,
        Err(reason) => return unassessable_result(&domain, reason),
    };

    let ceiling = Duration::from_secs_f64(SITE_TIMEOUT_SECONDS + 2.0);
    match tokio::time::timeout(
        ceiling,
        observe_live(&domain, &start_url, SITE_TIMEOUT_SECONDS),
    )
    .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(reason)) => unassessable_result(&domain, reason),
        Err(_) => unassessable_result(&domain, "fetch_failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gigw_matrix::validate_website_report;

    fn utf8_hdrs() -> Vec<(String, String)> {
        vec![
            (
                "content-type".to_string(),
                "text/html; charset=utf-8".to_string(),
            ),
            (
                "strict-transport-security".to_string(),
                "max-age=31536000; includeSubDomains".to_string(),
            ),
            ("x-content-type-options".to_string(), "nosniff".to_string()),
            ("x-frame-options".to_string(), "DENY".to_string()),
        ]
    }

    fn observe_fixture(home: &str, subpages: &[(&str, &str)]) -> Value {
        let mut pages = vec![(
            "https://dept.gov.in/".into(),
            format!("<title>Department of Public Works</title><main>Official information and public services for citizens. {home}</main>"),
            utf8_hdrs(),
        )];
        for (path, content) in subpages {
            pages.push((format!("https://dept.gov.in{path}"),format!("<main>Department of Public Works public information and services. {content}</main>"),utf8_hdrs()));
        }
        let report = observe_html_pages("dept.gov.in", &pages);
        assert_eq!(report["outcome"], "observed");
        validate_website_report(&report).unwrap();
        report
    }

    #[test]
    fn website_assignment_resolves_host_and_url_headers_without_network_access() {
        let spec = json!({"Hostname":"ALPHA.GOV.IN.", "URL":"https://alpha.gov.in/en"});
        let (domain, url) = website_assignment(&spec).unwrap();
        assert_eq!(domain, "alpha.gov.in");
        assert_eq!(url, Some(&spec["URL"]));
        assert!(website_assignment(&json!({"domain":"a.gov.in","host":"b.gov.in"})).is_none());
    }

    #[test]
    fn assigned_landing_paths_remain_visible_and_verify_as_homepages() {
        let html =
            "<main>Official Department of Public Works information and public services.</main>";
        for path in [
            "/en",
            "/english",
            "/index.php",
            "/en/home",
            "/Index.aspx",
            "/en-in/",
            "/ta",
            "/English/index.html",
        ] {
            let url = format!("https://dept.gov.in{path}");
            let report =
                observe_html_pages("dept.gov.in", &[(url.clone(), html.into(), utf8_hdrs())]);
            assert_eq!(report["outcome"], "observed");
            assert_eq!(report["pages"], json!([url]));
            assert_eq!(validate_website_report(&report), Ok(()), "{path}");
        }
    }

    #[test]
    fn evidence_dedup_preserves_distinct_case_sensitive_sample_results() {
        let report = observe_fixture(
            "<a href='/Contact'>Contact</a> <a href='/contact/'>RTI</a>",
            &[
                ("/Contact", "Office telephone: +91 11 23061234"),
                ("/contact/", "First appellate authority contact details."),
            ],
        );
        assert_eq!(
            report["pages"],
            json!(["https://dept.gov.in/", "https://dept.gov.in/Contact"])
        );
        assert_eq!(report["checks"]["telephone"], "observed");
        assert_eq!(report["checks"]["pio_faa_disclosure"], "observed");
    }

    #[test]
    fn contact_page_alone_cannot_supply_the_landing_observation() {
        let input=("https://dept.gov.in/contact/".into(),
            "<main>Public department contact directory with citizen services and useful information.</main>".into(), utf8_hdrs());
        let report = observe_html_pages("dept.gov.in", &[input]);
        assert_eq!(report["outcome"], "unassessable");
        assert_eq!(report["reason"], "unsupported_page");
        validate_website_report(&report).unwrap();
    }

    #[test]
    fn homepage_checks_are_not_supplied_by_contact_page() {
        let report = observe_fixture(
            "<a href='/contact'>Contact us</a>",
            &[(
                "/contact",
                "Last reviewed on 05/05/2024 <a href='/data.csv'>Statistics</a> <applet></applet>
            <a href='/privacy-policy'>Privacy policy</a> <p>Office telephone: +91 11 23061234</p>",
            )],
        );
        let checks = &report["checks"];
        assert_eq!(checks["telephone"], "observed");
        assert_eq!(checks["updated_date"], "not_observed");
        assert_eq!(checks["open_data_link"], "not_observed");
        assert_eq!(checks["no_legacy_plugins"], "observed");
        assert_eq!(checks["privacy_policy_link"], "not_observed");
    }

    #[test]
    fn rti_directory_does_not_replace_general_contact_details() {
        let report=observe_fixture("<a href='/rti'>Right to information</a>", &[("/rti",
            "First Appellate Authority. Telephone: +91 11 23061234. Email: public[at]dept[dot]gov[dot]in")]);
        let checks = &report["checks"];
        assert_eq!(checks["pio_faa_disclosure"], "observed");
        assert_eq!(checks["telephone"], "not_observed");
        assert_eq!(checks["email"], "not_observed");
        assert_eq!(checks["gov_email_domain"], "not_applicable");
    }

    #[test]
    fn national_portal_check_uses_destination_host() {
        for target in [
            "/news",
            "https://india.gov.in.example.org/",
            "https://example.org/india.gov.in",
        ] {
            let report = observe_fixture(
                &format!("<a href='{target}'>National Portal of India</a>"),
                &[],
            );
            assert_eq!(
                report["checks"]["national_portal_link"], "not_observed",
                "{target}"
            );
        }
        for target in [
            "//www.india.gov.in/en",
            "HTTPS://INDIA.GOV.IN/",
            "https://services.india.gov.in",
        ] {
            let report = observe_fixture(&format!("<a href='{target}'>Services</a>"), &[]);
            assert_eq!(
                report["checks"]["national_portal_link"], "observed",
                "{target}"
            );
        }
    }

    #[test]
    fn shared_contact_and_website_policies_page_can_supply_privacy_details() {
        let report = observe_fixture(
            "<a href='/contact'>Contact us</a> <a href='/contact'>Website policies</a>",
            &[("/contact", "<h2>Privacy policy</h2> Citizen information is collected only to answer enquiries.")],
        );
        assert_eq!(report["checks"]["privacy_policy_link"], "observed");
    }

    #[test]
    fn open_data_distinguishes_the_portal_host_from_labels_and_data_files() {
        for target in ["https://data.gov.in.example.org/", "/data.gov.in"] {
            let report = observe_fixture(&format!("<a href='{target}'>Portal</a>"), &[]);
            assert_eq!(
                report["checks"]["open_data_link"], "not_observed",
                "{target}"
            );
        }
        for target in [
            "//www.data.gov.in/",
            "https://data.gov.in/",
            "/downloads/records.csv",
            "/datasets",
        ] {
            let report = observe_fixture(&format!("<a href='{target}'>Portal</a>"), &[]);
            assert_eq!(report["checks"]["open_data_link"], "observed", "{target}");
        }
    }

    #[test]
    fn last_update_indicator_needs_a_real_calendar_date() {
        for date in [
            "31/02/2026",
            "2023-02-29",
            "13-notamonth-2026",
            "2025/00/13",
            "February 30, 2026",
            "20 June 20261",
        ] {
            let report = observe_fixture(&format!("Last updated on {date}"), &[]);
            assert_eq!(report["checks"]["updated_date"], "not_observed", "{date}");
        }
        for date in [
            "Last Updated: 2024-02-29",
            "Last Updated: 2024-05-15T10:30:00Z",
            "Last Updated: 2024-05-15T10:30:00+05:30",
            "Last Updated: 15th Aug 2024",
            "Last Updated: 1st Jan, 2026",
            "Last Updated: August 22nd, 2025",
            "Last Updated: 3rd March 2025",
            "Last reviewed on 9 Sept 2025",
            "Last updated March 4, 2026",
            "अंतिम अद्यतन दिनांक २९ फ़रवरी २०२४",
            "अन्तिम अपडेट 2025/12/31",
            "Last updated: 01.02.25",
        ] {
            let report = observe_fixture(date, &[]);
            assert_eq!(report["checks"]["updated_date"], "observed", "{date}");
        }
        // Invalid calendar date and mismatched ordinal suffixes must stay rejected.
        for bad in [
            "32/01/2025",
            "15nd Aug 2024",
            "32nd Jan 2025",
            "2024-05-15T99:99:00Z",
        ] {
            let report = observe_fixture(&format!("Last Updated: {bad}"), &[]);
            assert_eq!(report["checks"]["updated_date"], "not_observed", "{bad}");
        }
    }

    #[test]
    fn live_homepage_redirect_evidence_redacts_non_root_path_to_root() {
        let mut pages = Vec::new();
        record_live_homepage_evidence(&mut pages, "https://dept.gov.in/about", "dept.gov.in")
            .expect("redirected / -> /about must redact to root");
        assert_eq!(pages, vec!["https://dept.gov.in/".to_string()]);

        let mut pages_www = Vec::new();
        record_live_homepage_evidence(
            &mut pages_www,
            "https://www.dept.gov.in/welcome-to-dept",
            "dept.gov.in",
        )
        .expect("redirected / -> /welcome-to-dept must redact to root");
        assert_eq!(pages_www, vec!["https://www.dept.gov.in/".to_string()]);

        let mut pages_en = Vec::new();
        record_live_homepage_evidence(&mut pages_en, "https://dept.gov.in/en", "dept.gov.in")
            .expect("assigned /en landing path remains intact");
        assert_eq!(pages_en, vec!["https://dept.gov.in/en".to_string()]);

        // Off-domain redirect must still fail closed.
        let mut pages_bad = Vec::new();
        assert_eq!(
            record_live_homepage_evidence(
                &mut pages_bad,
                "https://other.gov.in/about",
                "dept.gov.in"
            ),
            Err("unsupported_page")
        );
    }

    #[test]
    fn download_metadata_requires_both_format_and_size_on_every_link() {
        // 2 PDF links: 1 complete (PDF + 2.4 MB), 1 missing size -> not_observed
        let html_partial = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Ministry of Water Resources</title></head>
            <body><main>
                <p>Official public information portal of the Ministry of Water Resources for citizen review.</p>
                <a href="/docs/annual-report.pdf">Annual Report (PDF, 2.4 MB)</a>
                <a href="/docs/guidelines.pdf">Scheme Guidelines (PDF)</a>
            </main></body></html>
        "#;
        let res_partial = observe_html_pages(
            "water.gov.in",
            &[(
                "https://water.gov.in/".to_string(),
                html_partial.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_partial["checks"]["download_metadata"], "not_observed");
        assert!(validate_website_report(&res_partial).is_ok());

        // Both links have format AND size -> observed
        let html_full = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Ministry of Water Resources</title></head>
            <body><main>
                <p>Official public information portal of the Ministry of Water Resources for citizen review.</p>
                <a href="/docs/annual-report.pdf">Annual Report (PDF, 2.4 MB)</a>
                <a href="/docs/guidelines.pdf">Scheme Guidelines (PDF, 450 KB)</a>
            </main></body></html>
        "#;
        let res_full = observe_html_pages(
            "water.gov.in",
            &[(
                "https://water.gov.in/".to_string(),
                html_full.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_full["checks"]["download_metadata"], "observed");
        assert!(validate_website_report(&res_full).is_ok());
    }

    #[test]
    fn hindi_english_bilingual_never_treats_marathi_devanagari_as_hindi() {
        // State portal (maharashtra.gov.in in NON_UNION_SUFFIXES): Official Languages Act 1963 is
        // Union-only -> bilingual_unicode observed, hindi_english_bilingual not_applicable (F017).
        let html_mr = r#"
            <!doctype html><html lang="mr"><head><meta charset="utf-8"><title>Maharashtra Department Portal</title></head>
            <body><main>
                <p>Government of Maharashtra public portal. महाराष्ट्र शासन अधिकृत संकेतस्थळ माहिती.</p>
                <a href="/en/">English</a>
            </main></body></html>
        "#;
        let res_mr_state = observe_html_pages(
            "maharashtra.gov.in",
            &[(
                "https://maharashtra.gov.in/".to_string(),
                html_mr.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_mr_state["checks"]["bilingual_unicode"], "observed");
        assert_eq!(
            res_mr_state["checks"]["hindi_english_bilingual"],
            "not_applicable"
        );
        assert!(validate_website_report(&res_mr_state).is_ok());

        // Union portal with Marathi Devanagari (lang="mr") and NO Hindi switcher -> bilingual_unicode observed, hindi_english_bilingual NOT observed!
        let res_mr_union = observe_html_pages(
            "union-marathi.gov.in",
            &[(
                "https://union-marathi.gov.in/".to_string(),
                html_mr.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_mr_union["checks"]["bilingual_unicode"], "observed");
        assert_eq!(
            res_mr_union["checks"]["hindi_english_bilingual"],
            "not_observed"
        );

        // Explicit Hindi switcher (hreflang="hi" or हिन्दी) -> observed!
        let html_hi = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Union Ministry Portal</title></head>
            <body><main>
                <p>Government of India official public information portal for citizen services.</p>
                <a href="/hi/" hreflang="hi">हिन्दी</a>
            </main></body></html>
        "#;
        let res_hi = observe_html_pages(
            "union.nic.in",
            &[(
                "https://union.nic.in/".to_string(),
                html_hi.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_hi["checks"]["hindi_english_bilingual"], "observed");
        assert_eq!(res_hi["checks"]["gov_domain_canonical"], "observed");
        assert!(validate_website_report(&res_hi).is_ok());
    }

    #[test]
    fn external_link_notice_rejects_invisible_target_blank_and_rel_noopener() {
        // Only target="_blank" rel="noopener" without perceivable text or hyperlinking policy -> not_observed
        let html_invisible = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Department Portal</title></head>
            <body><main>
                <p>Official portal providing public governance disclosures and statutory notifications.</p>
                <a href="https://india.gov.in/" target="_blank" rel="noopener noreferrer">National Portal</a>
            </main></body></html>
        "#;
        let res_inv = observe_html_pages(
            "dept.gov.in",
            &[(
                "https://dept.gov.in/".to_string(),
                html_invisible.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_inv["checks"]["external_link_notice"], "not_observed");

        // User-perceivable title warning -> observed
        let html_notice = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Department Portal</title></head>
            <body><main>
                <p>Official portal providing public governance disclosures and statutory notifications.</p>
                <a href="https://india.gov.in/" title="External website that opens in a new window">National Portal</a>
            </main></body></html>
        "#;
        let res_notice = observe_html_pages(
            "dept.gov.in",
            &[(
                "https://dept.gov.in/".to_string(),
                html_notice.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_notice["checks"]["external_link_notice"], "observed");
    }

    #[test]
    fn form_labels_resolves_aria_labelledby_and_checks_wrapping_label_text() {
        // 1. Dangling aria-labelledby & empty wrapping <label> -> not_observed
        let html_bad = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Citizen Portal</title></head>
            <body><main>
                <p>Official citizen portal for public service information and disclosures.</p>
                <form>
                    <span id="empty-lbl">   </span>
                    <input type="text" aria-labelledby="empty-lbl missing-id" />
                    <label><input type="text" /></label>
                </form>
            </main></body></html>
        "#;
        let res_bad = observe_html_pages(
            "citizen.gov.in",
            &[(
                "https://citizen.gov.in/".to_string(),
                html_bad.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_bad["checks"]["form_input_labels"], "not_observed");

        // 2. Real aria-labelledby element text + non-empty wrapping <label> -> observed
        let html_good = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Citizen Portal</title></head>
            <body><main>
                <p>Official citizen portal for public service information and disclosures.</p>
                <form>
                    <span id="real-lbl">Search Keyword</span>
                    <input type="text" aria-labelledby="real-lbl" />
                    <label>Department Name <input type="text" /></label>
                </form>
            </main></body></html>
        "#;
        let res_good = observe_html_pages(
            "citizen.gov.in",
            &[(
                "https://citizen.gov.in/".to_string(),
                html_good.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_good["checks"]["form_input_labels"], "observed");
    }

    #[test]
    fn content_encoding_whitespace_and_deterministic_visit_time_and_sec24_dot() {
        // Content-Encoding: " identity " is allowed; " identity, gzip " is unsupported_page
        let mut h_ok = utf8_hdrs();
        h_ok.push(("Content-Encoding".to_string(), " identity ".to_string()));
        let html = r#"<html lang="en"><head><meta charset="utf-8"><title>BSF Portal</title></head><body><main><p>Official Border Security Force portal serving public information updates and notices.</p></main></body></html>"#;

        let res_ok = observe_html_pages(
            "bsf.gov.in.",
            &[("https://bsf.gov.in/".to_string(), html.to_string(), h_ok)],
        );
        assert_eq!(res_ok["outcome"], "observed");
        assert_eq!(res_ok["checks"]["rti_link"], "not_applicable");
        assert_eq!(res_ok["checks"]["pio_faa_disclosure"], "not_applicable");
        assert!(validate_website_report(&res_ok).is_ok());

        let mut h_bad = utf8_hdrs();
        h_bad.push((
            "Content-Encoding".to_string(),
            " identity, gzip ".to_string(),
        ));
        let res_bad = observe_html_pages(
            "bsf.gov.in",
            &[("https://bsf.gov.in/".to_string(), html.to_string(), h_bad)],
        );
        assert_eq!(res_bad["outcome"], "unassessable");
        assert_eq!(res_bad["reason"], "unsupported_page");

        // Deterministic Visit-time detection regardless of wall clock
        let robots_vt = "User-agent: *\nAllow: /\nVisit-time: 0200-0400\n";
        assert!(robots_has_visit_time(robots_vt, AGENT));
        let robots_clean = "User-agent: *\nAllow: /\nCrawl-delay: 1\n";
        assert!(!robots_has_visit_time(robots_clean, AGENT));
        // Specific group without Visit-time overrides wildcard with Visit-time
        let robots_specific =
            "User-agent: *\nVisit-time: 0100-0200\n\nUser-agent: AIWatchdogs\nAllow: /\n";
        assert!(!robots_has_visit_time(robots_specific, AGENT));
    }

    #[test]
    fn merges_contact_subpage_and_passes_report_validation() {
        let pages = vec![
            (
                "https://reproduce.gov.in/".to_string(),
                "<title>Department of Public Works</title>\
                 <main>Citizen information and public works disclosure portal.</main>\
                 <a href='/contact/'>Contact us</a><a href='/about/'>About us</a>\
                 <a href='/help/'>Help</a><footer>Last updated on 28 November 2026</footer>"
                    .to_string(),
                utf8_hdrs(),
            ),
            (
                "https://reproduce.gov.in/contact/".to_string(),
                "<h1>Contact Department of Public Works</h1>\
                 Postal address: Nirman Bhawan, New Delhi 110 011 \
                 office[at]reproduce[dot]gov[dot]in Telephone: +91 11 23061234"
                    .to_string(),
                utf8_hdrs(),
            ),
        ];
        let res = observe_html_pages("reproduce.gov.in", &pages);
        assert_eq!(res["outcome"], "observed");
        assert_eq!(res["reason"], Value::Null);
        assert_eq!(res["checks"]["contact_link"], "observed");
        assert_eq!(res["checks"]["email"], "observed");
        assert_eq!(res["checks"]["gov_email_domain"], "observed");
        assert_eq!(res["checks"]["postal_address"], "observed");
        assert_eq!(res["checks"]["telephone"], "observed");
        assert_eq!(res["checks"]["about_link"], "observed");
        assert_eq!(res["checks"]["updated_date"], "observed");
        assert_eq!(res["checks"]["help_link"], "observed");
        assert_eq!(
            res["checks"].as_object().map(Map::len),
            Some(W1_CHECKS.len())
        );
        assert!(validate_website_report(&res).is_ok());
    }

    #[test]
    fn data_table_headers_requires_all_data_tables_across_pages_d37() {
        // 1. One semantic table + one headerless table on same page -> not_observed
        let html_mixed = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Ministry Portal</title></head>
            <body><main>
                <p>Official public information portal of the Ministry of Statistics for citizen review.</p>
                <table><thead><tr><th>Scheme</th><th>Budget</th></tr></thead><tbody><tr><td>A</td><td>10</td></tr></tbody></table>
                <table><tr><td>Row 1</td><td>Value 1</td></tr></table>
            </main></body></html>
        "#;
        let res_mixed = observe_html_pages(
            "stats.gov.in",
            &[(
                "https://stats.gov.in/".to_string(),
                html_mixed.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_mixed["checks"]["data_table_headers"], "not_observed");

        // 2. Outer headerless data table containing an inner semantic table -> not_observed
        let html_nested = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Ministry Portal</title></head>
            <body><main>
                <p>Official public information portal of the Ministry of Statistics for citizen review.</p>
                <table><tr><td><table><tr><th>Col</th></tr><tr><td>Val</td></tr></table></td></tr></table>
            </main></body></html>
        "#;
        let res_nested = observe_html_pages(
            "stats.gov.in",
            &[(
                "https://stats.gov.in/".to_string(),
                html_nested.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_nested["checks"]["data_table_headers"], "not_observed");

        // 3. Semantic table on homepage + headerless table on contact subpage -> not_observed
        let pages_sub = vec![
            (
                "https://stats.gov.in/".to_string(),
                r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Ministry Portal</title></head>
                   <body><main>
                       <p>Official public information portal of the Ministry of Statistics for citizen review.</p>
                       <a href="/contact/">Contact us</a>
                       <table><tr><th>Dept</th><th>Count</th></tr><tr><td>X</td><td>5</td></tr></table>
                   </main></body></html>"#
                    .to_string(),
                utf8_hdrs(),
            ),
            (
                "https://stats.gov.in/contact/".to_string(),
                r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Contact Us</title></head>
                   <body><main>
                       <p>Contact directory for officers of the Ministry of Statistics and Programme Implementation.</p>
                       <table><tr><td>Officer</td><td>011-23001234</td></tr></table>
                   </main></body></html>"#
                    .to_string(),
                utf8_hdrs(),
            ),
        ];
        let res_sub = observe_html_pages("stats.gov.in", &pages_sub);
        assert_eq!(res_sub["checks"]["data_table_headers"], "not_observed");

        // 4. All data tables have headers (plus a layout table with role="presentation") -> observed
        let html_all_good = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Ministry Portal</title></head>
            <body><main>
                <p>Official public information portal of the Ministry of Statistics for citizen review.</p>
                <table role="presentation"><tr><td>Layout cell</td></tr></table>
                <table><tr><th>Scheme</th><th>Budget</th></tr><tr><td>A</td><td>10</td></tr></table>
                <table><caption>State Breakdown</caption><tr><td scope="row">Kerala</td><td>20</td></tr></table>
            </main></body></html>
        "#;
        let res_good = observe_html_pages(
            "stats.gov.in",
            &[(
                "https://stats.gov.in/".to_string(),
                html_all_good.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_good["checks"]["data_table_headers"], "observed");
    }

    #[test]
    fn csp_frame_ancestors_rejects_wildcards_and_schemes_d41() {
        let html = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Department Portal</title></head>
            <body><main><p>Official government portal providing statutory disclosures and public citizen services.</p></main></body></html>"#;

        let check_sec = |csp: &str, xfo: Option<&str>| -> Value {
            let mut hdrs = vec![
                (
                    "content-type".to_string(),
                    "text/html; charset=utf-8".to_string(),
                ),
                ("x-content-type-options".to_string(), "nosniff".to_string()),
                ("content-security-policy".to_string(), csp.to_string()),
            ];
            if let Some(x) = xfo {
                hdrs.push(("x-frame-options".to_string(), x.to_string()));
            }
            let res = observe_html_pages(
                "dept.gov.in",
                &[("https://dept.gov.in/".to_string(), html.to_string(), hdrs)],
            );
            res["checks"]["security_headers"].clone()
        };

        // Permissive / wildcard / scheme-only / fake substring CSPs must FAIL clickjacking check
        for bad_csp in [
            "frame-ancestors *",
            "frame-ancestors 'self' *",
            "frame-ancestors http: https:",
            "frame-ancestors https:",
            "frame-ancestors https://*",
            "frame-ancestors https://*.com",
            "frame-ancestors",
            "default-src 'self'; report-uri https://dept.gov.in/frame-ancestors",
            "frame-ancestors *; frame-ancestors 'none'",
        ] {
            assert_eq!(
                check_sec(bad_csp, None),
                json!("not_observed"),
                "permissive CSP '{bad_csp}' must not pass security_headers"
            );
        }

        // Permissive CSP frame-ancestors overrides X-Frame-Options: DENY in modern browsers!
        assert_eq!(
            check_sec("frame-ancestors *", Some("DENY")),
            json!("not_observed")
        );

        // Restrictive CSP frame-ancestors directives pass cleanly
        for good_csp in [
            "frame-ancestors 'none'",
            "frame-ancestors 'self'",
            "default-src 'self'; frame-ancestors 'self' https://portal.gov.in",
            "frame-ancestors https://*.gov.in",
            "frame-ancestors *, frame-ancestors 'none'",
        ] {
            assert_eq!(
                check_sec(good_csp, None),
                json!("observed"),
                "restrictive CSP '{good_csp}' must pass security_headers"
            );
        }

        // CSP without frame-ancestors still falls back to X-Frame-Options: DENY
        assert_eq!(
            check_sec("default-src 'self'", Some("DENY")),
            json!("observed")
        );
    }

    #[test]
    fn f073_protocol_relative_external_links_checked_for_notice() {
        let html_unmarked = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Portal</title></head>
            <body><main>
                <p>Official government portal providing public disclosures and statutory notices.</p>
                <a href="//external.example.org/doc">External Document</a>
            </main></body></html>
        "#;
        let res_unmarked = observe_html_pages(
            "dept.gov.in",
            &[(
                "https://dept.gov.in/".to_string(),
                html_unmarked.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(
            res_unmarked["checks"]["external_link_notice"],
            "not_observed"
        );

        let html_marked = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Portal</title></head>
            <body><main>
                <p>Official government portal providing public disclosures and statutory notices.</p>
                <a href="//external.example.org/doc" title="External website opens in a new window">External Document</a>
            </main></body></html>
        "#;
        let res_marked = observe_html_pages(
            "dept.gov.in",
            &[(
                "https://dept.gov.in/".to_string(),
                html_marked.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_marked["checks"]["external_link_notice"], "observed");
    }

    #[test]
    fn f074_hidden_aria_labelledby_targets_and_labels_resolve() {
        let html = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Citizen Portal</title></head>
            <body><main>
                <p>Official citizen portal for public service information and disclosures.</p>
                <form>
                    <span id="hidden-lbl" hidden>Search Keyword</span>
                    <div style="display: none"><span id="css-hidden-lbl">Department Filter</span></div>
                    <div style="visibility: hidden"><label for="q3">District Name</label></div>
                    <input type="text" aria-labelledby="hidden-lbl" />
                    <select aria-labelledby="css-hidden-lbl"><option>All</option></select>
                    <input id="q3" type="text" />
                </form>
            </main></body></html>
        "#;
        let res = observe_html_pages(
            "dept.gov.in",
            &[(
                "https://dept.gov.in/".to_string(),
                html.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res["checks"]["form_input_labels"], "observed");
    }

    #[test]
    fn f075_acronyms_alone_do_not_trigger_bilingual_observed() {
        // Hindi-only portal containing uppercase acronyms PDF/NIC/RTI -> NOT bilingual!
        let html_hindi_acronyms = r#"
            <!doctype html><html lang="hi"><head><meta charset="utf-8"><title>भारत सरकार पोर्टल</title></head>
            <body><main>
                <p>भारत सरकार का आधिकारिक सूचना पोर्टल। सभी नागरिक दस्तावेज़ PDF और RTI विवरण NIC द्वारा उपलब्ध हैं।</p>
            </main></body></html>
        "#;
        let res_acr = observe_html_pages(
            "union.gov.in",
            &[(
                "https://union.gov.in/".to_string(),
                html_hindi_acronyms.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_acr["checks"]["bilingual_unicode"], "not_observed");
        assert_eq!(res_acr["checks"]["hindi_english_bilingual"], "not_observed");

        // Single stray Indic character on English page -> bilingual_unicode NOT observed
        let html_stray_indic = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Union Ministry Portal</title></head>
            <body><main>
                <p>Government of India official public portal for citizen services. Symbol: क</p>
            </main></body></html>
        "#;
        let res_stray = observe_html_pages(
            "union.gov.in",
            &[(
                "https://union.gov.in/".to_string(),
                html_stray_indic.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_stray["checks"]["bilingual_unicode"], "not_observed");
    }

    #[test]
    fn f080_charter_and_grievance_require_anchor_links_not_plain_prose() {
        let html_prose_only = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Department Portal</title></head>
            <body><main>
                <p>Our Citizen's Charter commitment covers Sevottam service standards and public grievance redressal via CPGRAMS.</p>
                <a href="/contact/">Contact Us</a>
            </main></body></html>
        "#;
        let res_prose = observe_html_pages(
            "dept.gov.in",
            &[(
                "https://dept.gov.in/".to_string(),
                html_prose_only.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_prose["checks"]["citizen_charter_link"], "not_observed");
        assert_eq!(res_prose["checks"]["grievance_link"], "not_observed");

        let html_links = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Department Portal</title></head>
            <body><main>
                <a href="/charter/">Citizen's Charter</a>
                <a href="https://pgportal.gov.in/">Public Grievance (CPGRAMS)</a>
            </main></body></html>
        "#;
        let res_links = observe_html_pages(
            "dept.gov.in",
            &[(
                "https://dept.gov.in/".to_string(),
                html_links.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_links["checks"]["citizen_charter_link"], "observed");
        assert_eq!(res_links["checks"]["grievance_link"], "observed");
    }

    #[test]
    fn ec19_cp15_duplicate_headers_comma_joined_and_robots_product_token_only() {
        // EC-19: Duplicate Content-Encoding headers must be comma-joined so gzip + identity is still detected
        let dup_hdrs = vec![
            ("Content-Encoding".to_string(), "gzip".to_string()),
            ("Content-Encoding".to_string(), "identity".to_string()),
            (
                "Location".to_string(),
                "https://dept.gov.in/first".to_string(),
            ),
            (
                "Location".to_string(),
                "https://dept.gov.in/second".to_string(),
            ),
        ];
        let map = headers_to_map(&dup_hdrs);
        assert!(has_unsupported_content_encoding(&map));
        assert_eq!(
            map.get("location").map(String::as_str),
            Some("https://dept.gov.in/first")
        );

        // CP-15: robots_has_visit_time must match product_token, NOT substring inside UA URL comment
        let robots_comment_hit =
            "User-agent: https\nVisit-time: 0200-0400\n\nUser-agent: *\nAllow: /\n";
        assert!(
            !robots_has_visit_time(robots_comment_hit, AGENT),
            "User-agent: https must not match URL comment inside AGENT"
        );
    }

    #[test]
    fn finding50_www_and_bare_host_pages_deduplicated_for_validator() {
        // Homepage on bare host links to Contact on www host (non-nav CMS path collapsing to /)
        // and RTI on www host matching bare Contact path.
        let home_html = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Department of Civic Works</title></head>
            <body><main>
                <p>Official public information portal of the Department of Civic Works for citizen review.</p>
                <a href="https://www.dept.gov.in/node/42">Contact Us</a>
                <a href="https://dept.gov.in/node/42">RTI Disclosure</a>
            </main></body></html>
        "#;
        let sub_html = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Contact & RTI</title></head>
            <body><main>
                <p>Reach the Public Information Officer (CPIO) and First Appellate Authority at info@dept.gov.in.</p>
                <p>Office Address: Shastri Bhawan, New Delhi 110001. Phone: +91-11-23381234.</p>
            </main></body></html>
        "#;
        let res = observe_html_pages(
            "dept.gov.in",
            &[
                (
                    "https://dept.gov.in/".to_string(),
                    home_html.to_string(),
                    utf8_hdrs(),
                ),
                (
                    "https://www.dept.gov.in/node/42".to_string(),
                    sub_html.to_string(),
                    utf8_hdrs(),
                ),
            ],
        );
        assert_eq!(res["outcome"], "observed");
        assert_eq!(res["pages"].as_array().unwrap().len(), 1);
        assert!(
            validate_website_report(&res).is_ok(),
            "deduplicated bare/www observation must pass validate_website_report: {res:?}"
        );

        // Distinct nav Contact/RTI differing only by www. prefix must also dedup cleanly
        let home_nav = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Department of Civic Works</title></head>
            <body><main>
                <p>Official public information portal of the Department of Civic Works for citizen review.</p>
                <a href="https://www.dept.gov.in/contact/">Contact Us</a>
                <a href="https://dept.gov.in/contact/">RTI Disclosure</a>
            </main></body></html>
        "#;
        let res2 = observe_html_pages(
            "dept.gov.in",
            &[
                (
                    "https://dept.gov.in/".to_string(),
                    home_nav.to_string(),
                    utf8_hdrs(),
                ),
                (
                    "https://www.dept.gov.in/contact/".to_string(),
                    sub_html.to_string(),
                    utf8_hdrs(),
                ),
            ],
        );
        assert_eq!(res2["outcome"], "observed");
        assert_eq!(res2["pages"].as_array().unwrap().len(), 2);
        assert!(validate_website_report(&res2).is_ok());
    }

    #[test]
    fn finding54_robots_has_visit_time_bom_comments_blank_lines_and_ua_boundaries() {
        // BOM on line 1
        assert!(robots_has_visit_time(
            "\u{feff}User-agent: *\nVisit-time: 0200-0400\n",
            AGENT
        ));
        // Comment line between User-agent and Visit-time must not drop the group
        assert!(robots_has_visit_time(
            "User-agent: *\n# off-peak crawling only\nVisit-time: 0200-0400\n",
            AGENT
        ));
        // Blank line between User-agent and first non-agent directive must not drop the group
        assert!(robots_has_visit_time(
            "User-agent: *\n\nVisit-time: 0200-0400\n",
            AGENT
        ));
        // Versioned UA token in robots.txt matches AGENT
        assert!(robots_has_visit_time(
            "User-agent: AIWatchdogs/1.0\nVisit-time: 0200-0400\n",
            AGENT
        ));
        // Non-boundary prefix ("AIWatch") must NOT match "AIWatchdogs"
        assert!(!robots_has_visit_time(
            "User-agent: AIWatch\nVisit-time: 0200-0400\n\nUser-agent: *\nAllow: /\n",
            AGENT
        ));
    }

    #[test]
    fn finding55_and_60_duplicate_headers_and_subpage_content_type_validation() {
        let html = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Ministry Portal</title></head>
            <body><main>
                <p>Official public information portal of the Ministry for citizen access and disclosure.</p>
                <a href="/contact/">Contact Us</a>
                <a href="/rti/">RTI</a>
            </main></body></html>
        "#;
        let dup_hdrs = vec![
            ("Content-Type".to_string(), "text/html".to_string()),
            (
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            ),
            ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ("X-Frame-Options".to_string(), "SAMEORIGIN".to_string()),
            ("X-Frame-Options".to_string(), "SAMEORIGIN".to_string()),
        ];
        // Duplicate valid headers on homepage succeed and observe security_headers;
        // PDF Contact subpage and plain-text RTI subpage fail closed in observe_html_pages.
        let res = observe_html_pages(
            "ministry.gov.in",
            &[
                ("https://ministry.gov.in/".to_string(), html.to_string(), dup_hdrs),
                (
                    "https://ministry.gov.in/contact/".to_string(),
                    "<title>Contact</title><main>Office contact info@ministry.gov.in New Delhi 110001</main>"
                        .to_string(),
                    vec![("Content-Type".to_string(), "application/pdf".to_string())],
                ),
                (
                    "https://ministry.gov.in/rti/".to_string(),
                    "<title>RTI</title><main>Public Information Officer CPIO details here.</main>"
                        .to_string(),
                    vec![("Content-Type".to_string(), "text/plain".to_string())],
                ),
            ],
        );
        assert_eq!(res["outcome"], "observed");
        assert_eq!(res["checks"]["security_headers"], "observed");
        assert_eq!(res["reason"], "contact_unavailable");
        assert_eq!(res["checks"]["email"], "unassessable");
        assert_eq!(res["checks"]["pio_faa_disclosure"], "unassessable");
        assert_eq!(res["pages"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn finding56_and_59_uppercase_schemes_and_trimmed_hrefs() {
        // Uppercase schemes retain host in split_href
        let (scheme, host, path, _) = split_href("HTTPS://INDIA.GOV.IN/topics").unwrap();
        assert_eq!(scheme, "https");
        assert_eq!(host, "india.gov.in");
        assert_eq!(path, "/topics");

        // Uppercase schemes + whitespace-padded hrefs work across all checks
        let html = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Department Portal</title></head>
            <body>
                <a href=" #main ">Skip to main content</a>
                <a href=" #missing ">Contact Us</a>
                <main id="main">
                    <p>Official public information portal with open citizen services and bilingual links.</p>
                    <a href=" mailto:helpdesk@dept.gov.in ">Email Desk</a>
                    <a href=" tel:+911123456789 ">Call Helpline</a>
                    <a href=" /hi/ ">View Portal</a>
                    <a href="HTTPS://india.gov.in/">National Portal</a>
                    <a href="HTTPS://twitter.com/dept_in">Follow Us</a>
                    <a href="HTTPS://external.example.org/" title="External website that opens in a new window">Partner</a>
                </main>
            </body></html>
        "#;
        let res = observe_html_pages(
            "dept.gov.in",
            &[(
                "https://dept.gov.in/".to_string(),
                html.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res["outcome"], "observed");
        assert_eq!(res["checks"]["skip_to_main"], "observed");
        assert_eq!(
            res["checks"]["contact_link"], "not_observed",
            "dead fragment with leading space must be rejected"
        );
        assert_eq!(res["checks"]["email"], "observed");
        assert_eq!(res["checks"]["gov_email_domain"], "observed");
        assert_eq!(res["checks"]["telephone"], "observed");
        assert_eq!(res["checks"]["hindi_english_bilingual"], "observed");
        assert_eq!(res["checks"]["national_portal_link"], "observed");
        assert_eq!(res["checks"]["social_media_links"], "observed");
        assert_eq!(res["checks"]["external_link_notice"], "observed");
    }

    #[test]
    fn finding61_wrapping_label_ignores_embedded_select_option_and_textarea_text() {
        let html_unlabeled = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Ministry Portal</title></head>
            <body><main>
                <p>Official public information portal of the Ministry with search filters.</p>
                <form>
                    <label><select><option>All States</option></select></label>
                    <label><textarea>Default value</textarea></label>
                </form>
            </main></body></html>
        "#;
        let res_unlabeled = observe_html_pages(
            "ministry.gov.in",
            &[(
                "https://ministry.gov.in/".to_string(),
                html_unlabeled.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_unlabeled["checks"]["form_input_labels"], "not_observed");

        let html_labeled = r#"
            <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Ministry Portal</title></head>
            <body><main>
                <p>Official public information portal of the Ministry with search filters.</p>
                <form>
                    <label>State <select><option>All States</option></select></label>
                    <label>Remarks <textarea>Default value</textarea></label>
                </form>
            </main></body></html>
        "#;
        let res_labeled = observe_html_pages(
            "ministry.gov.in",
            &[(
                "https://ministry.gov.in/".to_string(),
                html_labeled.to_string(),
                utf8_hdrs(),
            )],
        );
        assert_eq!(res_labeled["checks"]["form_input_labels"], "observed");
    }

    #[test]
    fn aw014_sanitize_live_timeout_handles_non_finite_and_extreme_values() {
        assert_eq!(
            sanitize_live_timeout(f64::NAN),
            Duration::from_secs_f64(SITE_TIMEOUT_SECONDS)
        );
        assert_eq!(
            sanitize_live_timeout(f64::INFINITY),
            Duration::from_secs_f64(SITE_TIMEOUT_SECONDS)
        );
        assert_eq!(
            sanitize_live_timeout(f64::NEG_INFINITY),
            Duration::from_secs_f64(SITE_TIMEOUT_SECONDS)
        );
        assert_eq!(sanitize_live_timeout(1e30), Duration::from_secs_f64(3600.0));
        assert_eq!(sanitize_live_timeout(-5.0), Duration::from_secs_f64(0.2));
        assert_eq!(sanitize_live_timeout(25.5), Duration::from_secs_f64(25.5));
        for val in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e30, -5.0, 25.5] {
            let dur = sanitize_live_timeout(val);
            assert!(Instant::now().checked_add(dur).is_some());
        }
    }

    #[test]
    fn vb_h56_iterative_dom_walk_handles_deep_nesting_and_many_ids_lazily() {
        // 1. Deeply nested DOM (> MAX_DOM_DEPTH) must not overflow stack.
        let mut deep_html = String::from(
            "<!doctype html><html lang=\"en\"><head><title>Ministry Portal</title></head><body><main><p>Official government portal providing public records and citizen services across departments.</p>",
        );
        for i in 0..1_200 {
            deep_html.push_str(&format!("<div id=\"d{i}\">"));
        }
        deep_html.push_str("<span>Deep content</span>");
        for _ in 0..1_200 {
            deep_html.push_str("</div>");
        }
        deep_html.push_str("<span id=\"lbl-search\">Search Portal</span><input type=\"text\" aria-labelledby=\"lbl-search\"></main></body></html>");

        let parsed = ParsedPage::parse(&deep_html).expect("deep HTML must parse safely");
        assert_eq!(parsed.form_labels_state(), "observed");
        assert_eq!(
            parsed.element_text_by_id.len(),
            1,
            "element_text_by_id must only compute text lazily for referenced aria-labelledby IDs"
        );
    }

    #[test]
    fn vb_m100_has_postal_address_zero_alloc_and_bom_html_detection() {
        let mut repeated = "Email address ".repeat(10_000);
        repeated.push_str("110001");
        assert!(
            !has_postal_address(&repeated),
            "email address prefix must not trigger postal address"
        );
        let postal = "Office Postal Address: Shastri Bhawan, New Delhi 110001";
        assert!(has_postal_address(postal));

        let bom_html = "\u{feff}  <!doctype html><html><body>WAF Blocked</body></html>";
        assert!(bom_html
            .trim_start_matches('\u{feff}')
            .trim_start()
            .starts_with('<'));
    }

    #[test]
    fn vb_l68_hsts_requires_https_and_observe_html_pages_is_deterministic() {
        let mut hdrs = HashMap::new();
        hdrs.insert(
            "strict-transport-security".to_string(),
            "max-age=31536000; includeSubDomains".to_string(),
        );
        let http_checks: HashMap<_, _> = header_security_checks(&hdrs, "http://ministry.gov.in/")
            .into_iter()
            .collect();
        assert_eq!(
            http_checks.get("hsts_header").copied(),
            Some("not_observed"),
            "RFC 6797 §8.1: HSTS over plain HTTP must not be treated as observed"
        );
        let https_checks: HashMap<_, _> = header_security_checks(&hdrs, "https://ministry.gov.in/")
            .into_iter()
            .collect();
        assert_eq!(https_checks.get("hsts_header").copied(), Some("observed"));

        let page = (
            "https://ministry.gov.in/".to_string(),
            "<!doctype html><html lang=\"en\"><head><title>Ministry Portal</title></head><body><main><p>Official Ministry public information portal with citizen services and RTI links.</p><a href=\"/contact\">Contact</a></main></body></html>".to_string(),
            utf8_hdrs(),
        );
        let r1 = observe_html_pages("ministry.gov.in", std::slice::from_ref(&page));
        let r2 = observe_html_pages("ministry.gov.in", std::slice::from_ref(&page));
        assert_eq!(r1, r2, "offline observe_html_pages must be deterministic");
        assert!(r1.get("observed_at").is_none());

        let r_ts = observe_html_pages_with_observed_at(
            "ministry.gov.in",
            std::slice::from_ref(&page),
            Some("2026-11-28T00:00:00Z"),
        );
        assert_eq!(r_ts["observed_at"], json!("2026-11-28T00:00:00Z"));
    }

    #[test]
    fn vb2_m24_table_at_max_dom_depth_or_node_cap_not_counted_as_unsemantic() {
        // Place a compliant semantic table right at depth == MAX_DOM_DEPTH so children cannot be visited.
        let mut html = String::from("<!doctype html><html lang=\"en\"><head><title>Deep Table Portal</title></head><body><main><p>Official Ministry public information portal with citizen services and RTI compliance records.</p>");
        // html(0)->body(1)->main(2) -> push 254 nested divs so <table> lands at depth 256 (MAX_DOM_DEPTH).
        for _ in 0..254 {
            html.push_str("<div>");
        }
        html.push_str("<table><thead><tr><th>Scheme</th><th>Budget</th></tr></thead><tbody><tr><td>A</td><td>10</td></tr></tbody></table>");
        for _ in 0..254 {
            html.push_str("</div>");
        }
        html.push_str("</main></body></html>");

        let parsed = ParsedPage::parse(&html).expect("deep table page must parse");
        assert_eq!(
            parsed.table_count, 0,
            "table at MAX_DOM_DEPTH whose children cannot be walked must not emit false-negative not_observed"
        );
        let obs1 = observe_html_pages(
            "deep.gov.in",
            &[("https://deep.gov.in/".to_string(), html, utf8_hdrs())],
        );
        assert_eq!(obs1["checks"]["data_table_headers"], "not_applicable");

        // Also verify a table straddling MAX_DOM_DEPTH (table at 254, <th> past 256) is discarded as truncated.
        let mut html2 = String::from("<!doctype html><html lang=\"en\"><head><title>Straddling Table Portal</title></head><body><main><p>Official Ministry public information portal with citizen services and RTI compliance records.</p>");
        for _ in 0..251 {
            html2.push_str("<div>");
        }
        html2.push_str("<table><tbody><tr><th>Header Past Depth</th></tr></tbody></table>");
        for _ in 0..251 {
            html2.push_str("</div>");
        }
        html2.push_str("</main></body></html>");
        let parsed2 = ParsedPage::parse(&html2).expect("straddling table page must parse");
        assert_eq!(parsed2.table_count, 0);
        let obs2 = observe_html_pages(
            "deep.gov.in",
            &[("https://deep.gov.in/".to_string(), html2, utf8_hdrs())],
        );
        assert_eq!(obs2["checks"]["data_table_headers"], "not_applicable");
    }

    #[test]
    fn vb2_m25_decode_robots_txt_rejects_gzip_nul_and_invalid_utf8() {
        let mut plain_hdrs = HashMap::new();
        plain_hdrs.insert("content-type".to_string(), "text/plain".to_string());

        // Raw gzipped bytes served without Content-Encoding: gzip must fail closed.
        assert_eq!(
            decode_robots_txt_body(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00], &plain_hdrs),
            Err("robots_restricted")
        );
        // Invalid UTF-8 bytes must fail closed.
        assert_eq!(
            decode_robots_txt_body(&[0xff, 0xfe, 0x61], &plain_hdrs),
            Err("robots_restricted")
        );
        // Embedded NUL byte must fail closed.
        assert_eq!(
            decode_robots_txt_body(b"User-agent: *\0Disallow: /", &plain_hdrs),
            Err("robots_restricted")
        );
        // Valid UTF-8 robots.txt succeeds.
        assert_eq!(
            decode_robots_txt_body(b"User-agent: *\nDisallow: /admin\n", &plain_hdrs),
            Ok("User-agent: *\nDisallow: /admin\n".to_string())
        );
    }

    #[test]
    fn vb2_m26_nested_labels_bounded_by_shared_aux_node_budget() {
        let mut html = String::from("<!doctype html><html lang=\"en\"><head><title>Nested Labels</title></head><body><main><p>Official Ministry public information portal with citizen services and RTI compliance records.</p>");
        for _ in 0..200 {
            html.push_str("<label>");
        }
        for _ in 0..3_000 {
            html.push_str("<span></span>");
        }
        html.push_str("Label Text");
        for _ in 0..200 {
            html.push_str("</label>");
        }
        html.push_str("</main></body></html>");

        let start = Instant::now();
        let parsed = ParsedPage::parse(&html).expect("nested label page must parse");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "shared aux node budget must keep nested <label> walk fast (took {:?})",
            start.elapsed()
        );
        assert!(!parsed.body.is_empty());
    }

    #[test]
    fn eng03_aria_labelledby_budget_consumption_is_deterministic() {
        // Put "real" first vs "huge" first: DOM/attribute order must be 100% deterministic across repeated parses.
        let huge_div = format!("<div id=\"huge\">{}</div>", "<hr>".repeat(55_000));
        let portal_body = "<main><p>Official Ministry public information portal with citizen services, right to information disclosures, and scheme dashboards.</p></main>";
        let html_real_first = format!(
            "<!doctype html><html lang=\"en\"><head><title>Determinism</title></head><body>\
             {portal_body}<span id=\"real\">Search Portal</span>\
             <form><input type=\"text\" aria-labelledby=\"real huge\"></form>{huge_div}</body></html>"
        );
        let html_huge_first = format!(
            "<!doctype html><html lang=\"en\"><head><title>Determinism</title></head><body>\
             {portal_body}<span id=\"real\">Search Portal</span>\
             <form><input type=\"text\" aria-labelledby=\"huge real\"></form>{huge_div}</body></html>"
        );
        for _ in 0..8 {
            let p1 = ParsedPage::parse(&html_real_first).expect("real-first parses");
            assert_eq!(
                p1.element_text_by_id.get("real").map(String::as_str),
                Some("Search Portal"),
                "real-first must deterministically resolve 'real' before exhausting budget on 'huge'"
            );
            let p2 = ParsedPage::parse(&html_huge_first).expect("huge-first parses");
            assert!(
                !p2.element_text_by_id.contains_key("real"),
                "huge-first must deterministically exhaust budget on 'huge' before visiting 'real'"
            );
        }
    }

    #[test]
    fn eng49_robots_has_visit_time_ignores_leading_sitemap_and_host_directives() {
        let robots_sitemap_first = "\
Sitemap: https://ministry.gov.in/sitemap.xml
User-agent: AIWatchdogs
User-agent: *
Visit-time: 0200-0400
";
        assert!(
            robots_has_visit_time(robots_sitemap_first, AGENT),
            "leading Sitemap before User-agent must not split the User-agent group"
        );

        let robots_host_first = "\
Host: ministry.gov.in
User-agent: AIWatchdogs
User-agent: *
Visit-time: 0200-0400
";
        assert!(
            robots_has_visit_time(robots_host_first, AGENT),
            "leading Host before User-agent must not split the User-agent group"
        );

        let robots_mid_sitemap = "\
User-agent: AIWatchdogs
Sitemap: https://ministry.gov.in/sitemap.xml
User-agent: *
Visit-time: 0200-0400
";
        assert!(
            robots_has_visit_time(robots_mid_sitemap, AGENT),
            "mid-group Sitemap must not terminate the User-agent group"
        );
    }

    #[test]
    fn eng60_hsts_max_age_rfc6797_quoted_first_header_and_strict_directives() {
        assert!(has_valid_hsts_max_age(
            "max-age=31536000; includeSubDomains"
        ));
        assert!(has_valid_hsts_max_age(
            "max-age=\"31536000\"; includeSubDomains"
        ));
        assert!(has_valid_hsts_max_age(
            "includeSubDomains; MAX-AGE = \"86400\""
        ));
        assert!(!has_valid_hsts_max_age("max-age=0"));
        assert!(!has_valid_hsts_max_age("max-age=\"0\""));
        assert!(!has_valid_hsts_max_age("x-max-age=31536000"));
        assert!(!has_valid_hsts_max_age("max-age=31536000s"));
        assert!(!has_valid_hsts_max_age("max-age=+31536000"));
        assert!(!has_valid_hsts_max_age("max-age=31536000; max-age=86400"));
        // RFC 6797 §8.1: only first Strict-Transport-Security header counts.
        assert!(!has_valid_hsts_max_age("max-age=0, max-age=31536000"));
        assert!(has_valid_hsts_max_age("max-age=31536000, max-age=0"));

        let mut hdrs = HashMap::new();
        hdrs.insert(
            "strict-transport-security".to_string(),
            "max-age=\"31536000\"".to_string(),
        );
        let checks: HashMap<_, _> = header_security_checks(&hdrs, "https://ministry.gov.in/")
            .into_iter()
            .collect();
        assert_eq!(checks["hsts_header"], "observed");

        hdrs.insert(
            "strict-transport-security".to_string(),
            "x-max-age=31536000".to_string(),
        );
        let bad_checks: HashMap<_, _> = header_security_checks(&hdrs, "https://ministry.gov.in/")
            .into_iter()
            .collect();
        assert_eq!(bad_checks["hsts_header"], "not_observed");
    }
}
