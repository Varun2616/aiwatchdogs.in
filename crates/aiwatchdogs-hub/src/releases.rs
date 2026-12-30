//! Official government release watcher (Union & State verified Wave-1 feeds):
//! SSRF-safe async feed scanning with bounded concurrency, 0-item bootstrap guard,
//! word-based English filtering, Stage 1 S1 task queuing into `just-released` (legacy 5 feeds)
//! and dedicated auto-listed missions (Wave-1 Union & State feeds), per-feed/per-scan caps,
//! per-destination Discord/Telegram delivery state with retry, and live `task_status` joins.

use crate::db::{
    dumps_json, loads_json, utc_now_iso, Database, DbError, DbTx, DbValue,
    PG_RELEASE_SCAN_ADVISORY_LOCK_KEY,
};
use crate::desk::{HIDDEN_RELEASE_TASK_SQL, TASK_NOT_QUARANTINED_SQL};
use crate::feed::FeedEntry;
use aiwatchdogs_core::safety::{
    compute_sha256, is_public_ip, scrub_pii, validate_safe_http_url_opts,
};
use base64::Engine as _;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, NaiveDateTime, Utc};
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use url::Url;

pub const RELEASES_PROJECT_SLUG: &str = "just-released";
pub const NON_ENGLISH_STATUS: &str = "non_english";
pub const RELEASE_LANGUAGE_RULE_KEY: &str = "release_language_rule";
pub const RELEASE_LANGUAGE_RULE_VERSION: i64 = 1;
pub const MAX_FEED_BYTES: usize = 3 * 1024 * 1024;
pub const MAX_FEED_REDIRECTS: usize = 3;
pub const MAX_ITEMS_PER_FEED: usize = 200;
pub const MAX_TITLE_CHARS: usize = 300;
pub const FEED_SCAN_CONCURRENCY: usize = 8;
pub const FEED_FETCH_TIMEOUT_SECS: u64 = 9;
pub const DEFAULT_RELEASE_DAILY_TASK_CAP: i64 = 120;
pub const DEFAULT_RELEASE_PER_FEED_SCAN_CAP: usize = 5;
pub const DEFAULT_RELEASE_SCAN_TASK_CAP: usize = 40;
pub const AUTO_PROJECT_BOOTSTRAP_SEED_PER_FEED: usize = 2;
pub const ALERT_BATCH_LIMIT_PER_CHANNEL: usize = 10;
pub const MAX_ALERT_ATTEMPTS: u32 = 5;
pub const ALERT_BACKOFF_BASE_SECS: i64 = 300;
pub const ALERT_BACKOFF_MAX_SECS: i64 = 3600;
pub const ALERT_CLAIM_TTL_SECS: i64 = 120;
pub const USER_AGENT: &str = "AIWatchdogsIndia-ReleaseWatcher/1.0";

pub const RELEASE_CATEGORIES: &[(&str, &str)] = &[
    ("press", "Press releases"),
    ("bill", "Bills and Acts"),
    ("audit", "Audit reports"),
    ("dataset", "New datasets"),
    ("finance", "Money and banking"),
    ("regulation", "Regulations and circulars"),
];

pub const AUDITABLE_CATEGORIES: &[&str] = &["audit", "dataset", "bill"];

/// Official CAG CloudFront PDF CDN domain permitted for `cag` feed S1 tasks.
pub const CAG_PDF_CDN_HOST: &str = "d1jmc0u14z2tmp.cloudfront.net";
/// Official Tamil Nadu Government CMS PDF host permitted for `tn-gos` S1 tasks.
pub const TN_CMS_CDN_HOST: &str = "cms.tn.gov.in";
/// Official Andhra Pradesh Finance CloudFront PDF CDN host permitted for `ap-finance-gos` S1 tasks.
pub const AP_FINANCE_CDN_HOST: &str = "d1iqs11s118g8j.cloudfront.net";
/// Official NIC S3WaaS PDF CDN host permitted for Haryana / Ladakh S1 tasks.
pub const S3WAAS_CDN_HOST: &str = "cdnbbsr.s3waas.gov.in";

/// Release feed hosts that currently block automated `/robots.txt` checks (HTTP 418 WAF,
/// HTML custom error pages on `/robots.txt`, or `Disallow: /`) or serve anti-bot challenges.
/// Releases from these hosts remain visible in `/api/releases` (`status = 'manual_only'`)
/// for human inspection under our Zero Bypass Policy, without wasting automated S1 task slots.
pub const NON_AUTOMATABLE_RELEASE_HOSTS: &[&str] = &[
    "rbi.org.in",
    "www.rbi.org.in",
    "rbidocs.rbi.org.in",
    "goir.ap.gov.in",
    "pib.gov.in",
    "www.pib.gov.in",
    "ncsk.nic.in",
    "www.ncsk.nic.in",
];

fn is_non_automatable_release_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .is_some_and(|h| NON_AUTOMATABLE_RELEASE_HOSTS.contains(&h.as_str()))
}

fn is_manual_only_release(feed_id: &str, raw_url: &str, has_datagovin_key: bool) -> bool {
    if is_non_automatable_release_url(raw_url) {
        return true;
    }
    if !has_datagovin_key {
        if feed_id == "data-gov-in" {
            return true;
        }
        if let Ok(parsed) = Url::parse(raw_url.trim()) {
            if parsed
                .host_str()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
                .as_deref()
                == Some("api.data.gov.in")
            {
                return true;
            }
        }
    }
    false
}

/// Metadata used to auto-enlist a dedicated `listing_source = 'auto'` mission for Wave-1 feeds
/// without modifying any manually curated `P1`–`P29` projects.
#[derive(Debug, Clone, Copy)]
pub struct AutoProjectMeta {
    pub slug: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub jurisdiction: &'static str,
    pub agency: &'static str,
    pub category: &'static str,
    pub priority: i64,
}

#[derive(Debug, Clone)]
pub struct ReleaseFeed {
    pub id: &'static str,
    pub name: &'static str,
    pub publisher: &'static str,
    pub url: &'static str,
    pub extra_urls: &'static [&'static str],
    pub kind: &'static str,
    pub category: &'static str,
    pub hosts: &'static [&'static str],
    pub allowed_domains: &'static [&'static str],
    pub exclude_pattern: Option<&'static str>,
    pub requires_env: Option<&'static str>,
    pub classify_titles: bool,
    pub auto_project: Option<AutoProjectMeta>,
}

pub const FEEDS: &[ReleaseFeed] = &[
    // =========================================================================
    // Legacy 5 Official Feeds -> Route to P28 `just-released` (untouched)
    // =========================================================================
    ReleaseFeed {
        id: "pib",
        name: "PIB press releases (English)",
        publisher: "Press Information Bureau",
        url: "https://www.pib.gov.in/allRel.aspx?reg=3&lang=1",
        extra_urls: &[],
        kind: "pib_html",
        category: "press",
        hosts: &["www.pib.gov.in", "pib.gov.in", "static.pib.gov.in"],
        allowed_domains: &["static.pib.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: true,
        auto_project: None,
    },
    ReleaseFeed {
        id: "cag",
        name: "CAG audit reports (Union, States & Local Bodies)",
        publisher: "Comptroller and Auditor General of India",
        url: "https://cag.gov.in/en/audit-report?gt=50&page=1",
        extra_urls: &[
            "https://cag.gov.in/en/audit-report?gt=50&page=2",
            "https://cag.gov.in/en/audit-report?gt=49&page=1",
            "https://cag.gov.in/en/audit-report?gt=49&page=2",
            "https://cag.gov.in/en/audit-report?gt=49&page=3",
            "https://cag.gov.in/en/audit-report?gt=51&page=1",
        ],
        kind: "cag_html",
        category: "audit",
        hosts: &["cag.gov.in", "www.cag.gov.in"],
        allowed_domains: &["cag.gov.in", CAG_PDF_CDN_HOST],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: None,
    },
    ReleaseFeed {
        id: "rbi-publications",
        name: "RBI publications and data",
        publisher: "Reserve Bank of India",
        url: "https://rbi.org.in/Publication_rss.xml",
        extra_urls: &[],
        kind: "rss",
        category: "dataset",
        hosts: &["rbi.org.in", "www.rbi.org.in"],
        allowed_domains: &[],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: None,
    },
    ReleaseFeed {
        id: "sebi",
        name: "SEBI circulars, reports and regulations",
        publisher: "Securities and Exchange Board of India",
        url: "https://www.sebi.gov.in/sebirss.xml",
        extra_urls: &[],
        kind: "rss",
        category: "regulation",
        hosts: &["www.sebi.gov.in", "sebi.gov.in"],
        allowed_domains: &["www.sebi.gov.in"],
        exclude_pattern: Some("/enforcement/"),
        requires_env: None,
        classify_titles: true,
        auto_project: None,
    },
    ReleaseFeed {
        id: "data-gov-in",
        name: "New datasets on data.gov.in",
        publisher: "Open Government Data Platform India",
        url: "https://api.data.gov.in/lists?format=json&limit=25&filters%5Bactive%5D=1&sort%5Bcreated%5D=desc",
        extra_urls: &[],
        kind: "datagovin",
        category: "dataset",
        hosts: &["api.data.gov.in", "data.gov.in", "www.data.gov.in"],
        allowed_domains: &["api.data.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: None,
    },
    // =========================================================================
    // Wave-1 Verified Union Parliament / Regulator / Statistics Feeds (Auto-listed)
    // =========================================================================
    ReleaseFeed {
        id: "sebi-consultation-reports",
        name: "SEBI consultation papers and reports",
        publisher: "Securities and Exchange Board of India",
        url: "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=4&ssid=38&smid=0",
        extra_urls: &[],
        kind: "sebi_html",
        category: "dataset",
        hosts: &["www.sebi.gov.in", "sebi.gov.in"],
        allowed_domains: &["www.sebi.gov.in"],
        exclude_pattern: Some("/enforcement/"),
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "sebi-consultation-reports",
            title: "SEBI Consultation Papers & Market Reports: Live Disclosure Audit",
            description: "Continuously tracks official non-enforcement SEBI consultation papers and statistical reports published on www.sebi.gov.in, fingerprinting official PDFs and auditing disclosed market figures and institutional data tables.",
            jurisdiction: "Union of India",
            agency: "Securities and Exchange Board of India (SEBI)",
            category: "disclosure",
            priority: 101,
        }),
    },
    ReleaseFeed {
        id: "sansad-ls-questions",
        name: "Lok Sabha Questions & Answers (18th LS)",
        publisher: "Parliament of India (Lok Sabha)",
        url: "https://sansad.in/api_ls/question/qetFilteredQuestionsAns?loksabhaNo=18&pageNo=1&locale=en&pageSize=25",
        extra_urls: &[],
        kind: "sansad_ls_questions",
        category: "dataset",
        hosts: &["sansad.in", "www.sansad.in"],
        allowed_domains: &["sansad.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "sansad-lok-sabha-questions",
            title: "18th Lok Sabha Questions & Answers: Parliamentary Data Tracker",
            description: "Continuously ingests starred and unstarred 18th Lok Sabha ministerial answers from Digital Sansad (sansad.in), fingerprinting official answer PDFs and extracting structured ministry statistics, scheme allocations, and state-wise tables.",
            jurisdiction: "Union of India",
            agency: "Parliament of India (Lok Sabha Secretariat)",
            category: "parliament",
            priority: 102,
        }),
    },
    ReleaseFeed {
        id: "sansad-bills",
        name: "Parliament of India Bills (Lok Sabha & Rajya Sabha)",
        publisher: "Parliament of India (Digital Sansad)",
        url: "https://sansad.in/api_rs/legislation/getBills?billYear=2026&pageNo=1&pageSize=25&locale=en",
        extra_urls: &[],
        kind: "sansad_bills",
        category: "bill",
        hosts: &["sansad.in", "www.sansad.in"],
        allowed_domains: &["sansad.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "sansad-parliament-bills",
            title: "Parliament of India Bills: Financial Memoranda & Legislative Audit",
            description: "Continuously monitors Bills introduced, passed, and gazetted in Lok Sabha and Rajya Sabha via Digital Sansad (sansad.in), fingerprinting official legislative PDFs and auditing financial memoranda, fund commitments, and statutory penalties.",
            jurisdiction: "Union of India",
            agency: "Parliament of India (Digital Sansad)",
            category: "parliament",
            priority: 103,
        }),
    },
    ReleaseFeed {
        id: "cci-orders",
        name: "CCI antitrust orders",
        publisher: "Competition Commission of India",
        url: "https://www.cci.gov.in/antitrust/orders/list?start=0&length=25",
        extra_urls: &[],
        kind: "cci_orders",
        category: "audit",
        hosts: &["www.cci.gov.in", "cci.gov.in"],
        allowed_domains: &["www.cci.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "cci-antitrust-orders",
            title: "CCI Antitrust Orders: Institutional Penalty & Market Conduct Audit",
            description: "Continuously tracks official antitrust orders published by the Competition Commission of India (www.cci.gov.in), fingerprinting direct order PDFs and extracting institutional penalty figures, turnover bases, and compliance directions.",
            jurisdiction: "Union of India",
            agency: "Competition Commission of India (CCI)",
            category: "audit",
            priority: 104,
        }),
    },
    ReleaseFeed {
        id: "trai-reports",
        name: "TRAI performance reports and press releases",
        publisher: "Telecom Regulatory Authority of India",
        url: "https://www.trai.gov.in/release-publication/reports/performance-indicators-reports",
        extra_urls: &["https://www.trai.gov.in/notifications/press-release"],
        kind: "html_pdfs",
        category: "dataset",
        hosts: &["www.trai.gov.in", "trai.gov.in"],
        allowed_domains: &["www.trai.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "trai-telecom-reports",
            title: "TRAI Performance Indicators & Subscription Data Releases",
            description: "Continuously tracks TRAI Quarterly Performance Indicator Reports and official statistical press release PDFs from www.trai.gov.in, auditing telecom subscriber counts, AGR revenue totals, and service-quality metrics.",
            jurisdiction: "Union of India",
            agency: "Telecom Regulatory Authority of India (TRAI)",
            category: "disclosure",
            priority: 105,
        }),
    },
    ReleaseFeed {
        id: "mospi-microdata",
        name: "MoSPI NSO Microdata survey releases",
        publisher: "Ministry of Statistics & Programme Implementation (NSO)",
        url: "https://microdata.gov.in/NADA/index.php/api/catalog/search?ps=25&sort_by=created&sort_order=desc",
        extra_urls: &[],
        kind: "mospi_nada",
        category: "dataset",
        hosts: &["microdata.gov.in", "www.microdata.gov.in"],
        allowed_domains: &["microdata.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "mospi-nso-microdata",
            title: "MoSPI NSO Microdata Catalog: National Statistical Survey Releases",
            description: "Continuously monitors new National Statistical Office (NSO) survey catalog releases on microdata.gov.in (ASI, PLFS, HCES, NHTS), fingerprinting official survey metadata and public documentation.",
            jurisdiction: "Union of India",
            agency: "Ministry of Statistics & Programme Implementation (NSO)",
            category: "disclosure",
            priority: 106,
        }),
    },
    ReleaseFeed {
        id: "gst-council",
        name: "GST Council meeting minutes and agendas",
        publisher: "Goods and Services Tax Council",
        url: "https://gstcouncil.gov.in/gst-council-meetings",
        extra_urls: &[],
        kind: "html_pdfs",
        category: "audit",
        hosts: &["gstcouncil.gov.in", "www.gstcouncil.gov.in"],
        allowed_domains: &["gstcouncil.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "gst-council-meetings",
            title: "GST Council Meetings: Minutes, Rate Decisions & Compensation Audit",
            description: "Continuously monitors official GST Council meeting minutes and agenda PDFs published on gstcouncil.gov.in, tracking tax rate changes, IGST settlement figures, and state compensation decisions.",
            jurisdiction: "Union of India",
            agency: "Goods and Services Tax (GST) Council",
            category: "budget",
            priority: 107,
        }),
    },
    ReleaseFeed {
        id: "indiabudget",
        name: "Union Budget documents and datasets",
        publisher: "Ministry of Finance (India Budget)",
        url: "https://www.indiabudget.gov.in/",
        extra_urls: &[],
        kind: "html_pdfs",
        category: "dataset",
        hosts: &["www.indiabudget.gov.in", "indiabudget.gov.in"],
        allowed_domains: &["www.indiabudget.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: true,
        auto_project: Some(AutoProjectMeta {
            slug: "union-budget-releases",
            title: "Union Budget & Economic Survey: Live Document Releases",
            description: "Continuously monitors official Union Budget documents, Demand for Grants PDFs, Finance Bills, and open spreadsheets published on www.indiabudget.gov.in for live line-item verification.",
            jurisdiction: "Union of India",
            agency: "Ministry of Finance, Government of India",
            category: "budget",
            priority: 108,
        }),
    },
    // =========================================================================
    // Wave-1 Verified State / UT GO, Finance & DIPR Feeds (Auto-listed)
    // =========================================================================
    ReleaseFeed {
        id: "tn-gos",
        name: "Tamil Nadu Government Orders (GOs)",
        publisher: "Government of Tamil Nadu",
        url: "https://www.tn.gov.in/go.php?dep_id=OQ==&year=MjAyNg==",
        extra_urls: &[
            "https://www.tn.gov.in/go.php?dep_id=MTE=&year=MjAyNg==",
            "https://www.tn.gov.in/go.php?dep_id=MjE=&year=MjAyNg==",
        ],
        kind: "tn_gos",
        category: "dataset",
        hosts: &["www.tn.gov.in", "tn.gov.in", TN_CMS_CDN_HOST],
        allowed_domains: &["www.tn.gov.in", TN_CMS_CDN_HOST],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "tamil-nadu-government-orders",
            title: "Tamil Nadu Government Orders (GOs): Finance, Health & Urban Spending",
            description: "Continuously monitors official English Government Orders published by the Government of Tamil Nadu (www.tn.gov.in / cms.tn.gov.in) across Finance, Health, and Municipal Administration, extracting sanctioned funds and public project approvals.",
            jurisdiction: "Tamil Nadu",
            agency: "Government of Tamil Nadu",
            category: "budget",
            priority: 110,
        }),
    },
    ReleaseFeed {
        id: "ap-finance-gos",
        name: "Andhra Pradesh Finance GOs and Budget",
        publisher: "Finance Department, Government of Andhra Pradesh",
        url: "https://apfinance.gov.in/",
        extra_urls: &[],
        kind: "html_pdfs",
        category: "dataset",
        hosts: &["apfinance.gov.in", "www.apfinance.gov.in", AP_FINANCE_CDN_HOST],
        allowed_domains: &["apfinance.gov.in", AP_FINANCE_CDN_HOST],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "andhra-pradesh-finance-gos",
            title: "Andhra Pradesh Finance GOs & Budget Release Orders",
            description: "Continuously tracks official English Finance Department Government Orders, Budget Release Orders (BROs), and fiscal circulars from apfinance.gov.in and its verified CloudFront distribution.",
            jurisdiction: "Andhra Pradesh",
            agency: "Finance Department, Government of Andhra Pradesh",
            category: "budget",
            priority: 111,
        }),
    },
    ReleaseFeed {
        id: "tripura-dipr",
        name: "Tripura DIPR English press releases",
        publisher: "Information & Cultural Affairs Dept, Government of Tripura",
        url: "https://ica.tripura.gov.in/press-release",
        extra_urls: &[],
        kind: "html_pdfs",
        category: "press",
        hosts: &["ica.tripura.gov.in"],
        allowed_domains: &["ica.tripura.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: true,
        auto_project: Some(AutoProjectMeta {
            slug: "tripura-government-releases",
            title: "Tripura Finance Notifications & Official Press Releases",
            description: "Continuously monitors official English notifications, fiscal circulars, and statistical releases published by the Tripura Finance Department (finance.tripura.gov.in) and Information & Cultural Affairs Department (ica.tripura.gov.in).",
            jurisdiction: "Tripura",
            agency: "Government of Tripura (Finance & ICA)",
            category: "budget",
            priority: 112,
        }),
    },
    ReleaseFeed {
        id: "tripura-finance",
        name: "Tripura Finance notifications",
        publisher: "Finance Department, Government of Tripura",
        url: "https://finance.tripura.gov.in/notifications",
        extra_urls: &[],
        kind: "html_pdfs",
        category: "dataset",
        hosts: &["finance.tripura.gov.in"],
        allowed_domains: &["finance.tripura.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "tripura-government-releases",
            title: "Tripura Finance Notifications & Official Press Releases",
            description: "Continuously monitors official English notifications, fiscal circulars, and statistical releases published by the Tripura Finance Department (finance.tripura.gov.in) and Information & Cultural Affairs Department (ica.tripura.gov.in).",
            jurisdiction: "Tripura",
            agency: "Government of Tripura (Finance & ICA)",
            category: "budget",
            priority: 112,
        }),
    },
    ReleaseFeed {
        id: "meghalaya-notifications",
        name: "Meghalaya government notifications and finance",
        publisher: "Government of Meghalaya",
        url: "https://www.meghalaya.gov.in/meghalaya/index.php/notifications",
        extra_urls: &["https://megfinance.gov.in/"],
        kind: "meghalaya_html",
        category: "dataset",
        hosts: &[
            "www.meghalaya.gov.in",
            "meghalaya.gov.in",
            "megfinance.gov.in",
            "www.megfinance.gov.in",
        ],
        allowed_domains: &[
            "www.meghalaya.gov.in",
            "meghalaya.gov.in",
            "megfinance.gov.in",
        ],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "meghalaya-government-notifications",
            title: "Meghalaya Official Notifications, Debt Strategy & Budget Documents",
            description: "Continuously tracks official English notifications and circulars on www.meghalaya.gov.in alongside Finance Department budget speeches and debt management reports on megfinance.gov.in.",
            jurisdiction: "Meghalaya",
            agency: "Government of Meghalaya",
            category: "budget",
            priority: 113,
        }),
    },
    ReleaseFeed {
        id: "haryana-finance",
        name: "Haryana Finance budget and state orders",
        publisher: "Finance Department, Government of Haryana",
        url: "https://finhry.gov.in/budget-2026-27/",
        extra_urls: &["https://www.haryana.gov.in/document-category/notifications-and-orders/"],
        kind: "html_pdfs",
        category: "dataset",
        hosts: &[
            "finhry.gov.in",
            "www.finhry.gov.in",
            "www.haryana.gov.in",
            "haryana.gov.in",
            S3WAAS_CDN_HOST,
        ],
        allowed_domains: &["finhry.gov.in", "www.haryana.gov.in", S3WAAS_CDN_HOST],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "haryana-finance-and-orders",
            title: "Haryana State Budget & Official Government Orders",
            description: "Continuously monitors Haryana Finance Department budget documents (finhry.gov.in) and official state notifications/orders (www.haryana.gov.in) hosted on NIC S3WaaS.",
            jurisdiction: "Haryana",
            agency: "Finance Department, Government of Haryana",
            category: "budget",
            priority: 114,
        }),
    },
    ReleaseFeed {
        id: "mizoram-dipr",
        name: "Mizoram DIPR English press releases",
        publisher: "Information & Public Relations Dept, Government of Mizoram",
        url: "https://dipr.mizoram.gov.in/category/english-press-releases",
        extra_urls: &[],
        kind: "mizoram_html",
        category: "press",
        hosts: &["dipr.mizoram.gov.in"],
        allowed_domains: &["dipr.mizoram.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: true,
        auto_project: Some(AutoProjectMeta {
            slug: "mizoram-dipr-releases",
            title: "Mizoram Official DIPR Releases: Public Projects & Allocations",
            description: "Continuously monitors official English DIPR releases from dipr.mizoram.gov.in, surfacing project completion figures, fiscal grants, and state regulatory advisories.",
            jurisdiction: "Mizoram",
            agency: "Information & Public Relations Dept, Government of Mizoram",
            category: "disclosure",
            priority: 115,
        }),
    },
    ReleaseFeed {
        id: "rajasthan-finance",
        name: "Rajasthan Finance budget and rules",
        publisher: "Finance Department, Government of Rajasthan",
        url: "https://finance.rajasthan.gov.in/",
        extra_urls: &[],
        kind: "html_pdfs",
        category: "dataset",
        hosts: &["finance.rajasthan.gov.in"],
        allowed_domains: &["finance.rajasthan.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "rajasthan-finance-releases",
            title: "Rajasthan Finance Department: Budget Manuals, Rules & Circulars",
            description: "Continuously monitors official English Finance Department PDFs, budget manuals, and fiscal rules published on finance.rajasthan.gov.in.",
            jurisdiction: "Rajasthan",
            agency: "Finance Department, Government of Rajasthan",
            category: "budget",
            priority: 116,
        }),
    },
    ReleaseFeed {
        id: "sikkim-dipr",
        name: "Sikkim IPR bulletins and publications",
        publisher: "Information & Public Relations Dept, Government of Sikkim",
        url: "https://ipr.sikkim.gov.in/",
        extra_urls: &[],
        kind: "html_pdfs",
        category: "press",
        hosts: &["ipr.sikkim.gov.in"],
        allowed_domains: &["ipr.sikkim.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: true,
        auto_project: Some(AutoProjectMeta {
            slug: "sikkim-ipr-releases",
            title: "Sikkim IPR Bulletins & Official State Publications",
            description: "Continuously monitors official English bulletins, almanacs, and government documents published by the Information & Public Relations Department of Sikkim (ipr.sikkim.gov.in).",
            jurisdiction: "Sikkim",
            agency: "Information & Public Relations Dept, Government of Sikkim",
            category: "disclosure",
            priority: 117,
        }),
    },
    ReleaseFeed {
        id: "wb-state",
        name: "West Bengal official notices and reports",
        publisher: "Government of West Bengal",
        url: "https://wb.gov.in/",
        extra_urls: &[],
        kind: "html_pdfs",
        category: "dataset",
        hosts: &["wb.gov.in", "www.wb.gov.in"],
        allowed_domains: &["wb.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "west-bengal-state-releases",
            title: "West Bengal Official Portal: Scheme Reports & Public Notices",
            description: "Continuously monitors official English reports, status bulletins, and government notices published as direct PDFs on wb.gov.in.",
            jurisdiction: "West Bengal",
            agency: "Government of West Bengal",
            category: "disclosure",
            priority: 118,
        }),
    },
    ReleaseFeed {
        id: "ladakh-press",
        name: "UT Ladakh official orders and press releases",
        publisher: "Administration of Union Territory of Ladakh",
        url: "https://ladakh.gov.in/",
        extra_urls: &["https://ladakh.gov.in/press-release/"],
        kind: "html_pdfs",
        category: "dataset",
        hosts: &["ladakh.gov.in", "www.ladakh.gov.in", S3WAAS_CDN_HOST],
        allowed_domains: &["ladakh.gov.in", S3WAAS_CDN_HOST],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "ladakh-ut-orders-and-releases",
            title: "UT Ladakh Administration: Official Orders & Press Releases",
            description: "Continuously monitors official English orders, audit review notifications, and press release PDFs published by the UT Administration of Ladakh (ladakh.gov.in / S3WaaS).",
            jurisdiction: "Ladakh (UT)",
            agency: "Administration of Union Territory of Ladakh",
            category: "disclosure",
            priority: 119,
        }),
    },
    ReleaseFeed {
        id: "jk-orders",
        name: "Jammu & Kashmir official orders and DIPR documents",
        publisher: "Government of Jammu & Kashmir",
        url: "https://dipr.jk.gov.in/",
        extra_urls: &["https://jkgad.nic.in/En/StatutoryOrders.aspx"],
        kind: "html_pdfs",
        category: "audit",
        hosts: &["dipr.jk.gov.in", "jkgad.nic.in"],
        allowed_domains: &["jkgad.nic.in", "dipr.jk.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
        auto_project: Some(AutoProjectMeta {
            slug: "jammu-kashmir-orders-and-releases",
            title: "Jammu & Kashmir Official Orders, Policies & DIPR Documents",
            description: "Continuously monitors official English government orders, statutory circulars, and policy PDFs published on dipr.jk.gov.in and jkgad.nic.in.",
            jurisdiction: "Jammu & Kashmir (UT)",
            agency: "Government of Jammu & Kashmir",
            category: "audit",
            priority: 120,
        }),
    },
];

fn find_feed(feed_id: &str) -> Option<&'static ReleaseFeed> {
    FEEDS.iter().find(|f| f.id == feed_id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseItem {
    pub id: String,
    pub feed_id: String,
    pub category: String,
    pub title: String,
    pub url: String,
    pub publisher: String,
    pub published_at: Option<String>,
}

impl ReleaseItem {
    pub fn compute_id(url: &str) -> String {
        compute_sha256(url.as_bytes()).chars().take(24).collect()
    }
}

#[derive(Debug, Clone, Default)]
pub struct FeedScanResult {
    pub feed_id: String,
    pub items: Vec<ReleaseItem>,
    pub error: Option<String>,
    pub partial_error: Option<String>,
    pub failed_pages: usize,
    pub skipped: bool,
    pub not_modified: bool,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct FeedConditionalHeaders {
    etag: Option<String>,
    last_modified: Option<String>,
}

enum ConditionalFetchResult {
    NotModified {
        etag: Option<String>,
        last_modified: Option<String>,
    },
    Modified {
        bytes: Vec<u8>,
        final_url: String,
        etag: Option<String>,
        last_modified: Option<String>,
    },
}

fn sanitize_http_validator(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty()
        || s.len() > 256
        || s.bytes()
            .any(|b| b < 0x20 || b == 0x7F || b == b'\r' || b == b'\n')
    {
        return None;
    }
    Some(s.to_string())
}

static TAG_RE: OnceLock<Regex> = OnceLock::new();
static WS_RE: OnceLock<Regex> = OnceLock::new();
static BILL_RE: OnceLock<Regex> = OnceLock::new();
static DATA_RE: OnceLock<Regex> = OnceLock::new();
static BRACKETED_RE: OnceLock<Regex> = OnceLock::new();
static CAG_ANCHOR_RE: OnceLock<Regex> = OnceLock::new();
static HTML_ANCHOR_RE: OnceLock<Regex> = OnceLock::new();
static ATTR_HREF_RE: OnceLock<Regex> = OnceLock::new();
static ATTR_ARIA_LABEL_RE: OnceLock<Regex> = OnceLock::new();
static ATTR_TITLE_RE: OnceLock<Regex> = OnceLock::new();
static TR_RE: OnceLock<Regex> = OnceLock::new();
static TD_RE: OnceLock<Regex> = OnceLock::new();
static LI_RE: OnceLock<Regex> = OnceLock::new();
static TN_GO_BLOCK_RE: OnceLock<Regex> = OnceLock::new();
static MEGHALAYA_TITLE_RE: OnceLock<Regex> = OnceLock::new();
static MEGHALAYA_DATE_RE: OnceLock<Regex> = OnceLock::new();
static SEBI_TITLE_ATTR_RE: OnceLock<Regex> = OnceLock::new();
static SEBI_COMMENT_LINK_RE: OnceLock<Regex> = OnceLock::new();
static ARIA_OPENS_SUFFIX_RE: OnceLock<Regex> = OnceLock::new();
static ARIA_SIZE_SUFFIX_RE: OnceLock<Regex> = OnceLock::new();
static SECRET_QUERY_RE: OnceLock<Regex> = OnceLock::new();
static TELEGRAM_BOT_PATH_RE: OnceLock<Regex> = OnceLock::new();
static DISCORD_WEBHOOK_RE: OnceLock<Regex> = OnceLock::new();
static URL_USERINFO_RE: OnceLock<Regex> = OnceLock::new();

fn secret_query_re() -> &'static Regex {
    SECRET_QUERY_RE.get_or_init(|| {
        Regex::new(r#"(?i)([?&](?:api[-_]?key|key|token|access_token|secret|auth)=)[^&\s"'<>]+"#)
            .expect("regex")
    })
}

fn telegram_bot_path_re() -> &'static Regex {
    TELEGRAM_BOT_PATH_RE
        .get_or_init(|| Regex::new(r"(?i)(/bot)[0-9]{5,16}:[A-Za-z0-9_-]{10,}").expect("regex"))
}

fn discord_webhook_re() -> &'static Regex {
    DISCORD_WEBHOOK_RE.get_or_init(|| {
        Regex::new(r#"(?i)(discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d+/)[^\s"'<>/?#]+"#)
            .expect("regex")
    })
}

fn url_userinfo_re() -> &'static Regex {
    URL_USERINFO_RE.get_or_init(|| Regex::new(r"(?i)(https?://)[^@\s/]+@").expect("regex"))
}

/// Strip feed API keys, Discord webhook tokens, Telegram bot tokens, URL userinfo,
/// and any explicit secret values from an error or diagnostic message before storage or logging.
pub fn redact_release_secrets(raw: &str, extra_secrets: &[&str]) -> String {
    let mut out = raw.to_string();
    for secret in extra_secrets {
        let s = secret.trim();
        if s.len() >= 4 {
            out = out.replace(s, "[REDACTED]");
        }
    }
    out = secret_query_re()
        .replace_all(&out, "${1}[REDACTED]")
        .into_owned();
    out = telegram_bot_path_re()
        .replace_all(&out, "${1}[REDACTED]")
        .into_owned();
    out = discord_webhook_re()
        .replace_all(&out, "${1}[REDACTED]")
        .into_owned();
    out = url_userinfo_re()
        .replace_all(&out, "${1}[REDACTED]@")
        .into_owned();
    let trimmed = out.trim();
    if trimmed.chars().count() > 400 {
        let mut cut: String = trimmed.chars().take(399).collect();
        cut.push('…');
        cut
    } else {
        trimmed.to_string()
    }
}

/// Convert a `reqwest::Error` to a safe message with the request URL stripped via `without_url()`
/// and all credentials/tokens redacted.
pub fn sanitize_reqwest_error(err: reqwest::Error, extra_secrets: &[&str]) -> String {
    let stripped = err.without_url().to_string();
    redact_release_secrets(&stripped, extra_secrets)
}

fn tag_re() -> &'static Regex {
    TAG_RE.get_or_init(|| Regex::new(r"<[^>]+>").expect("regex"))
}
fn ws_re() -> &'static Regex {
    WS_RE.get_or_init(|| Regex::new(r"\s+").expect("regex"))
}
fn bill_re() -> &'static Regex {
    BILL_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(bill|bills|act,?\s+20\d\d|ordinance)\b|विधेयक|अधिनियम|अध्यादेश")
            .expect("regex")
    })
}
fn data_re() -> &'static Regex {
    DATA_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(index|indices|data|dataset|statistics|statistical|survey|estimates?|gdp|inflation|cpi|wpi|iip|census|bulletin)\b|सूचकांक|आंकड़े|आँकड़े|सर्वेक्षण",
        )
        .expect("regex")
    })
}
fn bracketed_re() -> &'static Regex {
    BRACKETED_RE.get_or_init(|| Regex::new(r"\([^()]*\)|\[[^\[\]]*\]").expect("regex"))
}
fn cag_anchor_re() -> &'static Regex {
    CAG_ANCHOR_RE.get_or_init(|| {
        Regex::new(
            r#"(?is)<a\s+[^>]*href=["']([^"']+/audit-report/details/\d+[^"']*)["'][^>]*>(.*?)</a\s*>"#,
        )
        .expect("regex")
    })
}
fn html_anchor_re() -> &'static Regex {
    HTML_ANCHOR_RE.get_or_init(|| Regex::new(r#"(?is)<a\s+([^>]*?)>(.*?)</a\s*>"#).expect("regex"))
}
fn attr_href_re() -> &'static Regex {
    ATTR_HREF_RE
        .get_or_init(|| Regex::new(r#"(?i)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')"#).expect("regex"))
}
fn attr_aria_label_re() -> &'static Regex {
    ATTR_ARIA_LABEL_RE.get_or_init(|| {
        Regex::new(r#"(?i)\baria-label\s*=\s*(?:"([^"]*)"|'([^']*)')"#).expect("regex")
    })
}
fn attr_title_re() -> &'static Regex {
    ATTR_TITLE_RE
        .get_or_init(|| Regex::new(r#"(?i)\btitle\s*=\s*(?:"([^"]*)"|'([^']*)')"#).expect("regex"))
}
fn tr_re() -> &'static Regex {
    TR_RE.get_or_init(|| Regex::new(r"(?is)<tr\b[^>]*>(.*?)</tr>").expect("regex"))
}
fn td_re() -> &'static Regex {
    TD_RE.get_or_init(|| Regex::new(r"(?is)<td\b[^>]*>(.*?)</td>").expect("regex"))
}
fn li_re() -> &'static Regex {
    LI_RE.get_or_init(|| Regex::new(r"(?is)<li\b[^>]*>(.*?)</li>").expect("regex"))
}
fn tn_go_block_re() -> &'static Regex {
    TN_GO_BLOCK_RE.get_or_init(|| {
        Regex::new(
            r#"(?is)<h4[^>]*class=["'][^"']*event-name[^"']*["'][^>]*>.*?<a[^>]*href=["']([^"']+\.pdf[^"']*)["'][^>]*>(.*?)</a\s*>.*?</h4>\s*<p[^>]*class=["'][^"']*event-detail[^"']*["'][^>]*>(.*?)</p>"#,
        )
        .expect("regex")
    })
}
fn meghalaya_title_re() -> &'static Regex {
    MEGHALAYA_TITLE_RE.get_or_init(|| {
        Regex::new(r"(?is)views-field-title[^>]*>.*?<a[^>]*>(.*?)</a\s*>").expect("regex")
    })
}
fn meghalaya_date_re() -> &'static Regex {
    MEGHALAYA_DATE_RE
        .get_or_init(|| Regex::new(r"(?is)Date\s+of\s+Released\s*:\s*([^<]+)").expect("regex"))
}
fn sebi_title_attr_re() -> &'static Regex {
    SEBI_TITLE_ATTR_RE.get_or_init(|| Regex::new(r#"(?is)\btitle\s*=\s*"([^"<]+)"#).expect("regex"))
}
fn sebi_comment_link_re() -> &'static Regex {
    SEBI_COMMENT_LINK_RE.get_or_init(|| {
        Regex::new(r"(?is)<a\b[^>]*PublicCommentAction[^>]*>.*?</a\s*>").expect("regex")
    })
}
fn aria_opens_suffix_re() -> &'static Regex {
    ARIA_OPENS_SUFFIX_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\s*[,\-–—]?\s*opens\s+in\s+(?:a\s+)?new\s+(?:tab|window)\s*)+$")
            .expect("regex")
    })
}
fn aria_size_suffix_re() -> &'static Regex {
    ARIA_SIZE_SUFFIX_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\s*[\-–—]\s*)?(?:\(\s*\d+(?:\.\d+)?\s*[KMGT]?B\s*\)|\bPDF\s+\d+(?:\.\d+)?\s*[KMGT]?B\b)\s*$",
        )
        .expect("regex")
    })
}

fn decode_numeric_html_entities(input: &str) -> String {
    if !input.contains("&#") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' && i + 2 < bytes.len() && bytes[i + 1] == b'#' {
            let max_end = (i + 12).min(bytes.len());
            if let Some(rel_semi) = bytes[i + 2..max_end].iter().position(|&b| b == b';') {
                let spec = &input[i + 2..i + 2 + rel_semi];
                let parsed = if let Some(hex_digits) =
                    spec.strip_prefix('x').or_else(|| spec.strip_prefix('X'))
                {
                    (!hex_digits.is_empty() && hex_digits.len() <= 6)
                        .then(|| u32::from_str_radix(hex_digits, 16).ok())
                        .flatten()
                } else {
                    (!spec.is_empty() && spec.len() <= 7)
                        .then(|| spec.parse::<u32>().ok())
                        .flatten()
                };
                if let Some(cp) = parsed {
                    if cp != 0 && cp != 0xFFFE && cp != 0xFFFF {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            i = i + 2 + rel_semi + 1;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decode_named_html_entities_except_amp(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
        .replace("&ndash;", "–")
        .replace("&mdash;", "—")
        .replace("&rsquo;", "'")
        .replace("&lsquo;", "'")
        .replace("&rdquo;", "\"")
        .replace("&ldquo;", "\"")
        .replace("&hellip;", "…")
}

fn strip_invisible_and_control_chars(input: &str, controls_to_space: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(
            ch,
            '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' | '\u{00ad}'
        ) {
            continue;
        }
        if ch.is_control() {
            if controls_to_space && matches!(ch, '\t' | '\n' | '\r') {
                out.push(' ');
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// Decode HTML attribute values (notably `href` query params like `&amp;lang=1`),
/// always decoding `&amp;` LAST to prevent double-unescaping.
fn decode_html_attr(raw: &str) -> String {
    let numeric = decode_numeric_html_entities(raw);
    let named = decode_named_html_entities_except_amp(&numeric);
    let unescaped = named.replace("&amp;", "&");
    strip_invisible_and_control_chars(&unescaped, false)
        .trim()
        .to_string()
}

fn finalize_clean_text(raw_decoded: &str) -> String {
    let stripped_inv = strip_invisible_and_control_chars(raw_decoded, true);
    let collapsed = ws_re().replace_all(&stripped_inv, " ");
    let scrubbed = scrub_pii(collapsed.trim());
    scrubbed
        .chars()
        .take(MAX_TITLE_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

fn clean_text(raw: &str) -> String {
    let stripped_tags = tag_re().replace_all(raw, " ");
    // Decode numeric & named HTML entities BEFORE `&amp;` so double-encoded HTML tags
    // (`&amp;lt;tag&amp;gt;`) decode to `&lt;tag&gt;` rather than literal `<tag>` after
    // `tag_re()` ran, and strip zero-width/control chars AFTER decoding `&#8203;` etc.
    let numeric = decode_numeric_html_entities(&stripped_tags);
    let named = decode_named_html_entities_except_amp(&numeric);
    let unescaped = named.replace("&amp;", "&");
    finalize_clean_text(&unescaped)
}

fn script_word_counts(text: &str) -> (usize, usize) {
    let mut english_words = 0usize;
    let mut other_words = 0usize;
    let mut word: Vec<char> = Vec::new();

    let close = |w: &mut Vec<char>, eng: &mut usize, oth: &mut usize| {
        if w.is_empty() {
            return;
        }
        if (w[0] as u32) < 0x0250 {
            if w.iter().any(|c| c.is_lowercase()) {
                *eng += 1;
            }
        } else {
            *oth += 1;
        }
        w.clear();
    };

    for ch in text.chars() {
        if ch.is_alphabetic() {
            word.push(ch);
        } else if !word.is_empty()
            && !ch.is_whitespace()
            && !ch.is_ascii_punctuation()
            && !ch.is_numeric()
        {
            // Combining marks (e.g. Indic matras) stay attached to the current word
            word.push(ch);
        } else {
            close(&mut word, &mut english_words, &mut other_words);
        }
    }
    close(&mut word, &mut english_words, &mut other_words);
    (english_words, other_words)
}

/// Word-based English title filter (matching Python release_language_rule v1 / migration v27).
pub fn is_english_title(title: &str) -> bool {
    let (_, oth_all) = script_word_counts(title);
    if oth_all == 0 {
        return true;
    }
    let outside = bracketed_re().replace_all(title, " ");
    let (eng_out, oth_out) = script_word_counts(&outside);
    if oth_out == 0 {
        return eng_out >= 1;
    }
    eng_out > oth_out
}

fn classify(feed: &ReleaseFeed, title: &str) -> String {
    if feed.classify_titles {
        if bill_re().is_match(title) {
            return "bill".to_string();
        }
        if matches!(feed.category, "press" | "regulation") && data_re().is_match(title) {
            return "dataset".to_string();
        }
    }
    feed.category.to_string()
}

fn clean_link(raw: &str, base: &str, feed: &ReleaseFeed) -> Option<String> {
    let mut href = raw.trim();
    if href.is_empty() {
        return None;
    }
    let href_low = href.to_ascii_lowercase();
    if href.starts_with('#')
        || href_low.starts_with("javascript:")
        || href_low.starts_with("mailto:")
        || href_low.starts_with("tel:")
    {
        return None;
    }
    // Some RSS feeds (notably SEBI) emit malformed absolute URLs with 1+ leading slashes,
    // e.g. `/https://www.sebi.gov.in/...` or `//https://www.sebi.gov.in/...`; strip leading slashes before scheme.
    let stripped = href.trim_start_matches('/');
    let stripped_low = stripped.to_ascii_lowercase();
    if stripped_low.starts_with("https://") || stripped_low.starts_with("http://") {
        href = stripped;
    }
    let base_url = Url::parse(base).ok()?;
    let mut joined = base_url.join(href).ok()?;

    // Unwrap double-origin URLs emitted by feeds like SEBI RSS, e.g.:
    // `https://www.sebi.gov.in/https://www.sebi.gov.in/sebi_data/attachdocs/...pdf`
    for _ in 0..3 {
        let after_authority = &joined[url::Position::BeforePath..];
        let trimmed_path = after_authority.trim_start_matches('/');
        let low = trimmed_path.to_ascii_lowercase();
        if low.starts_with("https://") || low.starts_with("http://") {
            if let Ok(inner) = Url::parse(trimmed_path) {
                joined = inner;
                continue;
            }
        }
        break;
    }

    // Canonicalize bare `sebi.gov.in` -> `www.sebi.gov.in` (bare host 301-redirects /robots.txt to `/`).
    if joined
        .host_str()
        .is_some_and(|h| h.trim_end_matches('.').eq_ignore_ascii_case("sebi.gov.in"))
    {
        let _ = joined.set_host(Some("www.sebi.gov.in"));
    }

    let mut url_str = joined.to_string();
    if let Some(rest) = url_str.strip_prefix("http://") {
        url_str = format!("https://{rest}");
    }
    let safe = validate_safe_http_url_opts(&url_str, true, false, 2048).ok()?;
    let parsed = Url::parse(&safe).ok()?;
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !feed.hosts.iter().any(|h| *h == host) {
        return None;
    }
    if let Some(excl) = feed.exclude_pattern {
        let excl_low = excl.to_ascii_lowercase();
        let mut check_variants = vec![
            safe.to_ascii_lowercase().replace('\\', "/"),
            parsed.path().to_ascii_lowercase().replace('\\', "/"),
        ];
        // Iteratively percent-decode URL and path (up to 3 passes) so single- or
        // double-encoded path segments like `/%65nforcement/` or `/%2565nforcement/`
        // cannot bypass DPDP exclusion filters (VB-M44).
        let mut cur_url = safe.clone();
        let mut cur_path = parsed.path().to_string();
        for _ in 0..3 {
            let dec_url = percent_encoding::percent_decode_str(&cur_url)
                .decode_utf8_lossy()
                .into_owned();
            let dec_path = percent_encoding::percent_decode_str(&cur_path)
                .decode_utf8_lossy()
                .into_owned();
            let changed = dec_url != cur_url || dec_path != cur_path;
            check_variants.push(dec_url.to_ascii_lowercase().replace('\\', "/"));
            check_variants.push(dec_path.to_ascii_lowercase().replace('\\', "/"));
            cur_url = dec_url;
            cur_path = dec_path;
            if !changed {
                break;
            }
        }
        if check_variants.iter().any(|v| v.contains(&excl_low)) {
            return None;
        }
    }
    Some(safe)
}

/// Parse common official Indian portal date strings into RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
fn parse_release_date(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(
            dt.with_timezone(&Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        );
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
        return Some(
            dt.with_timezone(&Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        );
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(
                ndt.and_utc()
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            );
        }
    }
    for fmt in [
        "%Y-%m-%d",
        "%d.%m.%Y",
        "%d/%m/%Y",
        "%d-%m-%Y",
        "%b %d, %Y",
        "%B %d, %Y",
        "%d %b %Y",
        "%d %B %Y",
        "%d %b, %Y",
        "%d %B, %Y",
    ] {
        if let Ok(nd) = NaiveDate::parse_from_str(trimmed, fmt) {
            if let Some(ndt) = nd.and_hms_opt(0, 0, 0) {
                return Some(
                    ndt.and_utc()
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                );
            }
        }
    }
    None
}

fn extract_attr(attrs: &str, re: &Regex) -> Option<String> {
    re.captures(attrs).and_then(|c| {
        c.get(1)
            .or_else(|| c.get(2))
            .map(|m| decode_html_attr(m.as_str()))
            .filter(|s| !s.is_empty())
    })
}

fn clean_aria_label_title(raw: &str) -> String {
    let mut s = clean_text(raw);
    for prefix in [
        "Download PDF for ",
        "Download file for ",
        "Download ",
        "View, ",
        "View ",
    ] {
        if let Some(rest) = s
            .get(..prefix.len())
            .filter(|head| head.eq_ignore_ascii_case(prefix))
            .map(|_| &s[prefix.len()..])
        {
            s = rest.trim().to_string();
            break;
        }
    }
    s = aria_opens_suffix_re().replace(&s, "").trim().to_string();
    s = aria_size_suffix_re().replace(&s, "").trim().to_string();
    s = aria_opens_suffix_re().replace(&s, "").trim().to_string();
    s.trim_end_matches(&['-', '–', '—', ',', ' '][..])
        .trim()
        .to_string()
}

fn is_generic_anchor_text(text: &str) -> bool {
    let low = text.trim().to_ascii_lowercase();
    if low.len() < 6 {
        return true;
    }
    if matches!(
        low.as_str(),
        "download" | "view" | "pdf" | "click here" | "read more" | "more" | "open" | "view pdf"
    ) {
        return true;
    }
    low.starts_with("download (")
        || low.starts_with("download(")
        || low.starts_with("pdf/")
        || low.starts_with("view (")
        || low.starts_with("click here")
}

fn is_external_link_warning(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    low.contains("external website")
        || low.contains("click ok to continue")
        || low.contains("opens in a new window")
        || low.contains("opens in new tab")
}

fn has_downloadable_doc_ext(href: &str) -> bool {
    let without_frag = href.split('#').next().unwrap_or(href);
    let path_only = without_frag.split('?').next().unwrap_or(without_frag);
    let low = path_only.trim().to_ascii_lowercase();
    [".pdf", ".xlsx", ".xls", ".csv", ".zip"]
        .iter()
        .any(|ext| low.ends_with(ext))
}

fn title_from_doc_filename(url: &str) -> String {
    let Ok(parsed) = Url::parse(url) else {
        return String::new();
    };
    let seg = parsed
        .path_segments()
        .and_then(|mut s| s.next_back())
        .unwrap_or("");
    let decoded = percent_encoding::percent_decode_str(seg).decode_utf8_lossy();
    let stem = decoded.rsplit_once('.').map(|(s, _)| s).unwrap_or(&decoded);
    clean_text(&stem.replace(['_', '-'], " "))
}

fn bytes_contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

fn extract_link_href_and_rel(
    e: &quick_xml::events::BytesStart<'_>,
) -> (Option<String>, Option<String>) {
    let mut href: Option<String> = None;
    let mut rel: Option<String> = None;
    for attr in e.attributes().flatten() {
        let key = attr.key.as_ref();
        if key == b"href" {
            let val = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| String::from_utf8_lossy(&attr.value).into_owned());
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                href = Some(trimmed.to_string());
            }
        } else if key == b"rel" {
            let val = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| String::from_utf8_lossy(&attr.value).into_owned());
            rel = Some(val.trim().to_ascii_lowercase());
        }
    }
    (href, rel)
}

fn adopt_atom_link(
    link: &mut String,
    link_is_alternate: &mut bool,
    href: String,
    rel: Option<&str>,
) {
    let is_preferred = rel.is_none_or(|r| r.is_empty() || r == "alternate");
    if is_preferred && !*link_is_alternate {
        *link = href;
        *link_is_alternate = true;
    } else if link.is_empty() {
        *link = href;
    }
}

fn escape_bare_xml_ampersands(body: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if !body.contains(&b'&') {
        return std::borrow::Cow::Borrowed(body);
    }
    let mut out = Vec::with_capacity(body.len() + 32);
    let mut i = 0usize;
    while i < body.len() {
        if body[i..].starts_with(b"<![CDATA[") {
            if let Some(rel_end) = body[i + 9..].windows(3).position(|w| w == b"]]>") {
                let end = i + 9 + rel_end + 3;
                out.extend_from_slice(&body[i..end]);
                i = end;
                continue;
            }
        }
        if body[i] == b'&' {
            let max_end = (i + 18).min(body.len());
            let valid_ref = body[i + 1..max_end]
                .iter()
                .position(|&b| b == b';')
                .is_some_and(|rel_semi| {
                    let spec = &body[i + 1..i + 1 + rel_semi];
                    if spec.is_empty() {
                        return false;
                    }
                    if spec[0] == b'#' {
                        let rest = &spec[1..];
                        if rest.starts_with(b"x") || rest.starts_with(b"X") {
                            let hex = &rest[1..];
                            !hex.is_empty()
                                && hex.len() <= 6
                                && hex.iter().all(|b| b.is_ascii_hexdigit())
                        } else {
                            !rest.is_empty()
                                && rest.len() <= 7
                                && rest.iter().all(|b| b.is_ascii_digit())
                        }
                    } else {
                        spec[0].is_ascii_alphabetic()
                            && spec.len() <= 16
                            && spec
                                .iter()
                                .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                    }
                });
            if valid_ref {
                out.push(b'&');
            } else {
                out.extend_from_slice(b"&amp;");
            }
            i += 1;
        } else {
            out.push(body[i]);
            i += 1;
        }
    }
    std::borrow::Cow::Owned(out)
}

fn resolve_rss_general_ref(name: &str) -> String {
    if let Some(resolved) = quick_xml::escape::resolve_xml_entity(name) {
        return resolved.to_string();
    }
    match name {
        "nbsp" => " ".to_string(),
        "ndash" => "–".to_string(),
        "mdash" => "—".to_string(),
        "rsquo" | "lsquo" => "'".to_string(),
        "rdquo" | "ldquo" => "\"".to_string(),
        "hellip" => "…".to_string(),
        "copy" => "©".to_string(),
        "reg" => "®".to_string(),
        "trade" => "™".to_string(),
        other => format!("&{other};"),
    }
}

pub fn parse_rss(body: &[u8], feed: &ReleaseFeed) -> Result<Vec<ReleaseItem>, String> {
    parse_rss_with_base(body, feed.url, feed)
}

pub fn parse_rss_with_base(
    body: &[u8],
    base_url: &str,
    feed: &ReleaseFeed,
) -> Result<Vec<ReleaseItem>, String> {
    // HC-13: Scan full buffer case-insensitively without allocating a 3 MB lowercase string
    // and without a 4 KB bypass window for `<!DOCTYPE`.
    if bytes_contains_ascii_ci(body, b"<!doctype") || bytes_contains_ascii_ci(body, b"<!entity") {
        return Err("feed declares a DOCTYPE/ENTITY; refusing to parse".to_string());
    }
    let sanitized = escape_bare_xml_ampersands(body);
    let mut reader = Reader::from_reader(sanitized.as_ref());
    // VB-M45: Do NOT set `trim_text(true)` — trimming each XML text node collapses spaces
    // around entity references like `Finance &amp; Planning` -> `Finance&Planning`.
    let mut buf = Vec::new();
    let mut in_item = false;
    // Track `(is_default_or_atom_ns, is_unprefixed, local_name)` on the tag stack so foreign
    // extension tags (e.g. `<media:title>`, `<dc:title>`) never overwrite canonical fields.
    let mut tag_stack: Vec<(bool, bool, String)> = Vec::new();
    let mut title = String::new();
    let mut link = String::new();
    let mut link_is_alternate = false;
    let mut current_link_has_href = false;
    let mut current_link_text = String::new();
    let mut rss_pub_date = String::new();
    let mut atom_published = String::new();
    let mut atom_updated = String::new();
    let mut items = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let prefix = e.name().prefix().map(|p| p.as_ref().to_ascii_lowercase());
                let is_unprefixed = prefix.is_none();
                let is_atom_or_default = is_unprefixed || prefix.as_deref() == Some(b"atom");
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if !in_item && is_atom_or_default && (name == "item" || name == "entry") {
                    in_item = true;
                    tag_stack.clear();
                    title.clear();
                    link.clear();
                    link_is_alternate = false;
                    current_link_has_href = false;
                    current_link_text.clear();
                    rss_pub_date.clear();
                    atom_published.clear();
                    atom_updated.clear();
                } else if in_item {
                    tag_stack.push((is_atom_or_default, is_unprefixed, name.clone()));
                    // Only capture direct-child `<link href="...">` (or `<atom:link>` when not rel="self").
                    if tag_stack.len() == 1 && is_atom_or_default && name == "link" {
                        current_link_text.clear();
                        let (href_opt, rel_opt) = extract_link_href_and_rel(&e);
                        let skip_prefixed_self =
                            !is_unprefixed && rel_opt.as_deref() == Some("self");
                        if let Some(href) = href_opt {
                            current_link_has_href = true;
                            if !skip_prefixed_self {
                                adopt_atom_link(
                                    &mut link,
                                    &mut link_is_alternate,
                                    href,
                                    rel_opt.as_deref(),
                                );
                            }
                        } else {
                            current_link_has_href = false;
                        }
                    }
                }
            }
            Ok(Event::Empty(e)) if in_item => {
                let prefix = e.name().prefix().map(|p| p.as_ref().to_ascii_lowercase());
                let is_unprefixed = prefix.is_none();
                let is_atom_or_default = is_unprefixed || prefix.as_deref() == Some(b"atom");
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if tag_stack.is_empty() && is_atom_or_default && name == "link" {
                    let (href_opt, rel_opt) = extract_link_href_and_rel(&e);
                    let skip_prefixed_self = !is_unprefixed && rel_opt.as_deref() == Some("self");
                    if let Some(href) = href_opt {
                        if !skip_prefixed_self {
                            adopt_atom_link(
                                &mut link,
                                &mut link_is_alternate,
                                href,
                                rel_opt.as_deref(),
                            );
                        }
                    }
                }
            }
            Ok(Event::Text(e)) if in_item && tag_stack.len() == 1 => {
                let Some((is_atom_or_default, is_unprefixed, tag)) = tag_stack.last() else {
                    buf.clear();
                    continue;
                };
                let txt = e.decode().map(|c| c.into_owned()).unwrap_or_default();
                match tag.as_str() {
                    // VB2-AWD-M15 / HR-13: Accept both unprefixed and `atom:`-prefixed title,
                    // published, and updated elements while excluding foreign prefixes (media:/dc:).
                    "title" if *is_atom_or_default => title.push_str(&txt),
                    "link" if *is_atom_or_default && !current_link_has_href => {
                        current_link_text.push_str(&txt);
                    }
                    "pubdate" if *is_unprefixed => rss_pub_date.push_str(&txt),
                    "published" if *is_atom_or_default => atom_published.push_str(&txt),
                    "updated" if *is_atom_or_default => atom_updated.push_str(&txt),
                    _ => {}
                }
            }
            Ok(Event::GeneralRef(e)) if in_item && tag_stack.len() == 1 => {
                let Some((is_atom_or_default, is_unprefixed, tag)) = tag_stack.last() else {
                    buf.clear();
                    continue;
                };
                let txt = if let Ok(Some(ch)) = e.resolve_char_ref() {
                    ch.to_string()
                } else if let Ok(name) = e.decode() {
                    resolve_rss_general_ref(&name)
                } else {
                    String::new()
                };
                match tag.as_str() {
                    "title" if *is_atom_or_default => title.push_str(&txt),
                    "link" if *is_atom_or_default && !current_link_has_href => {
                        current_link_text.push_str(&txt);
                    }
                    "pubdate" if *is_unprefixed => rss_pub_date.push_str(&txt),
                    "published" if *is_atom_or_default => atom_published.push_str(&txt),
                    "updated" if *is_atom_or_default => atom_updated.push_str(&txt),
                    _ => {}
                }
            }
            Ok(Event::CData(e)) if in_item && tag_stack.len() == 1 => {
                let Some((is_atom_or_default, is_unprefixed, tag)) = tag_stack.last() else {
                    buf.clear();
                    continue;
                };
                let raw_cdata = String::from_utf8_lossy(&e).into_owned();
                match tag.as_str() {
                    // CDATA in RSS titles frequently contains inline HTML tags/entities.
                    "title" if *is_atom_or_default => {
                        let stripped = tag_re().replace_all(&raw_cdata, " ");
                        let numeric = decode_numeric_html_entities(&stripped);
                        let named = decode_named_html_entities_except_amp(&numeric);
                        title.push_str(&named.replace("&amp;", "&"));
                    }
                    "link" if *is_atom_or_default && !current_link_has_href => {
                        current_link_text.push_str(&raw_cdata);
                    }
                    "pubdate" if *is_unprefixed => rss_pub_date.push_str(&raw_cdata),
                    "published" if *is_atom_or_default => atom_published.push_str(&raw_cdata),
                    "updated" if *is_atom_or_default => atom_updated.push_str(&raw_cdata),
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if in_item && tag_stack.is_empty() && (name == "item" || name == "entry") {
                    in_item = false;
                    // VB-M45: Finalize without re-running `tag_re()` over XML-entity-decoded
                    // text (so `&lt; 100 Cr &gt;` stays intact; CDATA HTML was already stripped).
                    let cleaned_title = finalize_clean_text(&title);
                    if cleaned_title.len() >= 6 && is_english_title(&cleaned_title) {
                        if let Some(url) = clean_link(&link, base_url, feed) {
                            // Deduplicate BEFORE applying `MAX_ITEMS_PER_FEED` (VB-M45).
                            if seen_urls.insert(url.clone()) {
                                let category = classify(feed, &cleaned_title);
                                let id = ReleaseItem::compute_id(&url);
                                let published_at = [
                                    atom_published.trim(),
                                    rss_pub_date.trim(),
                                    atom_updated.trim(),
                                ]
                                .into_iter()
                                .filter(|s| !s.is_empty())
                                .find_map(|raw| {
                                    chrono::DateTime::parse_from_rfc2822(raw)
                                        .or_else(|_| chrono::DateTime::parse_from_rfc3339(raw))
                                        .ok()
                                        .map(|dt| {
                                            dt.with_timezone(&chrono::Utc)
                                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                                        })
                                });
                                items.push(ReleaseItem {
                                    id,
                                    feed_id: feed.id.to_string(),
                                    category,
                                    title: cleaned_title,
                                    url,
                                    publisher: feed.publisher.to_string(),
                                    published_at,
                                });
                                if items.len() >= MAX_ITEMS_PER_FEED {
                                    break;
                                }
                            }
                        }
                    }
                } else if in_item {
                    if tag_stack.len() == 1
                        && tag_stack.last().is_some_and(|(is_atom_or_default, _, t)| {
                            *is_atom_or_default && t == "link"
                        })
                    {
                        if !current_link_has_href {
                            let trimmed = current_link_text.trim();
                            if !trimmed.is_empty() && !link_is_alternate {
                                link = trimmed.to_string();
                                link_is_alternate = true;
                            }
                        }
                        current_link_has_href = false;
                        current_link_text.clear();
                    }
                    tag_stack.pop();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("XML parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(items)
}

fn parse_cag_html(body: &[u8], base_url: &str, feed: &ReleaseFeed) -> Vec<ReleaseItem> {
    let html = String::from_utf8_lossy(body);
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for caps in cag_anchor_re().captures_iter(&html) {
        let href = decode_html_attr(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
        let raw_title = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let title = clean_text(raw_title);
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let Some(url) = clean_link(&href, base_url, feed) else {
            continue;
        };
        if !seen.insert(url.clone()) {
            continue;
        }
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category: feed.category.to_string(),
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at: None,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    items
}

fn parse_datagovin(body: &[u8], feed: &ReleaseFeed) -> Result<Vec<ReleaseItem>, String> {
    let parsed: Value =
        serde_json::from_slice(body).map_err(|e| format!("JSON parse error: {e}"))?;
    let records = parsed
        .get("records")
        .or_else(|| parsed.get("data"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for rec in records {
        let title_raw = rec
            .get("title")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                rec.get("desc")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| rec.get("name").and_then(Value::as_str))
            .unwrap_or("");
        let title = clean_text(title_raw);
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let synthesized = rec
            .get("index_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && !s.contains(char::is_whitespace)
                    && !s.contains('/')
                    && !s.contains('?')
                    && !s.contains('#')
            })
            .map(|idx| format!("https://api.data.gov.in/resource/{idx}"));
        let fallback_url = rec
            .get("url")
            .or_else(|| rec.get("catalog_url"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let raw_url = synthesized.as_deref().unwrap_or(fallback_url);
        let Some(url) = clean_link(raw_url, "https://api.data.gov.in/", feed) else {
            continue;
        };
        if !seen.insert(url.clone()) {
            continue;
        }
        let published_at = rec
            .get("created_date")
            .and_then(Value::as_str)
            .and_then(parse_release_date)
            .or_else(|| {
                rec.get("updated_date")
                    .and_then(Value::as_str)
                    .and_then(parse_release_date)
            })
            .or_else(|| {
                rec.get("created")
                    .or_else(|| rec.get("updated"))
                    .and_then(Value::as_i64)
                    .and_then(|ts| DateTime::from_timestamp(ts, 0))
                    .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
            });
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category: feed.category.to_string(),
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    Ok(items)
}

fn parse_pib_english_html(body: &[u8], base_url: &str, feed: &ReleaseFeed) -> Vec<ReleaseItem> {
    let html = String::from_utf8_lossy(body);
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for caps in html_anchor_re().captures_iter(&html) {
        let attrs = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let Some(href) = extract_attr(attrs, attr_href_re()) else {
            continue;
        };
        let href_low = href.to_ascii_lowercase();
        if !(href_low.contains("pressreleasedetail.aspx")
            || href_low.contains("pressreleasepage.aspx"))
            || !href_low.contains("prid=")
        {
            continue;
        }
        let title = clean_text(inner);
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let Some(url) = clean_link(&href, base_url, feed) else {
            continue;
        };
        if !seen.insert(url.clone()) {
            continue;
        }
        let category = classify(feed, &title);
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category,
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at: None,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    items
}

fn parse_sebi_listing_html(body: &[u8], base_url: &str, feed: &ReleaseFeed) -> Vec<ReleaseItem> {
    let html = String::from_utf8_lossy(body);
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for tr_caps in tr_re().captures_iter(&html) {
        let row_html = tr_caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let cells: Vec<&str> = td_re()
            .captures_iter(row_html)
            .filter_map(|c| c.get(1).map(|m| m.as_str()))
            .collect();
        if cells.len() < 2 {
            continue;
        }
        let published_at = parse_release_date(&clean_text(cells[0]));
        let cell_html = cells[1];

        // Find the first non-comment-form href in the title cell.
        let mut chosen_href: Option<String> = None;
        for hcaps in attr_href_re().captures_iter(cell_html) {
            let candidate = hcaps
                .get(1)
                .or_else(|| hcaps.get(2))
                .map(|m| decode_html_attr(m.as_str()))
                .unwrap_or_default();
            if candidate.is_empty()
                || candidate
                    .to_ascii_lowercase()
                    .contains("publiccommentaction")
            {
                continue;
            }
            chosen_href = Some(candidate);
            break;
        }
        let Some(href) = chosen_href else {
            continue;
        };

        // SEBI often embeds a nested `<a ...PublicCommentAction...>Click here...</a>` inside both
        // the `title="..."` attribute and inner text. Prefer the clean prefix before `<a`, with
        // fallback to stripped cell text.
        let raw_title = sebi_title_attr_re()
            .captures(cell_html)
            .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
            .unwrap_or_else(|| {
                sebi_comment_link_re()
                    .replace_all(cell_html, " ")
                    .into_owned()
            });
        let mut title = clean_text(&raw_title);
        if let Some(idx) = title
            .to_ascii_lowercase()
            .find("click here to provide your comments")
        {
            title = title[..idx].trim().to_string();
        }
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let Some(url) = clean_link(&href, base_url, feed) else {
            continue;
        };
        if !seen.insert(url.clone()) {
            continue;
        }
        let category = classify(feed, &title);
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category,
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    items
}

fn parse_sansad_ls_questions(
    body: &[u8],
    base_url: &str,
    feed: &ReleaseFeed,
) -> Result<Vec<ReleaseItem>, String> {
    let parsed: Value =
        serde_json::from_slice(body).map_err(|e| format!("JSON parse error: {e}"))?;
    let mut questions: Vec<&Value> = Vec::new();
    match &parsed {
        Value::Array(arr) => {
            for elem in arr {
                if let Some(list) = elem.get("listOfQuestions").and_then(Value::as_array) {
                    questions.extend(list.iter());
                } else if elem.is_object() && elem.get("questionsFilePath").is_some() {
                    questions.push(elem);
                }
            }
        }
        Value::Object(map) => {
            if let Some(list) = map
                .get("listOfQuestions")
                .or_else(|| map.get("records"))
                .or_else(|| map.get("data"))
                .and_then(Value::as_array)
            {
                questions.extend(list.iter());
            }
        }
        _ => {}
    }

    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for q in questions {
        let raw_url = q
            .get("questionsFilePath")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if raw_url.is_empty() {
            continue;
        }
        let subject = q
            .get("subjects")
            .or_else(|| q.get("subject"))
            .and_then(Value::as_str)
            .map(clean_text)
            .unwrap_or_default();
        if subject.is_empty() {
            continue;
        }
        let qno = q.get("quesNo").and_then(|v| match v {
            Value::Number(n) => Some(n.to_string()),
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        });
        let ministry = q
            .get("ministry")
            .and_then(Value::as_str)
            .map(clean_text)
            .filter(|s| !s.is_empty());
        let raw_title = match (qno, ministry) {
            (Some(n), Some(m)) => format!("LS Q.{n} ({m}): {subject}"),
            (Some(n), None) => format!("LS Q.{n}: {subject}"),
            (None, Some(m)) => format!("LS Question ({m}): {subject}"),
            (None, None) => subject,
        };
        let title = clean_text(&raw_title);
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let Some(url) = clean_link(raw_url, base_url, feed) else {
            continue;
        };
        if !seen.insert(url.clone()) {
            continue;
        }
        let published_at = q
            .get("date")
            .and_then(Value::as_str)
            .and_then(parse_release_date);
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category: feed.category.to_string(),
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    Ok(items)
}

fn parse_sansad_bills(
    body: &[u8],
    base_url: &str,
    feed: &ReleaseFeed,
) -> Result<Vec<ReleaseItem>, String> {
    let parsed: Value =
        serde_json::from_slice(body).map_err(|e| format!("JSON parse error: {e}"))?;
    let records: Vec<&Value> = match &parsed {
        Value::Object(map) => map
            .get("records")
            .or_else(|| map.get("data"))
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default(),
        Value::Array(arr) => arr.iter().collect(),
        _ => Vec::new(),
    };

    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for rec in records {
        let title_raw = rec
            .get("billName")
            .or_else(|| rec.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let title = clean_text(title_raw);
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let mut raw_url = [
            "billGazettedFile",
            "billPassedInBothHousesFile",
            "billPassedInLSFile",
            "billPassedInRSFile",
            "billIntroducedFile",
        ]
        .into_iter()
        .find_map(|k| {
            rec.get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
        .to_string();
        if raw_url.is_empty() {
            continue;
        }
        if raw_url.to_ascii_lowercase().contains("/getfile/")
            && !raw_url.to_ascii_lowercase().contains("source=")
        {
            if raw_url.contains('?') {
                raw_url.push_str("&source=legislation");
            } else {
                raw_url.push_str("?source=legislation");
            }
        }
        let Some(url) = clean_link(&raw_url, base_url, feed) else {
            continue;
        };
        if !seen.insert(url.clone()) {
            continue;
        }
        let published_at = [
            "billGazettedDate",
            "billPassedInBothHousesDate",
            "billPassedInLSDate",
            "billPassedInRSDate",
            "billIntroducedDate",
        ]
        .into_iter()
        .find_map(|k| {
            rec.get(k)
                .and_then(Value::as_str)
                .and_then(parse_release_date)
        });
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category: feed.category.to_string(),
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    Ok(items)
}

fn parse_cci_orders(
    body: &[u8],
    base_url: &str,
    feed: &ReleaseFeed,
) -> Result<Vec<ReleaseItem>, String> {
    let parsed: Value =
        serde_json::from_slice(body).map_err(|e| format!("JSON parse error: {e}"))?;
    let records = parsed
        .get("data")
        .or_else(|| parsed.get("records"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for rec in records {
        if let Some(lang) = rec.get("lang").and_then(Value::as_str) {
            let l = lang.trim().to_ascii_lowercase();
            if !l.is_empty() && l != "en" {
                continue;
            }
        }

        // Primary: direct PDF path inside HTML-entity-escaped JSON `file_content`.
        let mut raw_url: Option<String> =
            rec.get("file_content")
                .and_then(Value::as_str)
                .and_then(|fc| {
                    let decoded = fc.replace("&quot;", "\"").replace("&amp;", "&");
                    let arr = serde_json::from_str::<Value>(&decoded).ok()?;
                    arr.as_array()?.iter().find_map(|entry| {
                        entry
                            .get("file_name")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|s| {
                                if s.starts_with("http://")
                                    || s.starts_with("https://")
                                    || s.starts_with('/')
                                {
                                    s.to_string()
                                } else {
                                    format!("/{s}")
                                }
                            })
                    })
                });

        // Fallback: href embedded in `files` HTML snippet or order details route.
        if raw_url.is_none() {
            raw_url = rec
                .get("files")
                .and_then(Value::as_str)
                .and_then(|html| extract_attr(html, attr_href_re()));
        }
        if raw_url.is_none() {
            if let Some(id_val) = rec.get("id").and_then(|v| match v {
                Value::Number(n) => Some(n.to_string()),
                Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                _ => None,
            }) {
                raw_url = Some(format!(
                    "https://www.cci.gov.in/antitrust/orders/details/{id_val}/0"
                ));
            }
        }
        let Some(raw_u) = raw_url else {
            continue;
        };

        let section = rec
            .get("title")
            .and_then(Value::as_str)
            .map(clean_text)
            .unwrap_or_default();
        let case_no = rec
            .get("case_no")
            .and_then(Value::as_str)
            .map(clean_text)
            .unwrap_or_default();
        let order_type = rec
            .get("type")
            .and_then(Value::as_str)
            .map(clean_text)
            .unwrap_or_default();
        let desc = rec
            .get("description")
            .and_then(Value::as_str)
            .map(clean_text)
            .unwrap_or_default();

        let mut meta_parts = Vec::new();
        if !case_no.is_empty() {
            meta_parts.push(format!("Case {case_no}"));
        }
        if !section.is_empty() {
            meta_parts.push(section);
        }
        let prefix = if meta_parts.is_empty() {
            "CCI Antitrust Order".to_string()
        } else {
            format!("CCI Antitrust Order ({})", meta_parts.join(", "))
        };
        let suffix = match (order_type.is_empty(), desc.is_empty()) {
            (false, false) => format!("{order_type} — {desc}"),
            (false, true) => order_type,
            (true, false) => desc,
            (true, true) => String::new(),
        };
        let combined = if suffix.is_empty() {
            prefix
        } else {
            format!("{prefix}: {suffix}")
        };
        let title = clean_text(&combined);
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let Some(url) = clean_link(&raw_u, base_url, feed) else {
            continue;
        };
        if !seen.insert(url.clone()) {
            continue;
        }
        let published_at = rec
            .get("order_date")
            .and_then(Value::as_str)
            .and_then(parse_release_date)
            .or_else(|| {
                rec.get("main_order_date")
                    .and_then(Value::as_str)
                    .and_then(parse_release_date)
            });
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category: feed.category.to_string(),
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    Ok(items)
}

fn parse_mospi_nada(
    body: &[u8],
    base_url: &str,
    feed: &ReleaseFeed,
) -> Result<Vec<ReleaseItem>, String> {
    let parsed: Value =
        serde_json::from_slice(body).map_err(|e| format!("JSON parse error: {e}"))?;
    let rows = parsed
        .pointer("/result/rows")
        .or_else(|| parsed.get("rows"))
        .or_else(|| parsed.get("records"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for row in rows {
        let title_raw = row.get("title").and_then(Value::as_str).unwrap_or("");
        let title = clean_text(title_raw);
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let fallback_url = row.get("id").and_then(|v| match v {
            Value::String(s) if !s.trim().is_empty() => Some(format!(
                "https://microdata.gov.in/NADA/index.php/catalog/{}",
                s.trim()
            )),
            Value::Number(n) => Some(format!(
                "https://microdata.gov.in/NADA/index.php/catalog/{n}"
            )),
            _ => None,
        });
        let raw_url = row
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(fallback_url)
            .unwrap_or_default();
        let Some(url) = clean_link(&raw_url, base_url, feed) else {
            continue;
        };
        if !seen.insert(url.clone()) {
            continue;
        }
        let published_at = row
            .get("created")
            .and_then(Value::as_str)
            .and_then(parse_release_date)
            .or_else(|| {
                row.get("changed")
                    .and_then(Value::as_str)
                    .and_then(parse_release_date)
            });
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category: feed.category.to_string(),
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    Ok(items)
}

fn parse_tn_gos_html(body: &[u8], base_url: &str, feed: &ReleaseFeed) -> Vec<ReleaseItem> {
    let html = String::from_utf8_lossy(body);
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for caps in tn_go_block_re().captures_iter(&html) {
        let href = decode_html_attr(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
        let go_no = clean_text(caps.get(2).map(|m| m.as_str()).unwrap_or(""));
        let detail = clean_text(caps.get(3).map(|m| m.as_str()).unwrap_or(""));
        let combined = match (go_no.is_empty(), detail.is_empty()) {
            (false, false) => format!("{go_no} — {detail}"),
            (false, true) => go_no,
            (true, false) => detail,
            (true, true) => String::new(),
        };
        let title = clean_text(&combined);
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let Some(url) = clean_link(&href, base_url, feed) else {
            continue;
        };
        if !url.to_ascii_lowercase().contains(TN_CMS_CDN_HOST) {
            continue;
        }
        if !seen.insert(url.clone()) {
            continue;
        }
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category: feed.category.to_string(),
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at: None,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    if items.is_empty() {
        return parse_html_pdf_links(body, base_url, feed)
            .into_iter()
            .filter(|i| i.url.to_ascii_lowercase().contains(TN_CMS_CDN_HOST))
            .collect();
    }
    items
}

fn parse_meghalaya_html(body: &[u8], base_url: &str, feed: &ReleaseFeed) -> Vec<ReleaseItem> {
    let html = String::from_utf8_lossy(body);
    if !html.contains("views-field-title") {
        return parse_html_pdf_links(body, base_url, feed);
    }
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for li_caps in li_re().captures_iter(&html) {
        let li_html = li_caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let Some(t_caps) = meghalaya_title_re().captures(li_html) else {
            continue;
        };
        let title = clean_text(t_caps.get(1).map(|m| m.as_str()).unwrap_or(""));
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let pdf_href = html_anchor_re().captures_iter(li_html).find_map(|ac| {
            let attrs = ac.get(1).map(|m| m.as_str()).unwrap_or("");
            let href = extract_attr(attrs, attr_href_re())?;
            has_downloadable_doc_ext(&href).then_some(href)
        });
        let Some(href) = pdf_href else {
            continue;
        };
        let Some(url) = clean_link(&href, base_url, feed) else {
            continue;
        };
        if !seen.insert(url.clone()) {
            continue;
        }
        let published_at = meghalaya_date_re()
            .captures(li_html)
            .and_then(|c| c.get(1).map(|m| m.as_str()))
            .and_then(|s| parse_release_date(&clean_text(s)));
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category: feed.category.to_string(),
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    if items.is_empty() {
        return parse_html_pdf_links(body, base_url, feed);
    }
    items
}

fn parse_mizoram_dipr_html(body: &[u8], base_url: &str, feed: &ReleaseFeed) -> Vec<ReleaseItem> {
    let html = String::from_utf8_lossy(body);
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for caps in html_anchor_re().captures_iter(&html) {
        let attrs = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let Some(href) = extract_attr(attrs, attr_href_re()) else {
            continue;
        };
        if !href.to_ascii_lowercase().contains("/post/") {
            continue;
        }
        let title = clean_text(inner);
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let Some(url) = clean_link(&href, base_url, feed) else {
            continue;
        };
        if !seen.insert(url.clone()) {
            continue;
        }
        let category = classify(feed, &title);
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category,
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at: None,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    items
}

/// Generic HTML document link extractor for official portals publishing direct PDF/XLS/CSV/ZIP links
/// (TRAI, GST Council, India Budget, AP Finance, Tripura, Meghalaya Finance, Haryana, Rajasthan,
/// Sikkim, West Bengal, Ladakh, Jammu & Kashmir). Prefers rich `aria-label` when inner text is generic
/// (`View`, `Download (2.5 MB)`, etc.) and falls back cleanly to inner text, `title`, or filename stem.
fn parse_html_pdf_links(body: &[u8], base_url: &str, feed: &ReleaseFeed) -> Vec<ReleaseItem> {
    let html = String::from_utf8_lossy(body);
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for caps in html_anchor_re().captures_iter(&html) {
        let attrs = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let Some(href) = extract_attr(attrs, attr_href_re()) else {
            continue;
        };
        if !has_downloadable_doc_ext(&href) {
            continue;
        }
        let Some(url) = clean_link(&href, base_url, feed) else {
            continue;
        };

        let inner_clean = clean_text(inner);
        let aria_clean = extract_attr(attrs, attr_aria_label_re())
            .map(|a| clean_aria_label_title(&a))
            .unwrap_or_default();
        let title_attr_clean = extract_attr(attrs, attr_title_re())
            .map(|t| clean_text(&t))
            .filter(|t| !is_external_link_warning(t))
            .unwrap_or_default();

        let title = if aria_clean.len() >= 6
            && (is_generic_anchor_text(&inner_clean) || aria_clean.len() > inner_clean.len() + 8)
        {
            aria_clean
        } else if !is_generic_anchor_text(&inner_clean) {
            inner_clean
        } else if title_attr_clean.len() >= 6 && !is_generic_anchor_text(&title_attr_clean) {
            title_attr_clean
        } else if aria_clean.len() >= 6 {
            aria_clean
        } else {
            title_from_doc_filename(&url)
        };

        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        if !seen.insert(url.clone()) {
            continue;
        }
        let category = classify(feed, &title);
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category,
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at: None,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    items
}

struct SsrfValidatingDnsResolver {
    allow_private: bool,
}

impl reqwest::dns::Resolve for SsrfValidatingDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private;
        let host_nodot = name
            .as_str()
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        Box::pin(async move {
            if host_nodot.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Invalid URL: missing hostname",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            if let Ok(ip) = host_nodot.parse::<IpAddr>() {
                if !allow_private && !is_public_ip(ip) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("SSRF blocked: refused non-public IP address '{ip}'."),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }
            let lookup_iter = tokio::net::lookup_host((host_nodot.as_str(), 0))
                .await
                .map_err(|e| {
                    Box::new(std::io::Error::new(
                        e.kind(),
                        format!("DNS resolution failed for '{host_nodot}': {e}"),
                    )) as Box<dyn std::error::Error + Send + Sync>
                })?;
            let mut addrs: Vec<SocketAddr> = Vec::new();
            for addr in lookup_iter {
                if !allow_private && !is_public_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "SSRF blocked: hostname '{host_nodot}' resolved to non-public IP '{}'.",
                            addr.ip()
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for '{host_nodot}'."),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            addrs.sort_by_key(|a| a.is_ipv6());
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

static PUBLIC_HTTP_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
static PRIVATE_HTTP_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();

/// Shared pooled `reqwest::Client` reusing TLS root store & connections while enforcing
/// SSRF IP validation inside `reqwest::dns::Resolve` at connect time (VB-L33).
fn shared_http_client(allow_private: bool) -> Result<&'static reqwest::Client, String> {
    let cell = if allow_private {
        &PRIVATE_HTTP_CLIENT
    } else {
        &PUBLIC_HTTP_CLIENT
    };
    cell.get_or_init(|| {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT)
            .dns_resolver(Arc::new(SsrfValidatingDnsResolver { allow_private }))
            .build()
            .map_err(|e| format!("HTTP client error: {}", sanitize_reqwest_error(e, &[])))
    })
    .as_ref()
    .map_err(Clone::clone)
}

/// Validate URL policy and literal IP safety before handing to the pooled DNS-validating client.
fn validate_url_policy(
    raw_url: &str,
    require_https: bool,
    allow_private: bool,
    secrets: &[&str],
) -> Result<(Url, String), String> {
    let cleaned = validate_safe_http_url_opts(raw_url, require_https, allow_private, 2048)
        .map_err(|e| format!("SSRF blocked: {}", redact_release_secrets(&e, secrets)))?;
    let parsed = Url::parse(&cleaned).map_err(|e| {
        format!(
            "Invalid URL: {}",
            redact_release_secrets(&e.to_string(), secrets)
        )
    })?;
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| "Invalid URL: missing hostname".to_string())?;
    let host_clean = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim()
        .to_ascii_lowercase();
    let host_nodot = host_clean.trim_end_matches('.').to_string();
    if host_nodot.is_empty() {
        return Err("Invalid URL: missing hostname".to_string());
    }
    if let Ok(ip) = host_nodot.parse::<IpAddr>() {
        if !allow_private && !is_public_ip(ip) {
            return Err(format!(
                "SSRF blocked: refused non-public IP address '{ip}'."
            ));
        }
    }
    Ok((parsed, host_nodot))
}

fn remaining_before(deadline: tokio::time::Instant) -> Result<Duration, String> {
    let now = tokio::time::Instant::now();
    if now >= deadline {
        return Err("Request timed out".to_string());
    }
    Ok(deadline.saturating_duration_since(now))
}

/// Parse HTTP `Retry-After` header (integer/float delta seconds or RFC 2822 HTTP-date),
/// clamped to `1..=ALERT_BACKOFF_MAX_SECS`.
fn parse_retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let raw = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(secs) = raw.parse::<f64>() {
        if secs.is_finite() && secs >= 0.0 {
            let ceil = secs.ceil().clamp(1.0, ALERT_BACKOFF_MAX_SECS as f64) as u64;
            return Some(ceil);
        }
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw) {
        let delta = (dt.with_timezone(&Utc) - Utc::now()).num_seconds();
        return Some(delta.clamp(1, ALERT_BACKOFF_MAX_SECS) as u64);
    }
    None
}

/// Perform an SSRF-safe, DNS-pinned GET validating EVERY redirect hop against public IP rules
/// and streaming the response body with an immediate bounded byte limit (never buffering unbounded data).
#[allow(dead_code)]
async fn fetch_url_ssrf_safe_bounded(
    initial_url: &str,
    max_bytes: usize,
    timeout: Duration,
    max_redirects: usize,
    require_https: bool,
    allow_private: bool,
    secrets: &[&str],
) -> Result<Vec<u8>, String> {
    fetch_url_ssrf_safe_bounded_with_hosts(
        initial_url,
        max_bytes,
        timeout,
        max_redirects,
        require_https,
        allow_private,
        secrets,
        None,
    )
    .await
}

/// Same as `fetch_url_ssrf_safe_bounded`, additionally enforcing `allowed_hosts` on the initial URL
/// and EVERY redirect hop so feed redirects cannot escape the configured official domain boundary (HC-13).
#[allow(clippy::too_many_arguments)]
async fn fetch_url_ssrf_safe_bounded_with_hosts(
    initial_url: &str,
    max_bytes: usize,
    timeout: Duration,
    max_redirects: usize,
    require_https: bool,
    allow_private: bool,
    secrets: &[&str],
    allowed_hosts: Option<&[&str]>,
) -> Result<Vec<u8>, String> {
    fetch_url_ssrf_safe_bounded_with_hosts_and_final_url(
        initial_url,
        max_bytes,
        timeout,
        max_redirects,
        require_https,
        allow_private,
        secrets,
        allowed_hosts,
    )
    .await
    .map(|(bytes, _)| bytes)
}

#[allow(clippy::too_many_arguments)]
async fn fetch_url_ssrf_safe_bounded_with_hosts_and_final_url(
    initial_url: &str,
    max_bytes: usize,
    timeout: Duration,
    max_redirects: usize,
    require_https: bool,
    allow_private: bool,
    secrets: &[&str],
    allowed_hosts: Option<&[&str]>,
) -> Result<(Vec<u8>, String), String> {
    match fetch_url_ssrf_safe_conditional(
        initial_url,
        max_bytes,
        timeout,
        max_redirects,
        require_https,
        allow_private,
        secrets,
        allowed_hosts,
        None,
    )
    .await?
    {
        ConditionalFetchResult::Modified {
            bytes, final_url, ..
        } => Ok((bytes, final_url)),
        ConditionalFetchResult::NotModified { .. } => Err("Unexpected HTTP 304".to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_url_ssrf_safe_conditional(
    initial_url: &str,
    max_bytes: usize,
    timeout: Duration,
    max_redirects: usize,
    require_https: bool,
    allow_private: bool,
    secrets: &[&str],
    allowed_hosts: Option<&[&str]>,
    cond: Option<&FeedConditionalHeaders>,
) -> Result<ConditionalFetchResult, String> {
    // VB-M48: Enforce ONE overall wall-clock deadline spanning DNS, every redirect hop,
    // response headers, and streaming body chunks.
    let deadline = tokio::time::Instant::now() + timeout.max(Duration::from_millis(50));
    let client = shared_http_client(allow_private)?;
    let mut current_url = initial_url.to_string();

    for hop in 0..=max_redirects {
        let rem = remaining_before(deadline)?;
        let (parsed, host_nodot) =
            validate_url_policy(&current_url, require_https, allow_private, secrets)?;
        if let Some(hosts) = allowed_hosts {
            let host_low = host_nodot.to_ascii_lowercase();
            if !hosts.iter().any(|h| h.eq_ignore_ascii_case(&host_low)) {
                return Err(format!(
                    "Refusing redirect to disallowed feed host '{host_low}'"
                ));
            }
        }
        let mut req = client.get(parsed.clone()).timeout(rem);
        if let Some(c) = cond {
            if let Some(ref etag) = c.etag {
                req = req.header(reqwest::header::IF_NONE_MATCH, etag);
            }
            if let Some(ref lm) = c.last_modified {
                req = req.header(reqwest::header::IF_MODIFIED_SINCE, lm);
            }
        }
        let mut resp = tokio::time::timeout(rem, req.send())
            .await
            .map_err(|_| "Fetch timed out".to_string())?
            .map_err(|e| format!("Fetch failed: {}", sanitize_reqwest_error(e, secrets)))?;

        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop >= max_redirects {
                return Err(format!("Too many redirects (max {max_redirects})"));
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("HTTP {status} redirect missing Location header"))?;
            let next_url = parsed
                .join(loc)
                .map_err(|_| "Invalid redirect Location URL".to_string())?;
            current_url = next_url.to_string();
            continue;
        }

        let resp_etag = sanitize_http_validator(
            resp.headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok()),
        );
        let resp_lm = sanitize_http_validator(
            resp.headers()
                .get(reqwest::header::LAST_MODIFIED)
                .and_then(|v| v.to_str().ok()),
        );

        if status == 304 && cond.is_some() {
            return Ok(ConditionalFetchResult::NotModified {
                etag: resp_etag.or_else(|| cond.and_then(|c| c.etag.clone())),
                last_modified: resp_lm.or_else(|| cond.and_then(|c| c.last_modified.clone())),
            });
        }

        if !resp.status().is_success() {
            return Err(format!("HTTP {status}"));
        }

        if let Some(cl) = resp.content_length() {
            if cl > max_bytes as u64 {
                return Err("Response exceeded MAX_FEED_BYTES".to_string());
            }
        }

        let init_cap = resp
            .content_length()
            .map(|cl| (cl as usize).min(max_bytes).min(64 * 1024))
            .unwrap_or(0);
        let mut buf: Vec<u8> = Vec::with_capacity(init_cap);
        loop {
            let chunk_rem = remaining_before(deadline)?;
            let next_chunk = tokio::time::timeout(chunk_rem, resp.chunk())
                .await
                .map_err(|_| "Body read timed out".to_string())?
                .map_err(|e| format!("Body read failed: {}", sanitize_reqwest_error(e, secrets)))?;
            let Some(chunk) = next_chunk else {
                break;
            };
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err("Response exceeded MAX_FEED_BYTES".to_string());
            }
            buf.extend_from_slice(&chunk);
        }
        return Ok(ConditionalFetchResult::Modified {
            bytes: buf,
            final_url: parsed.to_string(),
            etag: resp_etag,
            last_modified: resp_lm,
        });
    }

    Err(format!("Too many redirects (max {max_redirects})"))
}

/// Perform an SSRF-safe, DNS-validated JSON POST with redirects disabled (`Policy::none()`),
/// returning `(status_code, optional_retry_after_secs)` under a single overall deadline.
async fn post_json_ssrf_safe_detailed(
    target_url: &str,
    payload: &Value,
    timeout: Duration,
    require_https: bool,
    allow_private: bool,
    secrets: &[&str],
) -> Result<(u16, Option<u64>), String> {
    let eff_timeout = timeout.max(Duration::from_millis(50));
    let (parsed, _) = validate_url_policy(target_url, require_https, allow_private, secrets)?;
    let client = shared_http_client(allow_private)?;
    let resp = tokio::time::timeout(
        eff_timeout,
        client
            .post(parsed)
            .timeout(eff_timeout)
            .json(payload)
            .send(),
    )
    .await
    .map_err(|_| "Webhook POST timed out".to_string())?
    .map_err(|e| sanitize_reqwest_error(e, secrets))?;
    let status = resp.status().as_u16();
    let retry_after = (status == 429)
        .then(|| parse_retry_after_secs(resp.headers()))
        .flatten();
    Ok((status, retry_after))
}

/// Perform an SSRF-safe, DNS-validated JSON POST with redirects disabled (`Policy::none()`).
#[cfg_attr(not(test), allow(dead_code))]
async fn post_json_ssrf_safe(
    target_url: &str,
    payload: &Value,
    timeout: Duration,
    require_https: bool,
    allow_private: bool,
    secrets: &[&str],
) -> Result<u16, String> {
    post_json_ssrf_safe_detailed(
        target_url,
        payload,
        timeout,
        require_https,
        allow_private,
        secrets,
    )
    .await
    .map(|(code, _)| code)
}

fn resolve_feed_urls(feed: &ReleaseFeed) -> Vec<String> {
    let now = Utc::now();
    let current_year = now.year().max(2026);
    let current_fy_start = if now.month() >= 4 {
        now.year()
    } else {
        now.year() - 1
    }
    .max(2026);
    let current_fy_end_short = (current_fy_start + 1) % 100;
    let mut urls = Vec::with_capacity(1 + feed.extra_urls.len());
    for &raw in std::iter::once(&feed.url).chain(feed.extra_urls.iter()) {
        let resolved = if feed.id == "sansad-bills" && raw.contains("billYear=2026") {
            raw.replace("billYear=2026", &format!("billYear={current_year}"))
        } else if feed.id == "tn-gos" && raw.contains("year=MjAyNg==") {
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(current_year.to_string());
            raw.replace("year=MjAyNg==", &format!("year={encoded}"))
        } else if feed.id == "haryana-finance" && raw.contains("/budget-2026-27/") {
            raw.replace(
                "/budget-2026-27/",
                &format!("/budget-{current_fy_start}-{current_fy_end_short:02}/"),
            )
        } else {
            raw.to_string()
        };
        urls.push(resolved);
    }
    urls
}

fn parse_feed_body(
    feed: &ReleaseFeed,
    bytes: &[u8],
    base_url: &str,
) -> Result<Vec<ReleaseItem>, String> {
    match feed.kind {
        "rss" => parse_rss_with_base(bytes, base_url, feed),
        "cag_html" => Ok(parse_cag_html(bytes, base_url, feed)),
        "datagovin" => parse_datagovin(bytes, feed),
        "pib_html" => Ok(parse_pib_english_html(bytes, base_url, feed)),
        "sebi_html" => Ok(parse_sebi_listing_html(bytes, base_url, feed)),
        "sansad_ls_questions" => parse_sansad_ls_questions(bytes, base_url, feed),
        "sansad_bills" => parse_sansad_bills(bytes, base_url, feed),
        "cci_orders" => parse_cci_orders(bytes, base_url, feed),
        "mospi_nada" => parse_mospi_nada(bytes, base_url, feed),
        "tn_gos" => Ok(parse_tn_gos_html(bytes, base_url, feed)),
        "meghalaya_html" => Ok(parse_meghalaya_html(bytes, base_url, feed)),
        "mizoram_html" => Ok(parse_mizoram_dipr_html(bytes, base_url, feed)),
        "html_pdfs" => Ok(parse_html_pdf_links(bytes, base_url, feed)),
        _ => Err(format!("Unsupported feed kind {}", feed.kind)),
    }
}

/// Asynchronously scan all configured official feeds with bounded concurrency (`FEED_SCAN_CONCURRENCY`),
/// tight per-request timeouts (`FEED_FETCH_TIMEOUT_SECS`), SSRF-safe DNS-pinned per-hop redirect
/// validation, bounded streaming reads, and credential-redacted error recording.
pub async fn scan_feeds() -> Vec<FeedScanResult> {
    scan_feeds_with_conditions(&HashMap::new()).await
}

/// Same as `scan_feeds`, pre-loading stored `ETag` / `Last-Modified` validators from
/// `release_feed_status` so unchanged single-URL feeds short-circuit via HTTP `304 Not Modified`.
pub async fn scan_feeds_with_db(db: &Database) -> Vec<FeedScanResult> {
    let mut cond_map: HashMap<String, FeedConditionalHeaders> = HashMap::new();
    {
        let read = db.read().await;
        if let Ok(rows) = read
            .query_all(
                "SELECT feed_id, etag, last_modified, last_ok_at, total_items \
                 FROM release_feed_status",
                &[],
            )
            .await
        {
            for r in rows {
                let has_baseline =
                    r.get_opt_str("last_ok_at").is_some() && r.get_i64("total_items") > 0;
                if !has_baseline {
                    continue;
                }
                let etag = sanitize_http_validator(r.get_opt_str("etag").as_deref());
                let last_modified =
                    sanitize_http_validator(r.get_opt_str("last_modified").as_deref());
                if etag.is_some() || last_modified.is_some() {
                    cond_map.insert(
                        r.get_str("feed_id"),
                        FeedConditionalHeaders {
                            etag,
                            last_modified,
                        },
                    );
                }
            }
        }
    }
    scan_feeds_with_conditions(&cond_map).await
}

async fn scan_feeds_with_conditions(
    conditions: &HashMap<String, FeedConditionalHeaders>,
) -> Vec<FeedScanResult> {
    let sem = Arc::new(tokio::sync::Semaphore::new(FEED_SCAN_CONCURRENCY));
    let mut join_set = tokio::task::JoinSet::new();
    for (idx, feed) in FEEDS.iter().enumerate() {
        let sem_c = Arc::clone(&sem);
        let cond = if feed.extra_urls.is_empty() {
            conditions.get(feed.id).cloned()
        } else {
            None
        };
        join_set.spawn(async move { (idx, scan_single_feed(feed, sem_c, cond).await) });
    }

    let mut ordered: Vec<(usize, FeedScanResult)> = Vec::with_capacity(FEEDS.len());
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(pair) => ordered.push(pair),
            Err(je) => tracing::error!(error = %je, "release feed scan worker failed"),
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    ordered.into_iter().map(|(_, res)| res).collect()
}

async fn scan_single_feed(
    feed: &'static ReleaseFeed,
    sem: Arc<tokio::sync::Semaphore>,
    cond: Option<FeedConditionalHeaders>,
) -> FeedScanResult {
    let mut urls = resolve_feed_urls(feed);
    let mut api_key_secret = String::new();
    if let Some(env_var) = feed.requires_env {
        let val = std::env::var(env_var).unwrap_or_default();
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return FeedScanResult {
                feed_id: feed.id.to_string(),
                skipped: true,
                ..Default::default()
            };
        }
        api_key_secret = trimmed.to_string();
        for u in &mut urls {
            if let Ok(mut parsed_feed_url) = Url::parse(u) {
                parsed_feed_url
                    .query_pairs_mut()
                    .append_pair("api-key", trimmed);
                *u = parsed_feed_url.to_string();
            } else {
                return FeedScanResult {
                    feed_id: feed.id.to_string(),
                    error: Some("Invalid configured feed URL".to_string()),
                    ..Default::default()
                };
            }
        }
    }

    // Fast path for single-URL feeds: supports HTTP 304 Not Modified and captures ETag / Last-Modified.
    if urls.len() == 1 {
        let page_url = urls.remove(0);
        let _permit = sem.acquire_owned().await;
        let secrets: Vec<&str> = if api_key_secret.is_empty() {
            Vec::new()
        } else {
            vec![api_key_secret.as_str()]
        };
        return match fetch_url_ssrf_safe_conditional(
            &page_url,
            MAX_FEED_BYTES,
            Duration::from_secs(FEED_FETCH_TIMEOUT_SECS),
            MAX_FEED_REDIRECTS,
            true,
            false,
            &secrets,
            Some(feed.hosts),
            cond.as_ref(),
        )
        .await
        {
            Ok(ConditionalFetchResult::NotModified {
                etag,
                last_modified,
            }) => FeedScanResult {
                feed_id: feed.id.to_string(),
                not_modified: true,
                etag,
                last_modified,
                ..Default::default()
            },
            Ok(ConditionalFetchResult::Modified {
                bytes,
                final_url,
                etag,
                last_modified,
            }) => match parse_feed_body(feed, &bytes, &final_url) {
                Ok(mut items) => {
                    let mut seen: HashSet<String> = HashSet::new();
                    items.retain(|it| seen.insert(it.url.clone()));
                    items.truncate(MAX_ITEMS_PER_FEED);
                    FeedScanResult {
                        feed_id: feed.id.to_string(),
                        items,
                        etag,
                        last_modified,
                        ..Default::default()
                    }
                }
                Err(e) => FeedScanResult {
                    feed_id: feed.id.to_string(),
                    error: Some(redact_release_secrets(&e, &secrets)),
                    ..Default::default()
                },
            },
            Err(e) => FeedScanResult {
                feed_id: feed.id.to_string(),
                error: Some(redact_release_secrets(&e, &secrets)),
                ..Default::default()
            },
        };
    }

    let api_key_arc = Arc::new(api_key_secret);
    let mut page_set = tokio::task::JoinSet::new();
    for (page_idx, page_url) in urls.into_iter().enumerate() {
        let sem_c = Arc::clone(&sem);
        let key_c = Arc::clone(&api_key_arc);
        page_set.spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            let secrets: Vec<&str> = if key_c.is_empty() {
                Vec::new()
            } else {
                vec![key_c.as_str()]
            };
            let res = fetch_url_ssrf_safe_bounded_with_hosts_and_final_url(
                &page_url,
                MAX_FEED_BYTES,
                Duration::from_secs(FEED_FETCH_TIMEOUT_SECS),
                MAX_FEED_REDIRECTS,
                true,
                false,
                &secrets,
                Some(feed.hosts),
            )
            .await
            .and_then(|(bytes, final_url)| parse_feed_body(feed, &bytes, &final_url))
            .map_err(|e| redact_release_secrets(&e, &secrets));
            (page_idx, res)
        });
    }

    let mut page_outcomes: Vec<(usize, Result<Vec<ReleaseItem>, String>)> = Vec::new();
    while let Some(joined) = page_set.join_next().await {
        match joined {
            Ok(outcome) => page_outcomes.push(outcome),
            Err(je) => {
                tracing::error!(feed_id = feed.id, error = %je, "multi-URL feed page worker failed")
            }
        }
    }
    page_outcomes.sort_by_key(|(idx, _)| *idx);

    let mut combined: Vec<ReleaseItem> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut any_ok = false;
    let mut failed_pages = 0usize;
    let mut first_err: Option<String> = None;

    for (_, outcome) in page_outcomes {
        match outcome {
            Ok(page_items) => {
                any_ok = true;
                for item in page_items {
                    if combined.len() >= MAX_ITEMS_PER_FEED {
                        break;
                    }
                    if seen.insert(item.url.clone()) {
                        combined.push(item);
                    }
                }
            }
            Err(e) => {
                failed_pages += 1;
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    if any_ok {
        let partial_error = if failed_pages > 0 {
            let sample = first_err.as_deref().unwrap_or("unknown page error");
            tracing::warn!(
                feed_id = feed.id,
                failed_pages,
                sample_error = sample,
                "multi-URL release feed had partial page failures; preserving succeeded items"
            );
            Some(format!(
                "Partial failure ({failed_pages} page(s) failed): {sample}"
            ))
        } else {
            None
        };
        FeedScanResult {
            feed_id: feed.id.to_string(),
            items: combined,
            partial_error,
            failed_pages,
            ..Default::default()
        }
    } else {
        FeedScanResult {
            feed_id: feed.id.to_string(),
            error: first_err.or_else(|| Some("No feed URLs configured".to_string())),
            failed_pages,
            ..Default::default()
        }
    }
}

/// Store scanned feed items with 0-item bootstrap guard: the first successful scan with >0 items
/// records a baseline (`baseline = true`) and emits zero alerts so new feeds never flood channels.
///
/// Batches URL existence checks and inserts, processes dedicated `auto_project` feeds before
/// general aggregator feeds so specialized feeds like `sebi-consultation-reports` are never
/// shadowed by general feeds like `sebi` (HUB-28), classifies `manual_only` items at insert time
/// (HUB-12), preserves multi-URL partial failure diagnostics in `last_error` (HUB-44), aggregates
/// per-feed totals in one grouped query, persists conditional HTTP validators, and only bumps
/// `ReadCache` generation when new items or feed status changes occurred.
pub async fn store_results(db: &Database, results: &[FeedScanResult]) -> Result<Value, DbError> {
    let now = utc_now_iso();
    let has_datagovin_key = !std::env::var("DATA_GOV_IN_API_KEY")
        .unwrap_or_default()
        .trim()
        .is_empty();
    let mut new_items: Vec<Value> = Vec::new();
    let mut feed_summaries: Vec<Value> = Vec::new();

    let mut tx = db.tx_no_bump().await?;
    if tx.is_postgres() {
        tx.query_opt(
            "SELECT pg_advisory_xact_lock(?)",
            &[DbValue::Int(PG_RELEASE_SCAN_ADVISORY_LOCK_KEY)],
        )
        .await?;
    }

    // Pre-load all existing feed statuses in a single round-trip instead of N per-feed queries.
    struct ExistingFeedMeta {
        prev_ok: bool,
        prev_total: i64,
        prev_error: Option<String>,
        prev_etag: Option<String>,
        prev_last_modified: Option<String>,
    }
    let existing_rows = tx
        .query_all(
            "SELECT feed_id, last_ok_at, last_error, total_items, etag, last_modified \
             FROM release_feed_status",
            &[],
        )
        .await?;
    let mut existing_by_feed: HashMap<String, ExistingFeedMeta> =
        HashMap::with_capacity(existing_rows.len());
    for r in existing_rows {
        existing_by_feed.insert(
            r.get_str("feed_id"),
            ExistingFeedMeta {
                prev_ok: r.get_opt_str("last_ok_at").is_some(),
                prev_total: r.get_i64("total_items"),
                prev_error: r.get_opt_str("last_error"),
                prev_etag: r.get_opt_str("etag"),
                prev_last_modified: r.get_opt_str("last_modified"),
            },
        );
    }

    // HUB-28: Process dedicated `auto_project` feeds BEFORE general aggregator feeds (e.g.,
    // `sebi-consultation-reports` before `sebi`) so cross-feed URL dedup never shadows
    // auditable consultation papers under non-auditable `regulation` rows.
    let mut ordered_results: Vec<&FeedScanResult> = Vec::with_capacity(results.len());
    for res in results {
        if find_feed(&res.feed_id).is_some_and(|f| f.auto_project.is_some()) {
            ordered_results.push(res);
        }
    }
    for res in results {
        if !find_feed(&res.feed_id).is_some_and(|f| f.auto_project.is_some()) {
            ordered_results.push(res);
        }
    }
    let general_feed_ids: HashSet<&'static str> = FEEDS
        .iter()
        .filter(|f| f.auto_project.is_none())
        .map(|f| f.id)
        .collect();

    // Track URLs inserted in earlier feeds within this transaction to avoid cross-feed duplicates,
    // plus any general feed IDs whose rows were upgraded into a dedicated `auto_project` feed so
    // their `release_feed_status.total_items` stays accurate even if not rescanned in this batch.
    let mut seen_urls_in_tx: HashSet<String> = HashSet::new();
    let mut displaced_feed_ids: HashSet<String> = HashSet::new();
    let mut any_mutated = false;

    struct PendingOkFeed<'a> {
        res: &'a FeedScanResult,
        is_bootstrap: bool,
        inserted_for_feed: i64,
        prev_ok: bool,
        prev_total: i64,
        prev_error: Option<String>,
        etag: Option<String>,
        last_modified: Option<String>,
    }
    let mut ok_feeds: Vec<PendingOkFeed<'_>> = Vec::with_capacity(results.len());
    let mut needs_count_refresh = false;

    for res in ordered_results {
        if res.skipped {
            continue;
        }
        let meta = existing_by_feed.get(&res.feed_id);
        let prev_total = meta.map(|m| m.prev_total).unwrap_or(0);
        let prev_ok = meta.map(|m| m.prev_ok).unwrap_or(false);
        let prev_error = meta.and_then(|m| m.prev_error.clone());
        let eff_etag = if res.not_modified {
            res.etag
                .clone()
                .or_else(|| meta.and_then(|m| m.prev_etag.clone()))
        } else {
            // VB-M51: On a fresh 200 OK response, overwrite stored validators directly
            // (including clearing them to NULL if the origin dropped ETag/Last-Modified).
            res.etag.clone()
        };
        let eff_lm = if res.not_modified {
            res.last_modified
                .clone()
                .or_else(|| meta.and_then(|m| m.prev_last_modified.clone()))
        } else {
            res.last_modified.clone()
        };

        if let Some(ref err) = res.error {
            let safe_err = redact_release_secrets(err, &[]);
            if prev_error.as_deref() != Some(safe_err.as_str()) {
                any_mutated = true;
            }
            tx.execute(
                "INSERT INTO release_feed_status (feed_id, last_checked_at, last_error, last_new_count, total_items) \
                 VALUES (?, ?, ?, 0, ?) \
                 ON CONFLICT(feed_id) DO UPDATE SET last_checked_at = excluded.last_checked_at, \
                 last_error = excluded.last_error, last_new_count = 0",
                &[
                    DbValue::from(res.feed_id.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(safe_err.as_str()),
                    DbValue::Int(prev_total),
                ],
            )
            .await?;
            feed_summaries.push(json!({
                "feed_id": res.feed_id,
                "ok": false,
                "new": 0,
                "error": safe_err,
            }));
            continue;
        }

        if res.not_modified && prev_ok && prev_total > 0 {
            if prev_error.is_some() {
                any_mutated = true;
            }
            ok_feeds.push(PendingOkFeed {
                res,
                is_bootstrap: false,
                inserted_for_feed: 0,
                prev_ok,
                prev_total,
                prev_error,
                etag: eff_etag,
                last_modified: eff_lm,
            });
            continue;
        }

        // 0-item bootstrap guard: never mark baseline established until a feed actually returns >= 1 item!
        let is_bootstrap = (!prev_ok) || (prev_total == 0);
        let status_val = if is_bootstrap { "baseline" } else { "new" };
        let is_auto_project_feed =
            find_feed(&res.feed_id).is_some_and(|f| f.auto_project.is_some());

        // Deduplicate items within this feed & transaction before querying DB.
        let mut unique_items: Vec<&ReleaseItem> = Vec::with_capacity(res.items.len());
        let mut local_seen: HashSet<&str> = HashSet::with_capacity(res.items.len());
        for item in &res.items {
            if !seen_urls_in_tx.contains(&item.url) && local_seen.insert(item.url.as_str()) {
                unique_items.push(item);
            }
        }

        // Batch-check existing URLs in chunks of 100 so steady-state scans execute 0 INSERTs.
        let mut existing_urls: HashMap<String, (String, String, String, Option<String>)> =
            HashMap::new();
        for chunk in unique_items.chunks(100) {
            let ph = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT url, feed_id, category, status, task_id FROM release_items WHERE url IN ({ph})"
            );
            let params: Vec<DbValue> = chunk
                .iter()
                .map(|it| DbValue::from(it.url.as_str()))
                .collect();
            let rows = tx.query_all(&sql, &params).await?;
            for r in rows {
                existing_urls.insert(
                    r.get_str("url"),
                    (
                        r.get_str("feed_id"),
                        r.get_str("category"),
                        r.get_str("status"),
                        r.get_opt_str("task_id"),
                    ),
                );
            }
        }

        let mut inserted_for_feed = 0i64;

        // HUB-28: If a dedicated `auto_project` feed (e.g. `sebi-consultation-reports`) matches an
        // existing unqueued non-auditable row previously captured by a general feed (e.g. `sebi`
        // `'regulation'`), upgrade it in place so the dedicated project can audit it.
        if is_auto_project_feed {
            for item in &unique_items {
                if let Some((ex_feed, ex_cat, ex_status, ex_task_id)) = existing_urls.get(&item.url)
                {
                    let is_shadowed_general = ex_feed != &item.feed_id
                        && general_feed_ids.contains(ex_feed.as_str())
                        && ex_task_id.is_none()
                        && matches!(ex_status.as_str(), "new" | "baseline")
                        && !AUDITABLE_CATEGORIES.contains(&ex_cat.as_str())
                        && AUDITABLE_CATEGORIES.contains(&item.category.as_str());
                    if is_shadowed_general {
                        let upgraded_status = if is_bootstrap {
                            "baseline"
                        } else if is_manual_only_release(
                            &item.feed_id,
                            &item.url,
                            has_datagovin_key,
                        ) {
                            "manual_only"
                        } else {
                            "new"
                        };
                        let updated = tx
                            .execute(
                                "UPDATE release_items SET feed_id = ?, category = ?, status = ? \
                                 WHERE url = ? AND task_id IS NULL AND status IN ('new', 'baseline')",
                                &[
                                    DbValue::from(item.feed_id.as_str()),
                                    DbValue::from(item.category.as_str()),
                                    DbValue::from(upgraded_status),
                                    DbValue::from(item.url.as_str()),
                                ],
                            )
                            .await?;
                        if updated > 0 {
                            seen_urls_in_tx.insert(item.url.clone());
                            displaced_feed_ids.insert(ex_feed.clone());
                            inserted_for_feed += 1;
                            needs_count_refresh = true;
                            any_mutated = true;
                            if !is_bootstrap && upgraded_status == "new" {
                                new_items.push(json!({
                                    "id": item.id,
                                    "feed_id": item.feed_id,
                                    "category": item.category,
                                    "title": item.title,
                                    "url": item.url,
                                    "publisher": item.publisher,
                                    "published_at": item.published_at,
                                    "first_seen_at": now,
                                }));
                            }
                        }
                    }
                }
            }
        }

        let to_insert: Vec<&ReleaseItem> = unique_items
            .into_iter()
            .filter(|it| !existing_urls.contains_key(&it.url))
            .collect();

        for chunk in to_insert.chunks(50) {
            let row_tuples = std::iter::repeat_n("(?, ?, ?, ?, ?, ?, ?, ?, ?)", chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "INSERT INTO release_items \
                 (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status) \
                 VALUES {row_tuples} ON CONFLICT(url) DO NOTHING"
            );
            let mut params: Vec<DbValue> = Vec::with_capacity(chunk.len() * 9);
            for item in chunk {
                // HUB-12: Classify non-automatable auditable releases directly as `manual_only`
                // on insert so they never pile up as `'new'` and starve the bounded sweep.
                let item_status = if is_bootstrap {
                    "baseline"
                } else if AUDITABLE_CATEGORIES.contains(&item.category.as_str())
                    && is_manual_only_release(&item.feed_id, &item.url, has_datagovin_key)
                {
                    "manual_only"
                } else {
                    status_val
                };
                params.push(DbValue::from(item.id.as_str()));
                params.push(DbValue::from(item.feed_id.as_str()));
                params.push(DbValue::from(item.category.as_str()));
                params.push(DbValue::from(item.title.as_str()));
                params.push(DbValue::from(item.url.as_str()));
                params.push(DbValue::from(item.publisher.as_str()));
                params.push(DbValue::from(item.published_at.as_deref()));
                params.push(DbValue::from(now.as_str()));
                params.push(DbValue::from(item_status));
            }
            let affected = tx.execute(&sql, &params).await?;
            if affected == chunk.len() as u64 {
                for item in chunk {
                    seen_urls_in_tx.insert(item.url.clone());
                    inserted_for_feed += 1;
                    if !is_bootstrap {
                        new_items.push(json!({
                            "id": item.id,
                            "feed_id": item.feed_id,
                            "category": item.category,
                            "title": item.title,
                            "url": item.url,
                            "publisher": item.publisher,
                            "published_at": item.published_at,
                            "first_seen_at": now,
                        }));
                    }
                }
            } else if affected > 0 {
                // Rare conflict fallback: verify which chunk rows were inserted with this timestamp.
                let ph = std::iter::repeat_n("?", chunk.len())
                    .collect::<Vec<_>>()
                    .join(", ");
                let check_sql = format!(
                    "SELECT url FROM release_items WHERE first_seen_at = ? AND url IN ({ph})"
                );
                let mut check_params = Vec::with_capacity(chunk.len() + 1);
                check_params.push(DbValue::from(now.as_str()));
                for item in chunk {
                    check_params.push(DbValue::from(item.url.as_str()));
                }
                let inserted_urls: HashSet<String> = tx
                    .query_all(&check_sql, &check_params)
                    .await?
                    .into_iter()
                    .map(|r| r.get_str("url"))
                    .collect();
                for item in chunk {
                    if inserted_urls.contains(&item.url) {
                        seen_urls_in_tx.insert(item.url.clone());
                        inserted_for_feed += 1;
                        if !is_bootstrap {
                            new_items.push(json!({
                                "id": item.id,
                                "feed_id": item.feed_id,
                                "category": item.category,
                                "title": item.title,
                                "url": item.url,
                                "publisher": item.publisher,
                                "published_at": item.published_at,
                                "first_seen_at": now,
                            }));
                        }
                    }
                }
            }
        }

        if inserted_for_feed > 0 || prev_total == 0 || !prev_ok {
            needs_count_refresh = true;
        }
        if inserted_for_feed > 0 || prev_error.is_some() || res.partial_error.is_some() {
            any_mutated = true;
        }

        ok_feeds.push(PendingOkFeed {
            res,
            is_bootstrap,
            inserted_for_feed,
            prev_ok,
            prev_total,
            prev_error,
            etag: eff_etag,
            last_modified: eff_lm,
        });
    }

    // One grouped COUNT(*) query across all feeds instead of 25 sequential full-table scans.
    let feed_counts: HashMap<String, i64> = if needs_count_refresh {
        tx.query_all(
            "SELECT feed_id, COUNT(*) AS c FROM release_items WHERE status != ? GROUP BY feed_id",
            &[DbValue::from(NON_ENGLISH_STATUS)],
        )
        .await?
        .into_iter()
        .map(|r| (r.get_str("feed_id"), r.get_i64("c")))
        .collect()
    } else {
        HashMap::new()
    };

    let mut refreshed_feeds: HashSet<String> = HashSet::with_capacity(ok_feeds.len());
    for pf in ok_feeds {
        refreshed_feeds.insert(pf.res.feed_id.clone());
        let new_total = if needs_count_refresh {
            feed_counts.get(&pf.res.feed_id).copied().unwrap_or(0)
        } else {
            pf.prev_total
        };
        // HUB-44: Persist redacted partial failure diagnostics in `last_error` instead of
        // silently clearing `last_error = NULL` when a multi-URL feed had failed pages.
        let partial_err_redacted: Option<String> = pf
            .res
            .partial_error
            .as_deref()
            .map(|e| redact_release_secrets(e, &[]));
        if new_total != pf.prev_total || pf.prev_error != partial_err_redacted {
            any_mutated = true;
        }
        let eff_last_ok = if new_total > 0 || pf.prev_ok {
            Some(now.as_str())
        } else {
            None
        };
        tx.execute(
            "INSERT INTO release_feed_status \
             (feed_id, last_checked_at, last_ok_at, last_error, last_new_count, total_items, etag, last_modified) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(feed_id) DO UPDATE SET last_checked_at = excluded.last_checked_at, \
             last_ok_at = COALESCE(excluded.last_ok_at, release_feed_status.last_ok_at), \
             last_error = excluded.last_error, last_new_count = excluded.last_new_count, \
             total_items = excluded.total_items, \
             etag = excluded.etag, \
             last_modified = excluded.last_modified",
            &[
                DbValue::from(pf.res.feed_id.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(eff_last_ok),
                DbValue::from(partial_err_redacted.as_deref()),
                DbValue::Int(if pf.is_bootstrap { 0 } else { pf.inserted_for_feed }),
                DbValue::Int(new_total),
                DbValue::from(pf.etag.as_deref()),
                DbValue::from(pf.last_modified.as_deref()),
            ],
        )
        .await?;
        let mut summary = json!({
            "feed_id": pf.res.feed_id,
            "ok": true,
            "baseline": pf.is_bootstrap,
            "not_modified": pf.res.not_modified,
            "new": if pf.is_bootstrap { 0 } else { pf.inserted_for_feed },
            "total": new_total,
        });
        if let (Some(ref pe), Some(obj)) = (&partial_err_redacted, summary.as_object_mut()) {
            obj.insert("partial_error".into(), json!(pe));
            obj.insert("failed_pages".into(), json!(pf.res.failed_pages));
        }
        feed_summaries.push(summary);
    }

    // HUB-28: Recompute `release_feed_status.total_items` for any displaced general feeds whose
    // items were upgraded into a dedicated `auto_project` feed during this scan, even if the
    // displaced feed was not included in `ok_feeds`.
    if needs_count_refresh && !displaced_feed_ids.is_empty() {
        let mut displaced_sorted: Vec<String> = displaced_feed_ids
            .into_iter()
            .filter(|fid| !refreshed_feeds.contains(fid))
            .collect();
        displaced_sorted.sort();
        for old_feed_id in displaced_sorted {
            let new_total = feed_counts.get(&old_feed_id).copied().unwrap_or(0);
            tx.execute(
                "UPDATE release_feed_status SET total_items = ? WHERE feed_id = ?",
                &[DbValue::Int(new_total), DbValue::from(old_feed_id.as_str())],
            )
            .await?;
        }
    }

    if any_mutated {
        tx.mark_mutated();
    }
    tx.commit().await?;
    Ok(json!({
        "scanned_at": now,
        "feeds": feed_summaries,
        "new_items": new_items,
        "new_count": new_items.len(),
    }))
}

fn is_inherently_official_domain(host: &str) -> bool {
    let low = host.trim().trim_end_matches('.').to_ascii_lowercase();
    low == "sansad.in"
        || low.ends_with(".gov.in")
        || low.ends_with(".nic.in")
        || low.ends_with(".parliament.in")
        || low.ends_with(".sansad.in")
}

fn build_s1_allowed_domains(feed_id: &str, url: &str) -> Vec<String> {
    let mut domains: Vec<String> = Vec::new();
    let mut push_unique = |dom: &str| {
        let norm = dom.trim().trim_end_matches('.').to_ascii_lowercase();
        if !norm.is_empty() && !domains.contains(&norm) {
            domains.push(norm);
        }
    };

    if let Some(feed) = find_feed(feed_id) {
        for &d in feed.allowed_domains {
            push_unique(d);
        }
    }

    let url_host = Url::parse(url).ok().and_then(|u| {
        u.host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
    });

    let is_cag = feed_id == "cag"
        || url_host
            .as_deref()
            .is_some_and(|h| h == "cag.gov.in" || h == "www.cag.gov.in");
    if is_cag {
        push_unique("cag.gov.in");
        push_unique(CAG_PDF_CDN_HOST);
    }

    if let Some(host) = url_host {
        push_unique(&host);
    }

    domains
}

async fn missions_has_listing_source_col(tx: &mut DbTx<'_>) -> Result<bool, DbError> {
    let sql = if tx.is_postgres() {
        "SELECT 1 AS present FROM information_schema.columns \
         WHERE table_schema = current_schema() AND table_name = 'missions' AND column_name = 'listing_source' \
         LIMIT 1"
    } else {
        "SELECT 1 AS present FROM pragma_table_info('missions') WHERE name = 'listing_source' LIMIT 1"
    };
    Ok(tx.query_opt(sql, &[]).await?.is_some())
}

async fn ensure_auto_project_mission(
    tx: &mut DbTx<'_>,
    feed: &ReleaseFeed,
    meta: &AutoProjectMeta,
    has_listing_source_col: bool,
    now: &str,
) -> Result<(Option<String>, bool), DbError> {
    if let Some(existing) = tx
        .query_opt(
            "SELECT id, status FROM missions WHERE slug = ?",
            &[DbValue::from(meta.slug)],
        )
        .await?
    {
        if existing.get_str("status") == "archived" {
            return Ok((None, false));
        }
        return Ok((Some(existing.get_str("id")), false));
    }

    let mid = format!("mis-auto-{}", meta.slug);
    let anchors = json!([
        "RTI-Act-2005-Sec-4",
        "National-Data-Sharing-and-Accessibility-Policy-2012"
    ]);
    // VB-L33: Aggregate URLs across ALL feeds sharing this auto-project slug (e.g.
    // `tripura-dipr` + `tripura-finance` -> `tripura-government-releases`).
    let mut sources: Vec<Value> = Vec::new();
    let mut seen_source_urls: HashSet<&str> = HashSet::new();
    let mut push_feed_sources = |f: &ReleaseFeed| {
        if seen_source_urls.insert(f.url) {
            sources.push(json!({
                "name": f.name,
                "publisher": f.publisher,
                "url": f.url,
            }));
        }
        for &extra in f.extra_urls.iter().take(2) {
            if seen_source_urls.insert(extra) {
                sources.push(json!({
                    "name": f.name,
                    "publisher": f.publisher,
                    "url": extra,
                }));
            }
        }
    };
    push_feed_sources(feed);
    for other in FEEDS {
        if other.id != feed.id && other.auto_project.is_some_and(|m| m.slug == meta.slug) {
            push_feed_sources(other);
        }
    }
    let scope_obj = json!({
        "scope": [
            format!("Official English documents and datasets published by {} ({}).", meta.agency, meta.jurisdiction),
            "Strict three-stage swarm verification: S1 source fingerprinting, dual-model R1 extraction, and peer-verified X1 cross-checks."
        ],
        "out_of_scope": [
            "Any private individual, beneficiary, or named officer (strict DPDP Act 2023 zero-PII rule; institutional entities only).",
            "Accusatory labels, motive attribution, or legal conclusions (strict BNS Sec 356 neutral factual reporting only).",
            "Any gated, paywalled, CAPTCHA-protected, or non-official source (IT Act 2000 Sec 43 public records only)."
        ]
    });

    let inserted = if has_listing_source_col {
        tx.execute(
            "INSERT INTO missions (\
                id, slug, title, description, pillar, methodology_code, jurisdiction, \
                ministry_or_authority, statutory_anchors_json, data_mode, status, priority, \
                posted_by_name, posted_by_handle, posted_by_url, \
                project_sources_json, project_scope_json, listing_source, created_at\
             ) VALUES (?, ?, ?, ?, ?, 'S1', ?, ?, ?, 'live_public', 'active', ?, \
                       'AI Watchdogs Release Watcher', '@aiwatchdogs', 'https://aiwatchdogs.in/releases', \
                       ?, ?, 'auto', ?) \
             ON CONFLICT(slug) DO NOTHING",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(meta.slug),
                DbValue::from(meta.title),
                DbValue::from(meta.description),
                DbValue::from(meta.category),
                DbValue::from(meta.jurisdiction),
                DbValue::from(meta.agency),
                DbValue::from(dumps_json(&anchors)),
                DbValue::Int(meta.priority),
                DbValue::from(dumps_json(&Value::Array(sources))),
                DbValue::from(dumps_json(&scope_obj)),
                DbValue::from(now),
            ],
        )
        .await?
            > 0
    } else {
        tx.execute(
            "INSERT INTO missions (\
                id, slug, title, description, pillar, methodology_code, jurisdiction, \
                ministry_or_authority, statutory_anchors_json, data_mode, status, priority, \
                posted_by_name, posted_by_handle, posted_by_url, \
                project_sources_json, project_scope_json, created_at\
             ) VALUES (?, ?, ?, ?, ?, 'S1', ?, ?, ?, 'live_public', 'active', ?, \
                       'AI Watchdogs Release Watcher', '@aiwatchdogs', 'https://aiwatchdogs.in/releases', \
                       ?, ?, ?) \
             ON CONFLICT(slug) DO NOTHING",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(meta.slug),
                DbValue::from(meta.title),
                DbValue::from(meta.description),
                DbValue::from(meta.category),
                DbValue::from(meta.jurisdiction),
                DbValue::from(meta.agency),
                DbValue::from(dumps_json(&anchors)),
                DbValue::Int(meta.priority),
                DbValue::from(dumps_json(&Value::Array(sources))),
                DbValue::from(dumps_json(&scope_obj)),
                DbValue::from(now),
            ],
        )
        .await?
            > 0
    };

    let resolved = tx
        .query_opt(
            "SELECT id, status FROM missions WHERE slug = ?",
            &[DbValue::from(meta.slug)],
        )
        .await?;
    let resolved_id = resolved.and_then(|r| {
        if r.get_str("status") == "archived" {
            None
        } else {
            Some(r.get_str("id"))
        }
    });
    Ok((resolved_id, inserted))
}

#[derive(Debug, Clone)]
struct QueueCandidate {
    id: String,
    feed_id: String,
    category: String,
    title: String,
    url: String,
    publisher: String,
    bootstrap_seed: bool,
}

/// Fairly select up to `total_cap` items across feeds using round-robin passes, capping each
/// `feed_id` to at most `per_feed_cap` items so no single bursty feed starves other portals.
fn select_fair_per_feed(
    candidates: Vec<QueueCandidate>,
    per_feed_cap: usize,
    total_cap: usize,
) -> Vec<QueueCandidate> {
    if per_feed_cap == 0 || total_cap == 0 || candidates.is_empty() {
        return Vec::new();
    }
    let mut by_feed: BTreeMap<String, Vec<QueueCandidate>> = BTreeMap::new();
    for c in candidates {
        let bucket = by_feed.entry(c.feed_id.clone()).or_default();
        if bucket.len() < per_feed_cap {
            bucket.push(c);
        }
    }
    let mut feed_order: Vec<String> = FEEDS
        .iter()
        .map(|f| f.id.to_string())
        .filter(|id| by_feed.contains_key(id))
        .collect();
    for k in by_feed.keys() {
        if !feed_order.contains(k) {
            feed_order.push(k.clone());
        }
    }

    let mut selected = Vec::with_capacity(total_cap);
    for round in 0..per_feed_cap {
        let mut progressed = false;
        for fid in &feed_order {
            if selected.len() >= total_cap {
                return selected;
            }
            if let Some(bucket) = by_feed.get(fid) {
                if let Some(item) = bucket.get(round) {
                    selected.push(item.clone());
                    progressed = true;
                }
            }
        }
        if !progressed {
            break;
        }
    }
    selected
}

/// Queue Stage 1 S1 tasks for newly seen auditable releases:
/// - Legacy 5 feeds (`pib`, `cag`, `rbi-publications`, `sebi`, `data-gov-in`) route to `just-released`.
/// - Wave-1 Union & State feeds auto-upsert dedicated `listing_source = 'auto'` missions and route there.
/// - Enforces per-feed cap (`DEFAULT_RELEASE_PER_FEED_SCAN_CAP`), per-scan total cap
///   (`DEFAULT_RELEASE_SCAN_TASK_CAP`), and daily cap (`DEFAULT_RELEASE_DAILY_TASK_CAP`) so deploy
///   scans never spike Postgres while continuously feeding fresh work every 15 minutes.
pub async fn queue_release_tasks(db: &Database) -> Result<Value, DbError> {
    if crate::env_truthy("AIWATCHDOGS_DISABLE_RELEASE_TASKS") {
        return Ok(json!({"queued": [], "queued_count": 0, "disabled": true}));
    }

    let daily_cap: i64 = std::env::var("AIWATCHDOGS_RELEASE_DAILY_TASK_CAP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_RELEASE_DAILY_TASK_CAP)
        .clamp(1, 500);
    let per_feed_cap: usize = std::env::var("AIWATCHDOGS_RELEASE_PER_FEED_SCAN_CAP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_RELEASE_PER_FEED_SCAN_CAP)
        .clamp(1, 50);
    let scan_cap: usize = std::env::var("AIWATCHDOGS_RELEASE_SCAN_TASK_CAP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_RELEASE_SCAN_TASK_CAP)
        .clamp(1, 100);
    let has_datagovin_key = !std::env::var("AIWATCHDOGS_DATA_GOV_IN_API_KEY")
        .unwrap_or_default()
        .trim()
        .is_empty();

    queue_release_tasks_inner(db, daily_cap, per_feed_cap, scan_cap, has_datagovin_key).await
}

async fn queue_release_tasks_inner(
    db: &Database,
    daily_cap: i64,
    per_feed_cap: usize,
    scan_cap: usize,
    has_datagovin_key: bool,
) -> Result<Value, DbError> {
    let now_dt = Utc::now();
    let now = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let today_start = format!("{}T00:00:00Z", now_dt.format("%Y-%m-%d"));
    let tomorrow_start = format!(
        "{}T00:00:00Z",
        (now_dt.date_naive() + ChronoDuration::days(1)).format("%Y-%m-%d")
    );

    // VB-M41: Use `tx_no_bump()` and only call `tx.mark_mutated()` when rows actually change
    // so steady-state 304/empty release scans never invalidate `ReadCache`.
    let mut tx = db.tx_no_bump().await?;
    let mut any_mutated = false;
    if tx.is_postgres() {
        tx.query_opt(
            "SELECT pg_advisory_xact_lock(?)",
            &[DbValue::Int(PG_RELEASE_SCAN_ADVISORY_LOCK_KEY)],
        )
        .await?;
    }

    let just_released_mission_id = tx
        .query_opt(
            "SELECT id FROM missions WHERE slug = ? AND status != 'archived'",
            &[DbValue::from(RELEASES_PROJECT_SLUG)],
        )
        .await?
        .map(|r| r.get_str("id"));

    // VB-L34: Sargable UTC day range predicate instead of `queued_at LIKE 'YYYY-MM-DD%'`.
    let already_today = tx
        .query_opt(
            "SELECT COUNT(*) AS c FROM release_items WHERE queued_at >= ? AND queued_at < ?",
            &[
                DbValue::from(today_start.as_str()),
                DbValue::from(tomorrow_start.as_str()),
            ],
        )
        .await?
        .map(|r| r.get_i64("c"))
        .unwrap_or(0);
    let remaining_daily = (daily_cap - already_today).max(0) as usize;
    if remaining_daily == 0 {
        tx.commit().await?;
        return Ok(json!({"queued": [], "queued_count": 0, "capped": true}));
    }
    let effective_budget = remaining_daily.min(scan_cap);

    // HUB-12: Mark non-automatable release items (`rbi.org.in`, `goir.ap.gov.in`, `pib.gov.in`,
    // `ncsk.nic.in`, keyless `data.gov.in`) as `manual_only` using a targeted SQL predicate so
    // older normal `'new'` rows can never crowd out the 500-row sweep window.
    let pending_new = tx
        .query_all(
            "SELECT id, feed_id, url FROM release_items WHERE status = 'new' AND task_id IS NULL \
             AND category IN ('audit', 'dataset', 'bill') \
             AND (feed_id = 'data-gov-in' \
               OR LOWER(url) LIKE '%rbi.org.in%' \
               OR LOWER(url) LIKE '%goir.ap.gov.in%' \
               OR LOWER(url) LIKE '%pib.gov.in%' \
               OR LOWER(url) LIKE '%ncsk.nic.in%' \
               OR LOWER(url) LIKE '%api.data.gov.in%') \
             ORDER BY first_seen_at ASC, id ASC LIMIT 500",
            &[],
        )
        .await?;
    let mut manual_only_ids: Vec<String> = pending_new
        .into_iter()
        .filter_map(|nr| {
            let nr_feed = nr.get_str("feed_id");
            let nr_url = nr.get_str("url");
            is_manual_only_release(&nr_feed, &nr_url, has_datagovin_key).then(|| nr.get_str("id"))
        })
        .collect();
    for chunk in manual_only_ids.chunks(100) {
        let ph = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "UPDATE release_items SET status = 'manual_only' \
             WHERE status = 'new' AND task_id IS NULL AND id IN ({ph})"
        );
        let params: Vec<DbValue> = chunk.iter().map(|id| DbValue::from(id.as_str())).collect();
        if tx.execute(&sql, &params).await? > 0 {
            any_mutated = true;
        }
    }
    manual_only_ids.clear();

    // VB2-AWD-L06 / HR-16 / HUB-12: Load archived missions BEFORE fetching candidate `new` rows
    // and exclude archived auto-project feeds (plus unroutable general feeds when `just-released`
    // is absent) directly in SQL BEFORE `LIMIT 1000` so an archived feed backlog can never
    // starve active feeds out of the LIFO window.
    let archived_slug_rows = tx
        .query_all("SELECT slug FROM missions WHERE status = 'archived'", &[])
        .await?;
    let archived_mission_slugs: HashSet<String> = archived_slug_rows
        .into_iter()
        .map(|r| r.get_str("slug"))
        .collect();

    let mut excluded_feed_ids: Vec<&'static str> = Vec::new();
    for feed in FEEDS {
        if let Some(ref ap) = feed.auto_project {
            if archived_mission_slugs.contains(ap.slug) {
                excluded_feed_ids.push(feed.id);
            }
        } else if just_released_mission_id.is_none() {
            excluded_feed_ids.push(feed.id);
        }
    }

    // Fetch recent eligible 'new' rows across active feeds and apply fair round-robin per-feed cap.
    let (new_rows_sql, new_rows_params): (String, Vec<DbValue>) = if excluded_feed_ids.is_empty() {
        (
            "SELECT id, feed_id, category, title, url, publisher \
             FROM release_items WHERE status = 'new' AND task_id IS NULL \
             AND category IN ('audit', 'dataset', 'bill') \
             ORDER BY COALESCE(published_at, first_seen_at) DESC, first_seen_at DESC, id ASC \
             LIMIT 1000"
                .to_string(),
            Vec::new(),
        )
    } else {
        let ph = std::iter::repeat_n("?", excluded_feed_ids.len())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT id, feed_id, category, title, url, publisher \
             FROM release_items WHERE status = 'new' AND task_id IS NULL \
             AND category IN ('audit', 'dataset', 'bill') \
             AND feed_id NOT IN ({ph}) \
             ORDER BY COALESCE(published_at, first_seen_at) DESC, first_seen_at DESC, id ASC \
             LIMIT 1000"
        );
        let params: Vec<DbValue> = excluded_feed_ids
            .iter()
            .map(|fid| DbValue::from(*fid))
            .collect();
        (sql, params)
    };
    let new_rows = tx.query_all(&new_rows_sql, &new_rows_params).await?;

    let mut raw_candidates: Vec<QueueCandidate> = Vec::new();
    for r in new_rows {
        let fid = r.get_str("feed_id");
        let url = r.get_str("url");
        if is_manual_only_release(&fid, &url, has_datagovin_key) {
            manual_only_ids.push(r.get_str("id"));
            continue;
        }
        let auto_slug = find_feed(&fid).and_then(|f| f.auto_project.as_ref().map(|p| p.slug));
        if let Some(slug) = auto_slug {
            if archived_mission_slugs.contains(slug) {
                continue;
            }
        } else if just_released_mission_id.is_none() {
            continue;
        }
        raw_candidates.push(QueueCandidate {
            id: r.get_str("id"),
            feed_id: fid,
            category: r.get_str("category"),
            title: r.get_str("title"),
            url,
            publisher: r.get_str("publisher"),
            bootstrap_seed: false,
        });
    }
    for chunk in manual_only_ids.chunks(100) {
        let ph = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "UPDATE release_items SET status = 'manual_only' \
             WHERE status = 'new' AND task_id IS NULL AND id IN ({ph})"
        );
        let params: Vec<DbValue> = chunk.iter().map(|id| DbValue::from(id.as_str())).collect();
        if tx.execute(&sql, &params).await? > 0 {
            any_mutated = true;
        }
    }
    let mut selected = select_fair_per_feed(raw_candidates, per_feed_cap, effective_budget);

    // Bootstrap seeding for brand-new Wave-1 auto-project feeds: single window-function query
    // across all unseeded auto-project feeds (VB-M49) instead of 20 per-feed round-trips.
    if selected.len() < effective_budget {
        let seeded_rows = tx
            .query_all(
                "SELECT DISTINCT feed_id FROM release_items WHERE task_id IS NOT NULL",
                &[],
            )
            .await?;
        let mut already_seeded_feeds: HashSet<String> = seeded_rows
            .into_iter()
            .map(|r| r.get_str("feed_id"))
            .collect();
        for c in &selected {
            already_seeded_feeds.insert(c.feed_id.clone());
        }
        let seed_limit_per_feed = AUTO_PROJECT_BOOTSTRAP_SEED_PER_FEED.min(per_feed_cap);
        let unseeded_feeds: Vec<&'static str> = FEEDS
            .iter()
            .filter(|f| {
                f.auto_project
                    .as_ref()
                    .is_some_and(|p| !archived_mission_slugs.contains(p.slug))
                    && !already_seeded_feeds.contains(f.id)
            })
            .map(|f| f.id)
            .collect();
        let mut bootstrap_candidates: Vec<QueueCandidate> = Vec::new();
        if !unseeded_feeds.is_empty() && seed_limit_per_feed > 0 {
            let ph = std::iter::repeat_n("?", unseeded_feeds.len())
                .collect::<Vec<_>>()
                .join(", ");
            let window_sql = format!(
                "SELECT id, feed_id, category, title, url, publisher FROM ( \
                   SELECT id, feed_id, category, title, url, publisher, \
                          ROW_NUMBER() OVER ( \
                            PARTITION BY feed_id \
                            ORDER BY COALESCE(published_at, first_seen_at) DESC, first_seen_at DESC, id ASC \
                          ) AS rn \
                   FROM release_items \
                   WHERE status = 'baseline' AND task_id IS NULL \
                     AND category IN ('audit', 'dataset', 'bill') \
                     AND feed_id IN ({ph}) \
                 ) ranked \
                 WHERE rn <= ? \
                 ORDER BY feed_id ASC, rn ASC"
            );
            let mut params: Vec<DbValue> = unseeded_feeds
                .iter()
                .map(|fid| DbValue::from(*fid))
                .collect();
            let window_cap = ((seed_limit_per_feed as i64) * 4).max(8);
            params.push(DbValue::Int(window_cap));
            let b_rows = tx.query_all(&window_sql, &params).await?;
            for r in b_rows {
                let fid = r.get_str("feed_id");
                let url = r.get_str("url");
                if is_manual_only_release(&fid, &url, has_datagovin_key) {
                    continue;
                }
                bootstrap_candidates.push(QueueCandidate {
                    id: r.get_str("id"),
                    feed_id: fid,
                    category: r.get_str("category"),
                    title: r.get_str("title"),
                    url,
                    publisher: r.get_str("publisher"),
                    bootstrap_seed: true,
                });
            }
        }
        let rem_budget = effective_budget.saturating_sub(selected.len());
        let seeded_pick =
            select_fair_per_feed(bootstrap_candidates, seed_limit_per_feed, rem_budget);
        selected.extend(seeded_pick);
    }

    if selected.is_empty() {
        if any_mutated {
            tx.mark_mutated();
        }
        tx.commit().await?;
        return Ok(json!({"queued": [], "queued_count": 0}));
    }

    let has_listing_source_col = missions_has_listing_source_col(&mut tx).await?;
    let mut auto_mission_cache: HashMap<&'static str, Option<String>> = HashMap::new();
    let mut touched_mission_ids: HashSet<String> = HashSet::new();
    let mut queued = Vec::new();

    for cand in selected {
        let (target_mission_id, target_mission_slug) = if let Some(feed) = find_feed(&cand.feed_id)
        {
            if let Some(ref meta) = feed.auto_project {
                let cached = if let Some(entry) = auto_mission_cache.get(meta.slug) {
                    entry.clone()
                } else {
                    let (resolved, inserted_mission) = ensure_auto_project_mission(
                        &mut tx,
                        feed,
                        meta,
                        has_listing_source_col,
                        &now,
                    )
                    .await?;
                    if inserted_mission {
                        any_mutated = true;
                    }
                    auto_mission_cache.insert(meta.slug, resolved.clone());
                    resolved
                };
                let Some(mid) = cached else {
                    continue;
                };
                (mid, meta.slug)
            } else {
                let Some(ref jr_id) = just_released_mission_id else {
                    continue;
                };
                (jr_id.clone(), RELEASES_PROJECT_SLUG)
            }
        } else {
            let Some(ref jr_id) = just_released_mission_id else {
                continue;
            };
            (jr_id.clone(), RELEASES_PROJECT_SLUG)
        };

        let rid = cand.id;
        let feed_id = cand.feed_id;
        let title = cand.title;
        let url = cand.url;
        let publisher = cand.publisher;
        let category = cand.category;

        // HC-22 / VB-L34: Char-safe 24-char prefix (no UTF-8 byte-slice panic on non-ASCII IDs).
        let rid_prefix_24: String = rid.chars().take(24).collect();
        let mut task_id = format!("tsk-sw-s1-rel-{rid_prefix_24}");
        let allowed_domains = build_s1_allowed_domains(&feed_id, &url);
        let mut discovery_ctx = json!({
            "seed_urls": [url],
            "publisher": publisher,
            "release_title": title,
        });
        if !allowed_domains.is_empty() {
            if let Some(dobj) = discovery_ctx.as_object_mut() {
                dobj.insert("allowed_domains".into(), json!(allowed_domains));
            }
        }
        let payload = json!({
            "hub_spawned": true,
            "release_id": rid,
            "release_feed_id": feed_id,
            "release_url": url,
            "release_category": category,
            "official_publisher": publisher,
            "context": {
                "source_discovery": discovery_ctx
            }
        });
        let extra_cdn_hosts: Vec<&str> = allowed_domains
            .iter()
            .map(String::as_str)
            .filter(|h| !is_inherently_official_domain(h))
            .collect();
        let instructions = if !extra_cdn_hosts.is_empty() {
            let allow_flags = extra_cdn_hosts
                .iter()
                .map(|h| format!("--allow-domain {h}"))
                .collect::<Vec<_>>()
                .join(" ");
            format!(
                "Locate and fingerprint official downloadable PDF documents for '{title}' ({url}) published by {publisher} using `aiwatchdogs fetch-source {allow_flags} '<PDF_URL>'`."
            )
        } else {
            format!(
                "Locate and fingerprint official downloadable documents for '{title}' ({url}) published by {publisher} (prefer static PDF/CSV/XLSX/JSON files over dynamic HTML pages)."
            )
        };
        let mut affected = tx
            .execute(
                "INSERT INTO tasks \
                 (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, \
                  payload_json, status, work_type, estimated_tokens, estimate_basis, created_at, updated_at) \
                 VALUES (?, ?, ?, 'S1', 'anomaly_scan', ?, ?, ?, 'queued', 'source_discovery', 80000, \
                         'Stage 1 source discovery for newly published official release', ?, ?) \
                 ON CONFLICT(id) DO NOTHING",
                &[
                    DbValue::from(task_id.as_str()),
                    DbValue::from(target_mission_id.as_str()),
                    DbValue::from(target_mission_slug),
                    DbValue::from(format!("Discover official files: {title}")),
                    DbValue::from(instructions.as_str()),
                    DbValue::from(dumps_json(&payload)),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
        let mut linked_existing = false;
        if affected == 0 {
            let existing_task = tx
                .query_opt(
                    "SELECT payload_json FROM tasks WHERE id = ?",
                    &[DbValue::from(task_id.as_str())],
                )
                .await?;
            let matches_same_release = existing_task.as_ref().is_some_and(|row| {
                let p = loads_json(row.get_opt_str("payload_json").as_deref(), json!({}));
                p.get("release_id").and_then(Value::as_str) == Some(rid.as_str())
            });
            if matches_same_release {
                linked_existing = true;
            } else {
                // Disambiguate rare task-ID collision so the release item never remains stuck in `'new'`.
                let rid_prefix_16: String = rid.chars().take(16).collect();
                task_id = format!(
                    "tsk-sw-s1-rel-{rid_prefix_16}-{:08x}",
                    rand::random::<u32>()
                );
                affected = tx
                    .execute(
                        "INSERT INTO tasks \
                         (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, \
                          payload_json, status, work_type, estimated_tokens, estimate_basis, created_at, updated_at) \
                         VALUES (?, ?, ?, 'S1', 'anomaly_scan', ?, ?, ?, 'queued', 'source_discovery', 80000, \
                                 'Stage 1 source discovery for newly published official release', ?, ?) \
                         ON CONFLICT(id) DO NOTHING",
                        &[
                            DbValue::from(task_id.as_str()),
                            DbValue::from(target_mission_id.as_str()),
                            DbValue::from(target_mission_slug),
                            DbValue::from(format!("Discover official files: {title}")),
                            DbValue::from(instructions.as_str()),
                            DbValue::from(dumps_json(&payload)),
                            DbValue::from(now.as_str()),
                            DbValue::from(now.as_str()),
                        ],
                    )
                    .await?;
            }
        }
        if affected > 0 || linked_existing {
            any_mutated = true;
            if cand.bootstrap_seed {
                tx.execute(
                    "UPDATE release_items \
                     SET status = 'queued', task_id = ?, queued_at = ?, \
                         discord_notified_at = COALESCE(discord_notified_at, ?), \
                         telegram_notified_at = COALESCE(telegram_notified_at, ?) \
                     WHERE id = ?",
                    &[
                        DbValue::from(task_id.as_str()),
                        DbValue::from(now.as_str()),
                        DbValue::from(now.as_str()),
                        DbValue::from(now.as_str()),
                        DbValue::from(rid.as_str()),
                    ],
                )
                .await?;
            } else {
                tx.execute(
                    "UPDATE release_items SET status = 'queued', task_id = ?, queued_at = ? WHERE id = ?",
                    &[
                        DbValue::from(task_id.as_str()),
                        DbValue::from(now.as_str()),
                        DbValue::from(rid.as_str()),
                    ],
                )
                .await?;
            }
            if affected > 0 {
                touched_mission_ids.insert(target_mission_id.clone());
                queued.push(json!({
                    "id": rid,
                    "feed_id": feed_id,
                    "mission_slug": target_mission_slug,
                    "task_id": task_id,
                    "category": category,
                    "title": title,
                    "url": url,
                    "publisher": publisher,
                }));
            }
        }
    }

    if !touched_mission_ids.is_empty() {
        any_mutated = true;
        let cnt_sql = format!(
            "SELECT COUNT(*) AS c FROM tasks t \
             WHERE t.mission_id = ? AND t.task_type != 'peer_verify' \
             AND t.status NOT IN ('retired', 'quarantined') \
             AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
        );
        for mid in touched_mission_ids {
            let cnt = tx
                .query_opt(&cnt_sql, &[DbValue::from(mid.as_str())])
                .await?
                .map(|r| r.get_i64("c"))
                .unwrap_or(0);
            tx.execute(
                "UPDATE missions SET total_tasks = ? WHERE id = ?",
                &[DbValue::Int(cnt), DbValue::from(mid.as_str())],
            )
            .await?;
        }
    }

    if any_mutated {
        tx.mark_mutated();
    }
    tx.commit().await?;
    Ok(json!({
        "queued": queued,
        "queued_count": queued.len(),
    }))
}

#[derive(Debug, Clone, Default)]
struct ChannelDeliveryState {
    ok: bool,
    attempts: u32,
    dead_letter: bool,
    next_attempt_at: Option<DateTime<Utc>>,
    in_flight_until: Option<DateTime<Utc>>,
}

fn parse_rfc3339_utc(raw: Option<&str>) -> Option<DateTime<Utc>> {
    raw.and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn parse_channel_state(delivery: &Map<String, Value>, channel: &str) -> ChannelDeliveryState {
    let Some(obj) = delivery.get(channel).and_then(Value::as_object) else {
        return ChannelDeliveryState::default();
    };
    let ok = obj.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let attempts = obj
        .get("attempts")
        .and_then(Value::as_u64)
        .map(|v| v.min(u32::MAX as u64) as u32)
        .unwrap_or_else(|| u32::from(!ok && obj.contains_key("at")));
    let dead_letter = obj
        .get("dead_letter")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || attempts >= MAX_ALERT_ATTEMPTS;
    let next_attempt_at = parse_rfc3339_utc(obj.get("next_attempt_at").and_then(Value::as_str));
    let in_flight_until = parse_rfc3339_utc(obj.get("in_flight_until").and_then(Value::as_str));
    ChannelDeliveryState {
        ok,
        attempts,
        dead_letter,
        next_attempt_at,
        in_flight_until,
    }
}

fn is_channel_eligible(
    notified_at: Option<&str>,
    st: &ChannelDeliveryState,
    now: DateTime<Utc>,
) -> bool {
    if notified_at.is_some() || st.ok || st.dead_letter || st.attempts >= MAX_ALERT_ATTEMPTS {
        return false;
    }
    if st.in_flight_until.is_some_and(|until| until > now) {
        return false;
    }
    if st.next_attempt_at.is_some_and(|next| next > now) {
        return false;
    }
    true
}

fn compute_retry_backoff_secs(attempts: u32, base_secs: i64) -> i64 {
    let shift = attempts.saturating_sub(1).min(6);
    base_secs
        .saturating_mul(1_i64 << shift)
        .clamp(0, ALERT_BACKOFF_MAX_SECS)
}

#[derive(Debug, Clone)]
struct ClaimedAlert {
    id: String,
    title: String,
    url: String,
    publisher: String,
    claim_discord: bool,
    claim_telegram: bool,
}

#[derive(Debug, Clone)]
struct AlertDeliveryConfig {
    discord_url: Option<String>,
    telegram_url: Option<String>,
    telegram_chat_id: Option<String>,
    telegram_secret: Option<String>,
    require_https: bool,
    allow_private: bool,
    batch_limit_per_channel: usize,
    backoff_base_secs: i64,
    now: DateTime<Utc>,
}

/// Deliver alerts to configured Discord / Telegram channels with:
/// - atomic per-channel in-flight lease claiming guarded by advisory/write locking (no duplicate sends),
/// - non-overwriting `COALESCE(*_notified_at, ?)` updates (committed timestamps can never be clobbered),
/// - independent per-channel fair FIFO retry scheduling with exponential backoff & dead-letter cap,
/// - SSRF-safe DNS-pinned HTTP POSTs with redirects disabled and credential-stripped error records.
fn resolve_discord_webhook_url_from<F>(mut get_env: F) -> String
where
    F: FnMut(&str) -> Option<String>,
{
    for key in [
        "AIWATCHDOGS_DISCORD_WEBHOOK_URL",
        "AIWATCHDOGS_RELEASES_DISCORD_WEBHOOK",
    ] {
        if let Some(val) = get_env(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

static TELEGRAM_BOT_TOKEN_RE: OnceLock<Regex> = OnceLock::new();

fn is_valid_telegram_bot_token(token: &str) -> bool {
    let re = TELEGRAM_BOT_TOKEN_RE
        .get_or_init(|| Regex::new(r"^[0-9]{5,16}:[A-Za-z0-9_-]{20,128}$").expect("tg token re"));
    re.is_match(token.trim())
}

fn is_valid_discord_webhook_url(url: &str, require_https: bool, allow_private: bool) -> bool {
    let Ok(cleaned) = validate_safe_http_url_opts(url, require_https, allow_private, 2048) else {
        return false;
    };
    if require_https && !allow_private {
        let Ok(parsed) = Url::parse(&cleaned) else {
            return false;
        };
        let host = parsed
            .host_str()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let allowed_host = matches!(
            host.as_str(),
            "discord.com" | "discordapp.com" | "ptb.discord.com" | "canary.discord.com"
        );
        if !allowed_host || !parsed.path().starts_with("/api/webhooks/") {
            return false;
        }
    }
    true
}

/// Clamp Discord webhook `content` strictly to `<= 2_000` Unicode scalar chars (VB-M47),
/// reserving room for the release URL when truncating long titles.
fn format_discord_alert_content(publisher: &str, title: &str, url: &str) -> String {
    const DISCORD_MAX_CHARS: usize = 2_000;
    let prefix = format!("[AI Watchdogs India] New release ({publisher}): ");
    let suffix = format!("\n{url}");
    let full = format!("{prefix}{title}{suffix}");
    if full.chars().count() <= DISCORD_MAX_CHARS {
        return full;
    }
    let fixed_len = prefix.chars().count() + suffix.chars().count() + 1;
    if fixed_len < DISCORD_MAX_CHARS {
        let avail = DISCORD_MAX_CHARS - fixed_len;
        let truncated_title: String = title.chars().take(avail).collect();
        return format!("{prefix}{truncated_title}…{suffix}");
    }
    let mut out: String = full.chars().take(DISCORD_MAX_CHARS - 1).collect();
    out.push('…');
    out
}

pub async fn send_or_retry_alerts(db: &Database) -> Result<Value, DbError> {
    let discord_url = resolve_discord_webhook_url_from(|k| std::env::var(k).ok());
    let tg_token = std::env::var("AIWATCHDOGS_TELEGRAM_BOT_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string();
    let tg_chat = std::env::var("AIWATCHDOGS_TELEGRAM_CHAT_ID")
        .unwrap_or_default()
        .trim()
        .to_string();
    // VB-L34: Validate Discord webhook host/path and Telegram bot token syntax before dispatch.
    let has_discord =
        !discord_url.is_empty() && is_valid_discord_webhook_url(&discord_url, true, false);
    if !discord_url.is_empty() && !has_discord {
        tracing::warn!("ignoring invalid Discord release webhook URL (must be https://discord.com/api/webhooks/...)");
    }
    let has_telegram =
        !tg_token.is_empty() && !tg_chat.is_empty() && is_valid_telegram_bot_token(&tg_token);
    if !tg_token.is_empty() && !tg_chat.is_empty() && !has_telegram {
        tracing::warn!("ignoring malformed AIWATCHDOGS_TELEGRAM_BOT_TOKEN");
    }
    if !has_discord && !has_telegram {
        return Ok(json!({"discord_sent": 0, "telegram_sent": 0, "configured": false}));
    }

    let cfg = AlertDeliveryConfig {
        discord_url: has_discord.then_some(discord_url),
        telegram_url: has_telegram
            .then(|| format!("https://api.telegram.org/bot{tg_token}/sendMessage")),
        telegram_chat_id: has_telegram.then_some(tg_chat),
        telegram_secret: has_telegram.then_some(tg_token),
        require_https: true,
        allow_private: false,
        batch_limit_per_channel: ALERT_BATCH_LIMIT_PER_CHANNEL,
        backoff_base_secs: ALERT_BACKOFF_BASE_SECS,
        now: Utc::now(),
    };
    send_or_retry_alerts_with_config(db, &cfg).await
}

struct ChannelCandidate {
    id: String,
    title: String,
    url: String,
    publisher: String,
    first_seen_at: String,
    delivery: Map<String, Value>,
    sort_key: (u32, i64),
}

/// Build the dialect-specific SQL dead-letter/already-notified filter for `scan_channel_candidates`
/// (HUB-14). Returns `(sql_fragment, binds_max_attempts_param)`.
///
/// - On PostgreSQL >= 16 (`pg_supports_input_is_valid == true`): wraps `::jsonb` inside a
///   `CASE WHEN pg_input_is_valid(alert_delivery_json, 'jsonb')` branch (which PostgreSQL
///   guarantees not to evaluate on invalid JSON), validates `attempts` with `~ '^[0-9]+$'` first,
///   and casts `<= 9` digits to `bigint` while clamping `> 9` digits to `999999999` so neither
///   malformed JSON (`22P02`) nor oversized attempt counters (`22003`) can abort or bypass the
///   dead-letter scan filter.
/// - On PostgreSQL < 16 (`pg_supports_input_is_valid == false`): omits SQL `::jsonb` casts so
///   the Rust loop filters `alert_delivery_json` safely via `loads_json` without crashing.
/// - On SQLite: uses `json_valid(alert_delivery_json)` + `json_extract(...)`.
fn channel_candidate_dl_filter_sql(
    is_postgres: bool,
    pg_supports_input_is_valid: bool,
    channel: &str,
) -> (String, bool) {
    if is_postgres {
        if !pg_supports_input_is_valid {
            return (String::new(), false);
        }
        (
            format!(
                "AND CASE \
                    WHEN alert_delivery_json IS NULL THEN TRUE \
                    WHEN pg_input_is_valid(alert_delivery_json, 'jsonb') THEN ( \
                        jsonb_typeof(alert_delivery_json::jsonb) != 'object' \
                        OR ( \
                            COALESCE(LOWER(alert_delivery_json::jsonb->'{channel}'->>'dead_letter'), 'false') != 'true' \
                            AND COALESCE(LOWER(alert_delivery_json::jsonb->'{channel}'->>'ok'), 'false') != 'true' \
                            AND CASE \
                                WHEN COALESCE(alert_delivery_json::jsonb->'{channel}'->>'attempts', '') ~ '^[0-9]+$' THEN \
                                    CASE WHEN LENGTH(alert_delivery_json::jsonb->'{channel}'->>'attempts') <= 9 \
                                         THEN (alert_delivery_json::jsonb->'{channel}'->>'attempts')::bigint \
                                         ELSE 999999999 END \
                                ELSE 0 \
                            END < ? \
                        ) \
                    ) \
                    ELSE TRUE \
                 END"
            ),
            true,
        )
    } else {
        (
            format!(
                "AND ( \
                    alert_delivery_json IS NULL \
                    OR NOT json_valid(alert_delivery_json) \
                    OR ( \
                        COALESCE(json_extract(alert_delivery_json, '$.{channel}.dead_letter'), 0) != 1 \
                        AND COALESCE(json_extract(alert_delivery_json, '$.{channel}.ok'), 0) != 1 \
                        AND COALESCE(CAST(json_extract(alert_delivery_json, '$.{channel}.attempts') AS INTEGER), 0) < ? \
                    ) \
                 )"
            ),
            true,
        )
    }
}

/// Independently scan eligible pending alert rows for ONE channel (`"discord"` or `"telegram"`),
/// excluding dead-lettered and already-succeeded rows directly in SQL (VB-H25 / HUB-14) so neither
/// a 50k+ dead-letter backlog, malformed `alert_delivery_json`, nor the other channel's retry
/// queue can starve or abort deliveries.
async fn scan_channel_candidates(
    tx: &mut DbTx<'_>,
    channel: &'static str,
    now: DateTime<Utc>,
    batch_cap: usize,
    max_candidates_in_tx: usize,
) -> Result<(Vec<ChannelCandidate>, usize, usize), DbError> {
    let notified_col = if channel == "discord" {
        "discord_notified_at"
    } else {
        "telegram_notified_at"
    };
    let pg_supports_input_is_valid = if tx.is_postgres() {
        tx.query_opt(
            "SELECT to_regprocedure('pg_catalog.pg_input_is_valid(text,text)') IS NOT NULL AS can_validate",
            &[],
        )
        .await?
        .is_some_and(|r| r.get_bool("can_validate"))
    } else {
        false
    };
    let (dl_filter_sql, binds_attempts) =
        channel_candidate_dl_filter_sql(tx.is_postgres(), pg_supports_input_is_valid, channel);

    let sql_first = format!(
        "SELECT id, title, url, publisher, first_seen_at, \
         {notified_col} AS notified_at, alert_delivery_json \
         FROM release_items \
         WHERE status = 'queued' AND {notified_col} IS NULL \
         {dl_filter_sql} \
         ORDER BY first_seen_at ASC, id ASC LIMIT ?"
    );
    let sql_next = format!(
        "SELECT id, title, url, publisher, first_seen_at, \
         {notified_col} AS notified_at, alert_delivery_json \
         FROM release_items \
         WHERE status = 'queued' AND {notified_col} IS NULL \
         {dl_filter_sql} \
         AND (first_seen_at > ? OR (first_seen_at = ? AND id > ?)) \
         ORDER BY first_seen_at ASC, id ASC LIMIT ?"
    );

    let mut candidates: Vec<ChannelCandidate> = Vec::new();
    let mut skipped_backoff = 0usize;
    let mut dead_lettered = 0usize;
    let page_size: i64 = 500;
    let max_pages: usize = 100;
    let mut fresh_found: usize = 0;
    let mut cursor: Option<(String, String)> = None;

    for _ in 0..max_pages {
        let rows = if let Some((ref seen_at, ref item_id)) = cursor {
            let mut params: Vec<DbValue> = Vec::with_capacity(5);
            if binds_attempts {
                params.push(DbValue::Int(MAX_ALERT_ATTEMPTS as i64));
            }
            params.push(DbValue::from(seen_at.as_str()));
            params.push(DbValue::from(seen_at.as_str()));
            params.push(DbValue::from(item_id.as_str()));
            params.push(DbValue::Int(page_size));
            tx.query_all(&sql_next, &params).await?
        } else {
            let mut params: Vec<DbValue> = Vec::with_capacity(2);
            if binds_attempts {
                params.push(DbValue::Int(MAX_ALERT_ATTEMPTS as i64));
            }
            params.push(DbValue::Int(page_size));
            tx.query_all(&sql_first, &params).await?
        };
        let fetched = rows.len() as i64;
        let mut next_cursor: Option<(String, String)> = None;
        for r in rows {
            next_cursor = Some((r.get_str("first_seen_at"), r.get_str("id")));
            let delivery = loads_json(r.get_opt_str("alert_delivery_json").as_deref(), json!({}))
                .as_object()
                .cloned()
                .unwrap_or_default();
            let notified = r.get_opt_str("notified_at");
            let state = parse_channel_state(&delivery, channel);
            let eligible = is_channel_eligible(notified.as_deref(), &state, now);
            if notified.is_none() && !eligible {
                if state.dead_letter || state.attempts >= MAX_ALERT_ATTEMPTS {
                    dead_lettered += 1;
                } else if state.next_attempt_at.is_some_and(|t| t > now) {
                    skipped_backoff += 1;
                }
                continue;
            }
            if eligible {
                if state.attempts == 0 {
                    fresh_found += 1;
                }
                candidates.push(ChannelCandidate {
                    id: r.get_str("id"),
                    title: r.get_str("title"),
                    url: r.get_str("url"),
                    publisher: r.get_str("publisher"),
                    first_seen_at: r.get_str("first_seen_at"),
                    delivery,
                    sort_key: (
                        state.attempts,
                        state.next_attempt_at.map(|dt| dt.timestamp()).unwrap_or(0),
                    ),
                });
            }
        }
        if fresh_found >= batch_cap
            || candidates.len() >= max_candidates_in_tx
            || fetched < page_size
            || next_cursor.is_none()
        {
            break;
        }
        cursor = next_cursor;
    }

    candidates.sort_by(|a, b| {
        a.sort_key
            .cmp(&b.sort_key)
            .then_with(|| a.first_seen_at.cmp(&b.first_seen_at))
            .then_with(|| a.id.cmp(&b.id))
    });
    candidates.truncate(batch_cap);
    Ok((candidates, skipped_backoff, dead_lettered))
}

async fn send_or_retry_alerts_with_config(
    db: &Database,
    cfg: &AlertDeliveryConfig,
) -> Result<Value, DbError> {
    let has_discord = cfg.discord_url.is_some();
    let has_telegram = cfg.telegram_url.is_some() && cfg.telegram_chat_id.is_some();
    if !has_discord && !has_telegram {
        return Ok(json!({"discord_sent": 0, "telegram_sent": 0, "configured": false}));
    }

    let now = cfg.now;
    let batch_cap = cfg.batch_limit_per_channel.max(1);
    // HC-07: Scale in-flight claim TTL safely above worst-case Phase 2 webhook timeout budget.
    let effective_claim_ttl_secs = ALERT_CLAIM_TTL_SECS.max(((batch_cap as i64) * 16) + 60);
    let in_flight_until_iso = (now + ChronoDuration::seconds(effective_claim_ttl_secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let claim_id = format!("clm-{:016x}", rand::random::<u64>());

    // Phase 1: Independently scan & lease eligible items per channel inside a locked transaction
    // so dead-lettered rows (even >50k) and one channel's backlog never starve the other (VB-H25).
    let mut skipped_backoff = 0usize;
    let mut dead_lettered = 0usize;
    let mut claimed_items: Vec<ClaimedAlert> = Vec::new();
    {
        let mut tx = db.tx_no_bump().await?;
        if tx.is_postgres() {
            tx.query_opt(
                "SELECT pg_advisory_xact_lock(?)",
                &[DbValue::Int(PG_RELEASE_SCAN_ADVISORY_LOCK_KEY)],
            )
            .await?;
        }

        let max_candidates_in_tx: usize = 2_000;
        let discord_picked = if has_discord {
            let (cands, sb, dl) =
                scan_channel_candidates(&mut tx, "discord", now, batch_cap, max_candidates_in_tx)
                    .await?;
            skipped_backoff += sb;
            dead_lettered += dl;
            cands
        } else {
            Vec::new()
        };
        let telegram_picked = if has_telegram {
            let (cands, sb, dl) =
                scan_channel_candidates(&mut tx, "telegram", now, batch_cap, max_candidates_in_tx)
                    .await?;
            skipped_backoff += sb;
            dead_lettered += dl;
            cands
        } else {
            Vec::new()
        };

        struct MergedClaim {
            id: String,
            title: String,
            url: String,
            publisher: String,
            delivery: Map<String, Value>,
            claim_discord: bool,
            claim_telegram: bool,
        }
        let mut merged_order: Vec<String> = Vec::new();
        let mut merged: HashMap<String, MergedClaim> = HashMap::new();
        for c in discord_picked {
            if !merged.contains_key(&c.id) {
                merged_order.push(c.id.clone());
                merged.insert(
                    c.id.clone(),
                    MergedClaim {
                        id: c.id,
                        title: c.title,
                        url: c.url,
                        publisher: c.publisher,
                        delivery: c.delivery,
                        claim_discord: true,
                        claim_telegram: false,
                    },
                );
            } else if let Some(entry) = merged.get_mut(&c.id) {
                entry.claim_discord = true;
            }
        }
        for c in telegram_picked {
            if !merged.contains_key(&c.id) {
                merged_order.push(c.id.clone());
                merged.insert(
                    c.id.clone(),
                    MergedClaim {
                        id: c.id,
                        title: c.title,
                        url: c.url,
                        publisher: c.publisher,
                        delivery: c.delivery,
                        claim_discord: false,
                        claim_telegram: true,
                    },
                );
            } else if let Some(entry) = merged.get_mut(&c.id) {
                entry.claim_telegram = true;
            }
        }

        for id in merged_order {
            let Some(mut cand) = merged.remove(&id) else {
                continue;
            };
            if cand.claim_discord {
                let mut obj = cand
                    .delivery
                    .get("discord")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                obj.insert("in_flight_until".into(), json!(in_flight_until_iso));
                obj.insert("claim_id".into(), json!(claim_id));
                cand.delivery.insert("discord".into(), Value::Object(obj));
            }
            if cand.claim_telegram {
                let mut obj = cand
                    .delivery
                    .get("telegram")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                obj.insert("in_flight_until".into(), json!(in_flight_until_iso));
                obj.insert("claim_id".into(), json!(claim_id));
                cand.delivery.insert("telegram".into(), Value::Object(obj));
            }
            tx.execute(
                "UPDATE release_items SET alert_delivery_json = ? WHERE id = ?",
                &[
                    DbValue::from(dumps_json(&Value::Object(cand.delivery))),
                    DbValue::from(cand.id.as_str()),
                ],
            )
            .await?;
            claimed_items.push(ClaimedAlert {
                id: cand.id,
                title: cand.title,
                url: cand.url,
                publisher: cand.publisher,
                claim_discord: cand.claim_discord,
                claim_telegram: cand.claim_telegram,
            });
        }

        tx.commit().await?;
    }

    let mut discord_sent = 0usize;
    let mut telegram_sent = 0usize;
    let mut newly_dead_lettered = 0usize;

    // Phase 2: Dispatch external HTTP POSTs outside any DB lock with bounded concurrency (4 workers)
    // and serialized + paced Discord webhook sends (`allowed_mentions: {parse: []}`, <=2000 chars,
    // Retry-After handling; VB-M47).
    let phase2_start = std::time::Instant::now();
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    let discord_pace_lock =
        std::sync::Arc::new(tokio::sync::Mutex::new(None::<tokio::time::Instant>));
    let pace_discord_prod = cfg.require_https && !cfg.allow_private;
    let mut join_set = tokio::task::JoinSet::new();
    for item in claimed_items {
        let sem_c = std::sync::Arc::clone(&sem);
        let discord_lock_c = std::sync::Arc::clone(&discord_pace_lock);
        let discord_url = cfg.discord_url.clone();
        let telegram_url = cfg.telegram_url.clone();
        let telegram_chat_id = cfg.telegram_chat_id.clone();
        let telegram_secret = cfg.telegram_secret.clone();
        let require_https = cfg.require_https;
        let allow_private = cfg.allow_private;
        join_set.spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            let discord_msg = format_discord_alert_content(&item.publisher, &item.title, &item.url);
            let telegram_msg = format!(
                "[AI Watchdogs India] New release ({}): {}\n{}",
                item.publisher, item.title, item.url
            );
            let discord_fut = async {
                if item.claim_discord {
                    if let Some(ref d_url) = discord_url {
                        let mut last_send = discord_lock_c.lock().await;
                        if pace_discord_prod {
                            if let Some(prev) = *last_send {
                                let elapsed = prev.elapsed();
                                let min_gap = Duration::from_millis(250);
                                if elapsed < min_gap {
                                    tokio::time::sleep(min_gap - elapsed).await;
                                }
                            }
                        }
                        let secrets = [d_url.as_str()];
                        let res = post_json_ssrf_safe_detailed(
                            d_url,
                            &json!({
                                "content": discord_msg,
                                "allowed_mentions": { "parse": [] }
                            }),
                            Duration::from_secs(8),
                            require_https,
                            allow_private,
                            &secrets,
                        )
                        .await;
                        *last_send = Some(tokio::time::Instant::now());
                        Some(res)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            let telegram_fut = async {
                if item.claim_telegram {
                    if let (Some(ref tg_url), Some(ref tg_chat)) =
                        (&telegram_url, &telegram_chat_id)
                    {
                        let mut secrets: Vec<&str> = vec![tg_url.as_str()];
                        if let Some(ref tok) = telegram_secret {
                            secrets.push(tok.as_str());
                        }
                        Some(
                            post_json_ssrf_safe_detailed(
                                tg_url,
                                &json!({
                                    "chat_id": tg_chat,
                                    "text": telegram_msg,
                                    "disable_web_page_preview": true
                                }),
                                Duration::from_secs(8),
                                require_https,
                                allow_private,
                                &secrets,
                            )
                            .await,
                        )
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            let (discord_outcome, telegram_outcome) = tokio::join!(discord_fut, telegram_fut);
            (item, discord_outcome, telegram_outcome)
        });
    }

    let mut dispatched = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(res) => dispatched.push(res),
            Err(je) => tracing::error!(error = %je, "alert dispatch worker failed"),
        }
    }

    // Phase 3: Merge outcomes atomically, verifying `fresh["claim_id"] == claim_id` before
    // overwriting non-success state and honoring HTTP 429 `Retry-After` without dead-lettering (VB-M47).
    for (item, discord_outcome, telegram_outcome) in dispatched {
        let mut tx = db.tx_no_bump().await?;
        if tx.is_postgres() {
            tx.query_opt(
                "SELECT pg_advisory_xact_lock(?)",
                &[DbValue::Int(PG_RELEASE_SCAN_ADVISORY_LOCK_KEY)],
            )
            .await?;
        }
        let Some(fresh) = tx
            .query_opt(
                "SELECT discord_notified_at, telegram_notified_at, alert_delivery_json \
                 FROM release_items WHERE id = ?",
                &[DbValue::from(item.id.as_str())],
            )
            .await?
        else {
            tx.commit().await?;
            continue;
        };

        let eff_now = now
            + ChronoDuration::from_std(phase2_start.elapsed())
                .unwrap_or_else(|_| ChronoDuration::zero());
        let eff_now_iso = eff_now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        let existing_d_at = fresh.get_opt_str("discord_notified_at");
        let existing_t_at = fresh.get_opt_str("telegram_notified_at");
        let mut delivery = loads_json(
            fresh.get_opt_str("alert_delivery_json").as_deref(),
            json!({}),
        )
        .as_object()
        .cloned()
        .unwrap_or_default();

        let mut set_discord_at: Option<String> = None;
        let mut set_telegram_at: Option<String> = None;

        if let Some(outcome) = discord_outcome {
            if existing_d_at.is_none() {
                let fresh_claim_id = delivery
                    .get("discord")
                    .and_then(|v| v.get("claim_id"))
                    .and_then(Value::as_str);
                let claim_owned = fresh_claim_id == Some(claim_id.as_str());
                let prev = parse_channel_state(&delivery, "discord");
                match outcome {
                    Ok((code, _)) if (200..300).contains(&code) => {
                        set_discord_at = Some(eff_now_iso.clone());
                        delivery.insert(
                            "discord".into(),
                            json!({
                                "ok": true,
                                "at": eff_now_iso,
                                "attempts": prev.attempts + 1,
                            }),
                        );
                        discord_sent += 1;
                    }
                    Ok((429, retry_after_secs)) if claim_owned => {
                        let delay = retry_after_secs
                            .map(|s| s as i64)
                            .unwrap_or_else(|| {
                                compute_retry_backoff_secs(
                                    prev.attempts.saturating_add(1),
                                    cfg.backoff_base_secs,
                                )
                            })
                            .clamp(1, ALERT_BACKOFF_MAX_SECS);
                        let next_at = (eff_now + ChronoDuration::seconds(delay))
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        delivery.insert(
                            "discord".into(),
                            json!({
                                "ok": false,
                                "status": 429,
                                "rate_limited": true,
                                "at": eff_now_iso,
                                "attempts": prev.attempts,
                                "dead_letter": false,
                                "next_attempt_at": next_at,
                            }),
                        );
                    }
                    Ok((code, _)) if claim_owned => {
                        let attempts = prev.attempts + 1;
                        let is_dl = attempts >= MAX_ALERT_ATTEMPTS;
                        if is_dl {
                            newly_dead_lettered += 1;
                        }
                        let next_at = (!is_dl).then(|| {
                            let delay = compute_retry_backoff_secs(attempts, cfg.backoff_base_secs);
                            (eff_now + ChronoDuration::seconds(delay))
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                        });
                        delivery.insert(
                            "discord".into(),
                            json!({
                                "ok": false,
                                "status": code,
                                "at": eff_now_iso,
                                "attempts": attempts,
                                "dead_letter": is_dl,
                                "next_attempt_at": next_at,
                            }),
                        );
                    }
                    Err(err_msg) if claim_owned => {
                        let attempts = prev.attempts + 1;
                        let is_dl = attempts >= MAX_ALERT_ATTEMPTS;
                        if is_dl {
                            newly_dead_lettered += 1;
                        }
                        let next_at = (!is_dl).then(|| {
                            let delay = compute_retry_backoff_secs(attempts, cfg.backoff_base_secs);
                            (eff_now + ChronoDuration::seconds(delay))
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                        });
                        delivery.insert(
                            "discord".into(),
                            json!({
                                "ok": false,
                                "error": redact_release_secrets(&err_msg, &[]),
                                "at": eff_now_iso,
                                "attempts": attempts,
                                "dead_letter": is_dl,
                                "next_attempt_at": next_at,
                            }),
                        );
                    }
                    _ => {
                        // Claim was superseded by another worker after TTL expiry; do not clobber its active lease!
                    }
                }
            }
        }

        if let Some(outcome) = telegram_outcome {
            if existing_t_at.is_none() {
                let fresh_claim_id = delivery
                    .get("telegram")
                    .and_then(|v| v.get("claim_id"))
                    .and_then(Value::as_str);
                let claim_owned = fresh_claim_id == Some(claim_id.as_str());
                let prev = parse_channel_state(&delivery, "telegram");
                match outcome {
                    Ok((code, _)) if (200..300).contains(&code) => {
                        set_telegram_at = Some(eff_now_iso.clone());
                        delivery.insert(
                            "telegram".into(),
                            json!({
                                "ok": true,
                                "at": eff_now_iso,
                                "attempts": prev.attempts + 1,
                            }),
                        );
                        telegram_sent += 1;
                    }
                    Ok((429, retry_after_secs)) if claim_owned => {
                        let delay = retry_after_secs
                            .map(|s| s as i64)
                            .unwrap_or_else(|| {
                                compute_retry_backoff_secs(
                                    prev.attempts.saturating_add(1),
                                    cfg.backoff_base_secs,
                                )
                            })
                            .clamp(1, ALERT_BACKOFF_MAX_SECS);
                        let next_at = (eff_now + ChronoDuration::seconds(delay))
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        delivery.insert(
                            "telegram".into(),
                            json!({
                                "ok": false,
                                "status": 429,
                                "rate_limited": true,
                                "at": eff_now_iso,
                                "attempts": prev.attempts,
                                "dead_letter": false,
                                "next_attempt_at": next_at,
                            }),
                        );
                    }
                    Ok((code, _)) if claim_owned => {
                        let attempts = prev.attempts + 1;
                        let is_dl = attempts >= MAX_ALERT_ATTEMPTS;
                        if is_dl {
                            newly_dead_lettered += 1;
                        }
                        let next_at = (!is_dl).then(|| {
                            let delay = compute_retry_backoff_secs(attempts, cfg.backoff_base_secs);
                            (eff_now + ChronoDuration::seconds(delay))
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                        });
                        delivery.insert(
                            "telegram".into(),
                            json!({
                                "ok": false,
                                "status": code,
                                "at": eff_now_iso,
                                "attempts": attempts,
                                "dead_letter": is_dl,
                                "next_attempt_at": next_at,
                            }),
                        );
                    }
                    Err(err_msg) if claim_owned => {
                        let attempts = prev.attempts + 1;
                        let is_dl = attempts >= MAX_ALERT_ATTEMPTS;
                        if is_dl {
                            newly_dead_lettered += 1;
                        }
                        let next_at = (!is_dl).then(|| {
                            let delay = compute_retry_backoff_secs(attempts, cfg.backoff_base_secs);
                            (eff_now + ChronoDuration::seconds(delay))
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                        });
                        delivery.insert(
                            "telegram".into(),
                            json!({
                                "ok": false,
                                "error": redact_release_secrets(&err_msg, &[]),
                                "at": eff_now_iso,
                                "attempts": attempts,
                                "dead_letter": is_dl,
                                "next_attempt_at": next_at,
                            }),
                        );
                    }
                    _ => {
                        // Claim was superseded by another worker after TTL expiry; do not clobber its active lease!
                    }
                }
            }
        }

        tx.execute(
            "UPDATE release_items \
             SET discord_notified_at = COALESCE(discord_notified_at, ?), \
                 telegram_notified_at = COALESCE(telegram_notified_at, ?), \
                 alert_delivery_json = ? \
             WHERE id = ?",
            &[
                DbValue::from(set_discord_at.as_deref()),
                DbValue::from(set_telegram_at.as_deref()),
                DbValue::from(dumps_json(&Value::Object(delivery))),
                DbValue::from(item.id.as_str()),
            ],
        )
        .await?;
        tx.commit().await?;
    }

    Ok(json!({
        "discord_sent": discord_sent,
        "telegram_sent": telegram_sent,
        "skipped_backoff": skipped_backoff,
        "dead_lettered": dead_lettered + newly_dead_lettered,
        "configured": true,
    }))
}

/// List stored English releases with live `task_status` joined from `tasks`.
pub async fn list_releases(
    db: &Database,
    category: Option<&str>,
    feed_id: Option<&str>,
    limit: usize,
    offset: usize,
) -> Result<Value, DbError> {
    let eff_limit = limit.clamp(1, 200) as i64;
    let eff_offset = offset.min(50_000) as i64;
    let read = db.read().await;

    // VB2-AWD-M16 / HR-14: Use literal `r.status != 'non_english'` (matching NON_ENGLISH_STATUS)
    // so SQLite & PostgreSQL query planners can use partial expression indexes defined with
    // `WHERE status != 'non_english'` instead of full table scans + temp B-tree sorts.
    let mut clauses = vec![format!("r.status != '{NON_ENGLISH_STATUS}'")];
    let mut params: Vec<DbValue> = Vec::new();
    // VB2-AWD-H04: Normalize category/feed case defensively in the DB layer as well.
    let norm_cat = category
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let norm_fid = feed_id
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(ref cat) = norm_cat {
        clauses.push("r.category = ?".to_string());
        params.push(DbValue::from(cat.as_str()));
    }
    if let Some(ref fid) = norm_fid {
        clauses.push("r.feed_id = ?".to_string());
        params.push(DbValue::from(fid.as_str()));
    }
    let where_sql = clauses.join(" AND ");

    // HUB-30 / VB2-AWD-H14 (HR-06): Compute filtered total via an index-only COUNT(*) on
    // `release_items`, then paginate inside a top-N subquery BEFORE `LEFT JOIN tasks` and
    // `TASK_NOT_QUARANTINED_SQL` so the join & quarantine check execute only on the <=200
    // returned page rows rather than materializing the entire release history.
    let count_sql = format!("SELECT COUNT(*) AS c FROM release_items r WHERE {where_sql}");
    let total = read
        .query_opt(&count_sql, &params)
        .await?
        .map(|r| r.get_i64("c"))
        .unwrap_or(0);
    let rows = if total == 0 || eff_offset >= total {
        Vec::new()
    } else {
        let mut page_params = params.clone();
        page_params.push(DbValue::Int(eff_limit));
        page_params.push(DbValue::Int(eff_offset));
        let query_sql = format!(
            "SELECT r.id, r.feed_id, r.category, r.title, r.url, r.publisher, r.published_at, \
             r.first_seen_at, r.status, \
             CASE WHEN t.id IS NOT NULL AND r.status != 'manual_only' THEN r.task_id ELSE NULL END AS task_id, \
             CASE WHEN t.id IS NOT NULL AND r.status != 'manual_only' THEN t.status ELSE NULL END AS task_status \
             FROM (\
               SELECT r.id, r.feed_id, r.category, r.title, r.url, r.publisher, r.published_at, \
                      r.first_seen_at, r.status, r.task_id \
               FROM release_items r \
               WHERE {where_sql} \
               ORDER BY COALESCE(r.published_at, r.first_seen_at) DESC, r.first_seen_at DESC, r.id DESC \
               LIMIT ? OFFSET ?\
             ) r \
             LEFT JOIN tasks t ON t.id = r.task_id AND {TASK_NOT_QUARANTINED_SQL} \
             ORDER BY COALESCE(r.published_at, r.first_seen_at) DESC, r.first_seen_at DESC, r.id DESC"
        );
        read.query_all(&query_sql, &page_params).await?
    };
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get_str("id"),
                "feed_id": r.get_str("feed_id"),
                "category": r.get_str("category"),
                "title": r.get_str("title"),
                "url": r.get_str("url"),
                "publisher": r.get_str("publisher"),
                "published_at": r.get_opt_str("published_at"),
                "first_seen_at": r.get_str("first_seen_at"),
                "status": r.get_str("status"),
                "task_id": r.get_opt_str("task_id"),
                "task_status": r.get_opt_str("task_status"),
            })
        })
        .collect();

    let cat_rows = read
        .query_all(
            &format!(
                "SELECT category, COUNT(*) AS c FROM release_items \
                 WHERE status != '{NON_ENGLISH_STATUS}' GROUP BY category"
            ),
            &[],
        )
        .await?;
    let cat_counts: HashMap<String, i64> = cat_rows
        .into_iter()
        .map(|r| (r.get_str("category"), r.get_i64("c")))
        .collect();
    let categories: Vec<Value> = RELEASE_CATEGORIES
        .iter()
        .map(|&(id, label)| {
            json!({
                "id": id,
                "label": label,
                "count": cat_counts.get(id).copied().unwrap_or(0),
            })
        })
        .collect();

    Ok(json!({
        "items": items,
        "total": total,
        "limit": eff_limit,
        "offset": eff_offset,
        "categories": categories,
    }))
}

pub async fn feed_statuses(db: &Database, sanitize_errors: bool) -> Result<Vec<Value>, DbError> {
    let read = db.read().await;
    let rows = read
        .query_all("SELECT * FROM release_feed_status", &[])
        .await?;
    let by_id: HashMap<String, Map<String, Value>> = rows
        .into_iter()
        .map(|r| {
            let mut m = Map::new();
            m.insert(
                "last_checked_at".into(),
                json!(r.get_opt_str("last_checked_at")),
            );
            m.insert("last_ok_at".into(), json!(r.get_opt_str("last_ok_at")));
            let err = r.get_opt_str("last_error").map(|e| {
                if sanitize_errors {
                    "Feed temporarily unavailable".to_string()
                } else {
                    e
                }
            });
            m.insert("last_error".into(), json!(err));
            m.insert("last_new_count".into(), json!(r.get_i64("last_new_count")));
            m.insert("total_items".into(), json!(r.get_i64("total_items")));
            (r.get_str("feed_id"), m)
        })
        .collect();

    let out = FEEDS
        .iter()
        .map(|f| {
            let st = by_id.get(f.id);
            let configured = f
                .requires_env
                .is_none_or(|k| !std::env::var(k).unwrap_or_default().trim().is_empty());
            json!({
                "id": f.id,
                "name": f.name,
                "publisher": f.publisher,
                "category": f.category,
                "configured": configured,
                "enabled": configured,
                "source_url": f.url,
                "auto_project_slug": f.auto_project.map(|p| p.slug),
                "last_checked_at": st.and_then(|m| m.get("last_checked_at")).cloned().unwrap_or(Value::Null),
                "last_ok_at": st.and_then(|m| m.get("last_ok_at")).cloned().unwrap_or(Value::Null),
                "last_error": st.and_then(|m| m.get("last_error")).cloned().unwrap_or(Value::Null),
                "last_new_count": st.and_then(|m| m.get("last_new_count")).cloned().unwrap_or(json!(0)),
                "total_items": st.and_then(|m| m.get("total_items")).cloned().unwrap_or(json!(0)),
            })
        })
        .collect();
    Ok(out)
}

pub async fn atom_entries(db: &Database, limit: usize) -> Result<Vec<FeedEntry>, DbError> {
    let read = db.read().await;
    let rows = read
        .query_all(
            &format!(
                "SELECT id, category, title, url, publisher, published_at, first_seen_at \
                 FROM release_items WHERE status != '{NON_ENGLISH_STATUS}' \
                 ORDER BY COALESCE(published_at, first_seen_at) DESC, first_seen_at DESC, id DESC \
                 LIMIT ?"
            ),
            &[DbValue::Int(limit.clamp(1, 200) as i64)],
        )
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| FeedEntry {
            key: format!("release-{}", r.get_str("id")),
            updated: r
                .get_opt_str("published_at")
                .or_else(|| r.get_opt_str("first_seen_at"))
                .unwrap_or_else(|| crate::feed::EPOCH.to_string()),
            term: format!("release_{}", r.get_str("category")),
            title: r.get_str("title"),
            path: "/releases".to_string(),
            href: Some(r.get_str("url")),
            summary: format!("{} · {}", r.get_str("publisher"), r.get_str("category")),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_based_english_classifier_matches_v27() {
        assert!(is_english_title("Union Budget 2026-27 Demand for Grants"));
        assert!(is_english_title(
            "Launch of the PM-KISAN (पीएम-किसान) portal for farmers"
        ));
        assert!(!is_english_title("PM-KISAN (पीएम किसान की किस्त जारी)"));
        assert!(!is_english_title("प्रेस विज्ञप्ति: नई योजना की घोषणा"));
    }

    #[tokio::test]
    async fn release_bootstrap_guard_and_live_task_status_join() {
        let db = Database::open_in_memory().await.expect("db");
        let item = ReleaseItem {
            id: ReleaseItem::compute_id("https://cag.gov.in/en/audit-report/details/999"),
            feed_id: "cag".into(),
            category: "audit".into(),
            title: "Union Government Audit Report No. 1 of 2026".into(),
            url: "https://cag.gov.in/en/audit-report/details/999".into(),
            publisher: "CAG".into(),
            published_at: Some("2026-11-20T00:00:00Z".into()),
        };

        // 0-item scan must NOT consume bootstrap baseline
        let r0 = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "cag".into(),
                items: vec![],
                error: None,
                skipped: false,
                ..Default::default()
            }],
        )
        .await
        .expect("0-item");
        assert_eq!(r0["new_count"], json!(0));

        // First real scan is baseline -> 0 alerts / new_items
        let r1 = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "cag".into(),
                items: vec![item],
                error: None,
                skipped: false,
                ..Default::default()
            }],
        )
        .await
        .expect("baseline");
        assert_eq!(r1["new_count"], json!(0));

        // Second scan with a new item -> recorded as 'new'
        let item2 = ReleaseItem {
            id: ReleaseItem::compute_id("https://cag.gov.in/en/audit-report/details/1000"),
            feed_id: "cag".into(),
            category: "audit".into(),
            title: "Union Government Audit Report No. 2 of 2026".into(),
            url: "https://cag.gov.in/en/audit-report/details/1000".into(),
            publisher: "CAG".into(),
            published_at: Some("2026-11-21T00:00:00Z".into()),
        };
        let r2 = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "cag".into(),
                items: vec![item2],
                error: None,
                skipped: false,
                ..Default::default()
            }],
        )
        .await
        .expect("second");
        assert_eq!(r2["new_count"], json!(1));

        let listed = list_releases(&db, None, None, 20, 0).await.expect("list");
        assert_eq!(listed["total"], json!(2));
    }

    #[test]
    fn d31_bsec2_redacts_feed_discord_and_telegram_credentials() {
        let feed_err = "error sending request for url (https://api.data.gov.in/lists?format=json&api-key=SUPERSECRETKEY999): timed out";
        let scrubbed_feed = redact_release_secrets(feed_err, &["SUPERSECRETKEY999"]);
        assert!(
            !scrubbed_feed.contains("SUPERSECRETKEY999"),
            "got {scrubbed_feed}"
        );
        assert!(scrubbed_feed.contains("[REDACTED]"));

        let discord_err =
            "POST https://discord.com/api/webhooks/1234567890/AbCdEfGhIjKlMnOpQrStUvWxYz failed";
        let scrubbed_discord = redact_release_secrets(discord_err, &[]);
        assert!(
            !scrubbed_discord.contains("AbCdEfGhIjKlMnOpQrStUvWxYz"),
            "got {scrubbed_discord}"
        );

        let tg_err =
            "POST https://api.telegram.org/bot123456789:AAHsecretToken_9999999/sendMessage refused";
        let scrubbed_tg = redact_release_secrets(tg_err, &[]);
        assert!(
            !scrubbed_tg.contains("AAHsecretToken_9999999"),
            "got {scrubbed_tg}"
        );
    }

    #[tokio::test]
    async fn d31_store_results_redacts_secrets_in_db_and_summary() {
        let db = Database::open_in_memory().await.expect("db");
        let summary = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "data-gov-in".into(),
                items: vec![],
                error: Some(
                    "Fetch failed: https://api.data.gov.in/lists?format=json&api-key=TOPSECRET1234"
                        .into(),
                ),
                skipped: false,
                ..Default::default()
            }],
        )
        .await
        .expect("store");
        let sum_str = summary.to_string();
        assert!(
            !sum_str.contains("TOPSECRET1234"),
            "summary leaked key: {sum_str}"
        );

        let statuses = feed_statuses(&db, false).await.expect("statuses");
        let st_str = json!(statuses).to_string();
        assert!(
            !st_str.contains("TOPSECRET1234"),
            "DB status leaked key: {st_str}"
        );
    }

    #[tokio::test]
    async fn bsec3_ssrf_blocks_private_and_metadata_ips() {
        let err_loopback = fetch_url_ssrf_safe_bounded(
            "https://127.0.0.1/feed.xml",
            MAX_FEED_BYTES,
            Duration::from_secs(2),
            MAX_FEED_REDIRECTS,
            true,
            false,
            &[],
        )
        .await
        .expect_err("must block loopback");
        assert!(
            err_loopback.to_ascii_lowercase().contains("ssrf")
                || err_loopback.to_ascii_lowercase().contains("private")
                || err_loopback.to_ascii_lowercase().contains("public")
        );

        let err_meta = fetch_url_ssrf_safe_bounded(
            "https://169.254.169.254/latest/meta-data/",
            MAX_FEED_BYTES,
            Duration::from_secs(2),
            MAX_FEED_REDIRECTS,
            true,
            false,
            &[],
        )
        .await
        .expect_err("must block metadata IP");
        assert!(!err_meta.is_empty());

        let err_http = fetch_url_ssrf_safe_bounded(
            "http://example.com/feed.xml",
            MAX_FEED_BYTES,
            Duration::from_secs(2),
            MAX_FEED_REDIRECTS,
            true,
            false,
            &[],
        )
        .await
        .expect_err("must require https");
        assert!(!err_http.is_empty());

        // Verify redirect hop limit enforcement & that webhook POSTs never follow redirects (Policy::none)
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/loop\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let err_redir = fetch_url_ssrf_safe_bounded(
            &format!("http://{addr}/start"),
            MAX_FEED_BYTES,
            Duration::from_secs(3),
            2,
            false,
            true,
            &[],
        )
        .await
        .expect_err("must enforce max_redirects");
        assert!(err_redir.contains("Too many redirects"), "got {err_redir}");

        let post_status = post_json_ssrf_safe(
            &format!("http://{addr}/webhook"),
            &json!({"content": "hi"}),
            Duration::from_secs(3),
            false,
            true,
            &[],
        )
        .await
        .expect("POST must return 302 without following redirect");
        assert_eq!(post_status, 302);
    }

    #[tokio::test]
    async fn d86_bounded_streaming_rejects_oversized_content_length_and_chunked_body() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        // 1. Server advertising oversized Content-Length
        let listener1 = TcpListener::bind("127.0.0.1:0").await.expect("bind1");
        let addr1 = listener1.local_addr().expect("addr1");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener1.accept().await {
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\nhello")
                    .await;
            }
        });
        let err1 = fetch_url_ssrf_safe_bounded(
            &format!("http://{addr1}/huge"),
            1024,
            Duration::from_secs(3),
            3,
            false,
            true,
            &[],
        )
        .await
        .expect_err("must reject large Content-Length");
        assert!(err1.contains("MAX_FEED_BYTES"), "got {err1}");

        // 2. Server streaming chunked body exceeding limit without Content-Length
        let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
        let addr2 = listener2.local_addr().expect("addr2");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener2.accept().await {
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .await;
                let chunk = "A".repeat(600);
                let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                for _ in 0..5 {
                    if sock.write_all(frame.as_bytes()).await.is_err() {
                        break;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            }
        });
        let err2 = fetch_url_ssrf_safe_bounded(
            &format!("http://{addr2}/chunked"),
            1024,
            Duration::from_secs(3),
            3,
            false,
            true,
            &[],
        )
        .await
        .expect_err("must abort oversized chunked stream");
        assert!(err2.contains("MAX_FEED_BYTES"), "got {err2}");

        // 3. Server returning small valid body succeeds
        let listener3 = TcpListener::bind("127.0.0.1:0").await.expect("bind3");
        let addr3 = listener3.local_addr().expect("addr3");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener3.accept().await {
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                    .await;
            }
        });
        let ok = fetch_url_ssrf_safe_bounded(
            &format!("http://{addr3}/small"),
            1024,
            Duration::from_secs(3),
            3,
            false,
            true,
            &[],
        )
        .await
        .expect("small ok");
        assert_eq!(ok, b"hello");
    }

    #[tokio::test]
    async fn d83_d85_concurrent_alert_claim_no_duplicates_no_clobber_and_fair_retry_queue() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let db = Database::open_in_memory().await.expect("db");
        let base_ts = DateTime::parse_from_rfc3339("2026-12-01T10:00:00Z")
            .expect("ts")
            .with_timezone(&Utc);

        // Insert 12 queued release items (2 older + 10 newer)
        {
            let mut tx = db.tx().await.expect("tx");
            for i in 0..12 {
                let ts = (base_ts + ChronoDuration::minutes(i))
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                let id = format!("rel-item-{i:02}");
                let url = format!("https://cag.gov.in/en/audit-report/details/{}", 5000 + i);
                tx.execute(
                    "INSERT INTO release_items \
                     (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                     VALUES (?, 'cag', 'audit', ?, ?, 'CAG', ?, 'queued')",
                    &[
                        DbValue::from(id.as_str()),
                        DbValue::from(format!("Audit Report {i:02}")),
                        DbValue::from(url.as_str()),
                        DbValue::from(ts.as_str()),
                    ],
                )
                .await
                .expect("insert");
            }
            tx.commit().await.expect("commit");
        }

        // Mock Discord server that FAILS (500) on items 00..=09 and SUCCEEDS (200) on items 10..=11,
        // and mock Telegram server that ALWAYS succeeds (200) with a brief delay to exercise concurrency.
        let discord_hits = Arc::new(AtomicUsize::new(0));
        let telegram_hits = Arc::new(AtomicUsize::new(0));

        let d_listener = TcpListener::bind("127.0.0.1:0").await.expect("d_bind");
        let d_addr = d_listener.local_addr().expect("d_addr");
        let d_hits_srv = Arc::clone(&discord_hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = d_listener.accept().await {
                let hits = Arc::clone(&d_hits_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    hits.fetch_add(1, Ordering::SeqCst);
                    let ok = req.contains("Audit Report 10") || req.contains("Audit Report 11");
                    let resp = if ok {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                    } else {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nfail"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let t_listener = TcpListener::bind("127.0.0.1:0").await.expect("t_bind");
        let t_addr = t_listener.local_addr().expect("t_addr");
        let t_hits_srv = Arc::clone(&telegram_hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = t_listener.accept().await {
                let hits = Arc::clone(&t_hits_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                });
            }
        });

        let cfg1 = AlertDeliveryConfig {
            discord_url: Some(format!("http://{d_addr}/discord")),
            telegram_url: Some(format!(
                "http://{t_addr}/bot123456:SECRETTOKEN999999/sendMessage"
            )),
            telegram_chat_id: Some("chat-1".into()),
            telegram_secret: Some("123456:SECRETTOKEN999999".into()),
            require_https: false,
            allow_private: true,
            batch_limit_per_channel: 10,
            backoff_base_secs: 300,
            now: base_ts + ChronoDuration::hours(1),
        };

        // Run TWO overlapping scans concurrently (D-83): total Telegram deliveries across both
        // concurrent scans for all 12 items must be EXACTLY 12 (zero duplicates!).
        let (r1, r2) = tokio::join!(
            send_or_retry_alerts_with_config(&db, &cfg1),
            send_or_retry_alerts_with_config(&db, &cfg1)
        );
        let r1 = r1.expect("r1");
        let r2 = r2.expect("r2");
        let total_tg =
            r1["telegram_sent"].as_u64().unwrap_or(0) + r2["telegram_sent"].as_u64().unwrap_or(0);
        let total_dc =
            r1["discord_sent"].as_u64().unwrap_or(0) + r2["discord_sent"].as_u64().unwrap_or(0);
        assert_eq!(
            total_tg, 12,
            "all 12 Telegram alerts delivered with zero duplicates"
        );
        assert_eq!(telegram_hits.load(Ordering::SeqCst), 12);
        // Because the 10 failing Discord items (00..09) get backed off immediately on scan 1,
        // the remaining 2 healthy items (10..11) are NOT starved and succeed on Discord!
        assert_eq!(
            total_dc, 2,
            "healthy Discord items must not be starved by 10 failing items"
        );

        // Verify committed timestamp is preserved and cannot be overwritten on subsequent scans
        let saved_ts = {
            let r = db.read().await;
            r.query_opt(
                "SELECT discord_notified_at FROM release_items WHERE id = 'rel-item-10'",
                &[],
            )
            .await
            .expect("q")
            .expect("row")
            .get_opt_str("discord_notified_at")
            .expect("notified_at")
        };

        // Advance time through remaining retries until items 00..09 reach dead_letter (D-85)
        for step in 1..=MAX_ALERT_ATTEMPTS {
            let mut cfg_next = cfg1.clone();
            cfg_next.now = base_ts + ChronoDuration::hours(1 + (step as i64) * 2);
            let _ = send_or_retry_alerts_with_config(&db, &cfg_next)
                .await
                .expect("retry");
        }
        let check_row = {
            let r = db.read().await;
            let row0 = r
                .query_opt(
                    "SELECT alert_delivery_json FROM release_items WHERE id = 'rel-item-00'",
                    &[],
                )
                .await
                .expect("q0")
                .expect("r0");
            let row10 = r
                .query_opt(
                    "SELECT discord_notified_at FROM release_items WHERE id = 'rel-item-10'",
                    &[],
                )
                .await
                .expect("q10")
                .expect("r10");
            (
                row0.get_str("alert_delivery_json"),
                row10.get_opt_str("discord_notified_at").unwrap_or_default(),
            )
        };
        let dl_json: Value = serde_json::from_str(&check_row.0).expect("json");
        assert_eq!(dl_json["discord"]["dead_letter"], json!(true));
        assert_eq!(dl_json["discord"]["attempts"], json!(MAX_ALERT_ATTEMPTS));
        assert!(!check_row.0.contains("SECRETTOKEN999999"));
        assert_eq!(
            check_row.1, saved_ts,
            "committed timestamp must never change"
        );
    }

    #[test]
    fn f128_parse_rss_prefers_atom_published_over_updated_and_keeps_valid_fallback() {
        let feed = ReleaseFeed {
            id: "test-atom",
            name: "Test Atom",
            publisher: "RBI",
            url: "https://www.rbi.org.in/rss.xml",
            extra_urls: &[],
            kind: "atom",
            category: "circular",
            hosts: &["rbi.org.in"],
            allowed_domains: &[],
            exclude_pattern: None,
            requires_env: None,
            classify_titles: false,
            auto_project: None,
        };
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <title>Reserve Bank Notification on Sovereign Gold Bonds</title>
    <link href="https://rbi.org.in/scripts/NotificationUser.aspx?Id=101" />
    <published>2026-08-01T10:00:00Z</published>
    <updated>2026-10-15T12:00:00Z</updated>
  </entry>
  <entry>
    <title>Reserve Bank Circular Updated Date Only</title>
    <link href="https://rbi.org.in/scripts/NotificationUser.aspx?Id=102" />
    <published>not-a-valid-date</published>
    <updated>2026-09-12T08:30:00Z</updated>
  </entry>
</feed>"#;
        let items = parse_rss(xml, &feed).expect("parse atom");
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[0].published_at.as_deref(),
            Some("2026-08-01T10:00:00Z"),
            "F128: must use Atom <published> over <updated>"
        );
        assert_eq!(
            items[1].published_at.as_deref(),
            Some("2026-09-12T08:30:00Z"),
            "F128: must fall back to valid <updated> if <published> is invalid"
        );
    }

    #[tokio::test]
    async fn f130_alert_delivery_cursor_reaches_past_first_500_rows() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let db = Database::open_in_memory().await.expect("db");
        let base_ts = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .expect("ts")
            .with_timezone(&Utc);
        let dead_json = json!({
            "discord": {
                "dead_letter": true,
                "attempts": MAX_ALERT_ATTEMPTS,
                "next_retry_at": "2099-01-01T00:00:00Z"
            }
        })
        .to_string();

        {
            let mut tx = db.tx().await.expect("tx");
            for i in 0..512 {
                let ts = (base_ts + ChronoDuration::seconds(i))
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                let id = format!("rel-cursor-{i:04}");
                let url = format!("https://cag.gov.in/en/audit-report/details/{}", 9000 + i);
                if i < 510 {
                    tx.execute(
                        "INSERT INTO release_items \
                         (id, feed_id, category, title, url, publisher, first_seen_at, status, alert_delivery_json) \
                         VALUES (?, 'cag', 'audit', ?, ?, 'CAG', ?, 'queued', ?)",
                        &[
                            DbValue::from(id.as_str()),
                            DbValue::from(format!("Dead-lettered Report {i:04}")),
                            DbValue::from(url.as_str()),
                            DbValue::from(ts.as_str()),
                            DbValue::from(dead_json.as_str()),
                        ],
                    )
                    .await
                    .expect("insert dead row");
                } else {
                    tx.execute(
                        "INSERT INTO release_items \
                         (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                         VALUES (?, 'cag', 'audit', ?, ?, 'CAG', ?, 'queued')",
                        &[
                            DbValue::from(id.as_str()),
                            DbValue::from(format!("Tail Eligible Report {i:04}")),
                            DbValue::from(url.as_str()),
                            DbValue::from(ts.as_str()),
                        ],
                    )
                    .await
                    .expect("insert eligible tail row");
                }
            }
            tx.commit().await.expect("commit");
        }

        let delivered = Arc::new(AtomicUsize::new(0));
        let delivered_srv = delivered.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let delivered_req = delivered_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    delivered_req.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });

        let cfg = AlertDeliveryConfig {
            discord_url: Some(format!("http://{addr}/webhook")),
            telegram_url: None,
            telegram_chat_id: None,
            telegram_secret: None,
            require_https: false,
            allow_private: true,
            batch_limit_per_channel: 5,
            backoff_base_secs: 60,
            now: base_ts + ChronoDuration::hours(1),
        };
        let res = send_or_retry_alerts_with_config(&db, &cfg)
            .await
            .expect("send alerts");
        assert_eq!(
            res["discord_sent"],
            json!(2),
            "F130: cursor pagination must scan past 500 dead-lettered rows to send tail items: {res}"
        );
        assert_eq!(delivered.load(Ordering::SeqCst), 2);
        srv.abort();
    }

    #[tokio::test]
    async fn hc13_vw02_rss_tag_stack_full_doctype_redirect_hosts_and_feed_statuses() {
        let feed = &FEEDS[0]; // pib.gov.in

        // 1. Nested <source><title> / <media:title> must NOT corrupt item title/link (HC-13).
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/">
          <channel>
            <item>
              <title>Union Budget Expenditure Report 2026</title>
              <link>https://pib.gov.in/PressReleasePage.aspx?PRID=99999</link>
              <source url="https://evil.example"><title>Nested Source Noise</title></source>
              <media:content url="https://evil.example/img.png"><media:title>Nested Media Title</media:title></media:content>
            </item>
          </channel>
        </rss>"#;
        let items = parse_rss(xml, feed).expect("parse_rss");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "Union Budget Expenditure Report 2026");
        assert_eq!(
            items[0].url,
            "https://pib.gov.in/PressReleasePage.aspx?PRID=99999"
        );

        // 2. DOCTYPE placed past 4096 bytes of leading comments must STILL be rejected (HC-13).
        let mut late_doctype = vec![b' '; 5000];
        late_doctype.extend_from_slice(b"<!DOCTYPE rss><rss><channel></channel></rss>");
        assert!(
            parse_rss(&late_doctype, feed).is_err(),
            "late DOCTYPE past 4KB must be rejected"
        );

        // 3. Redirect host-boundary allowlist blocks redirects outside allowed_hosts (HC-13).
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: http://localhost:9/evil\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
            }
        });
        let err = fetch_url_ssrf_safe_bounded_with_hosts(
            &format!("http://{addr}/feed"),
            MAX_FEED_BYTES,
            Duration::from_secs(5),
            3,
            false,
            true,
            &[],
            Some(&["127.0.0.1"]),
        )
        .await
        .expect_err("disallowed redirect host must fail");
        assert!(err.contains("disallowed feed host"), "got: {err}");
        srv.abort();

        // 4. VW-02: feed_statuses emits `enabled` and `source_url` alongside `configured`.
        let db = Database::open_in_memory().await.expect("db");
        let statuses = feed_statuses(&db, true).await.expect("feed_statuses");
        assert!(!statuses.is_empty());
        let pib = statuses
            .iter()
            .find(|f| f["id"] == "pib")
            .expect("pib feed");
        assert_eq!(pib["configured"], json!(true));
        assert_eq!(pib["enabled"], json!(true));
        assert_eq!(pib["source_url"], json!(FEEDS[0].url));
    }

    #[tokio::test]
    async fn clean_link_strips_leading_slash_on_sebi_and_queue_release_handles_cag_cdn_and_rbi_manual_only(
    ) {
        let sebi_feed = FEEDS.iter().find(|f| f.id == "sebi").expect("sebi feed");
        let fixed = clean_link(
            "/https://www.sebi.gov.in/sebi_data/attachdocs/dec-2026/sample.pdf",
            "https://www.sebi.gov.in/sebirss.xml",
            sebi_feed,
        );
        assert_eq!(
            fixed.as_deref(),
            Some("https://www.sebi.gov.in/sebi_data/attachdocs/dec-2026/sample.pdf")
        );

        let db = Database::open_in_memory().await.expect("db");
        let mut tx = db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
             VALUES ('mis-jr', 'just-released', 'Just Released', 'desc', 'disclosure', 'S1', 'Union of India', 'CAG', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .expect("insert mission");
        tx.execute(
            "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
             VALUES ('rel-rbi-1', 'rbi-publications', 'dataset', 'RBI Table 14', 'https://www.rbi.org.in/scripts/AnnualReportPublications.aspx?Id=1', 'RBI', '2026-12-05T01:00:00Z', 'new')",
            &[],
        )
        .await
        .expect("insert rbi");
        tx.execute(
            "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
             VALUES ('rel-cag-1', 'cag', 'audit', 'CAG Report 12 of 2026', 'https://cag.gov.in/en/audit-report/details/125861', 'CAG', '2026-12-05T01:01:00Z', 'new')",
            &[],
        )
        .await
        .expect("insert cag");
        tx.commit().await.expect("commit");

        let res = queue_release_tasks(&db).await.expect("queue_release_tasks");
        assert_eq!(
            res["queued_count"],
            json!(1),
            "only CAG should be auto-queued: {res}"
        );

        let read = db.read().await;
        let rbi_row = read
            .query_opt(
                "SELECT status, task_id FROM release_items WHERE id = 'rel-rbi-1'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rbi_row.get_str("status"), "manual_only");
        assert_eq!(rbi_row.get_opt_str("task_id"), None);

        let cag_task = read
            .query_opt(
                "SELECT payload_json, instructions FROM tasks WHERE id = 'tsk-sw-s1-rel-rel-cag-1'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert!(cag_task.get_str("payload_json").contains(CAG_PDF_CDN_HOST));
        assert!(cag_task.get_str("instructions").contains(CAG_PDF_CDN_HOST));
    }

    #[test]
    fn audit_f09_f10_atom_link_unescaping_rel_precedence_no_doubling_clean_link_and_clean_text() {
        let sebi_feed = ReleaseFeed {
            id: "sebi-test",
            name: "SEBI test",
            publisher: "SEBI",
            url: "https://www.sebi.gov.in/sebirss.xml",
            extra_urls: &[],
            kind: "rss",
            category: "regulation",
            hosts: &["www.sebi.gov.in"],
            allowed_domains: &["www.sebi.gov.in"],
            exclude_pattern: None,
            requires_env: None,
            classify_titles: false,
            auto_project: None,
        };
        let atom_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <title>SEBI Circular on Mutual Funds 2026</title>
    <link rel="self" href="https://www.sebi.gov.in/self/1"/>
    <link rel="alternate" href="https://www.sebi.gov.in/web/?ModId=6&amp;PRID=123"/>
  </entry>
  <entry>
    <title>SEBI Order With Both Href And Text</title>
    <link href="https://www.sebi.gov.in/web/?ModId=7&amp;PRID=456">https://www.sebi.gov.in/web/?ModId=7&amp;PRID=456</link>
  </entry>
</feed>"#;
        let parsed = parse_rss(atom_xml, &sebi_feed).expect("parse atom");
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed[0].url, "https://www.sebi.gov.in/web/?ModId=6&PRID=123",
            "must unescape &amp; and prefer rel=alternate over rel=self"
        );
        assert_eq!(
            parsed[1].url, "https://www.sebi.gov.in/web/?ModId=7&PRID=456",
            "must not double URL when both href attr and element text exist"
        );

        // Finding #10: clean_link handles multiple leading slashes before https://
        assert_eq!(
            clean_link(
                "//https://www.sebi.gov.in/sebi_data/doc.pdf",
                sebi_feed.url,
                &sebi_feed
            )
            .as_deref(),
            Some("https://www.sebi.gov.in/sebi_data/doc.pdf")
        );
        // Finding #10: clean_text does not double-unescape `&amp;lt;tag&amp;gt;` into `<tag>`
        assert_eq!(
            clean_text("Report &amp;lt;script&amp;gt; <b>Title</b>"),
            "Report &lt;script&gt; Title"
        );
    }

    #[tokio::test]
    async fn audit_f11_queue_release_tasks_total_tasks_excludes_hidden_and_quarantined() {
        let db = Database::open_in_memory().await.expect("db");
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
                 VALUES ('mis-jr11', 'just-released', 'Just Released', 'desc', 'disclosure', 'S1', 'Union of India', 'CAG', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("mission");
            // Hidden non_english release item + linked task
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, created_at, updated_at) \
                 VALUES ('tsk-hidden-1', 'mis-jr11', 'just-released', 'S1', 'anomaly_scan', 'Hidden Task', 'inst', 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("hidden task");
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status, task_id) \
                 VALUES ('rel-noneng', 'cag', 'audit', 'Hindi Title', 'https://cag.gov.in/en/audit-report/details/1', 'CAG', '2026-12-01T00:00:00Z', 'non_english', 'tsk-hidden-1')",
                &[],
            )
            .await
            .expect("non_english rel");
            // Task whose finding is quarantined
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, created_at, updated_at) \
                 VALUES ('tsk-qfind-1', 'mis-jr11', 'just-released', 'S1', 'anomaly_scan', 'Quarantined Finding Task', 'inst', 'completed', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("qfind task");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, quarantined, created_at) \
                 VALUES ('fnd-q11', 'mis-jr11', 'just-released', 'disclosure', 'tsk-qfind-1', 'S1', 'Q', 'S', 'E', 'Union', '2024-25', 0.0, 'high', 'S1', 'https://cag.gov.in', 'alice', 'quarantined', 1, '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("q finding");
            // One valid new CAG item to trigger queue_release_tasks total_tasks recalculation
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                 VALUES ('rel-cag-11', 'cag', 'audit', 'CAG Audit Report 11 of 2026', 'https://cag.gov.in/en/audit-report/details/111111', 'CAG', '2026-12-05T01:01:00Z', 'new')",
                &[],
            )
            .await
            .expect("new cag");
            tx.commit().await.expect("commit");
        }
        let res = queue_release_tasks(&db).await.expect("queue");
        assert_eq!(res["queued_count"], json!(1));
        let read = db.read().await;
        let total_tasks = read
            .query_opt(
                "SELECT total_tasks FROM missions WHERE id = 'mis-jr11'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("total_tasks");
        assert_eq!(
            total_tasks, 1,
            "missions.total_tasks must exclude non_english hidden tasks and quarantined-finding tasks"
        );
    }

    #[test]
    fn wave1_feeds_registry_invariants_and_s1_allowed_domains_zero_policy_blocked() {
        use aiwatchdogs_verifiers::swarm_verifier::is_official_public_record_url;
        use std::collections::BTreeSet;

        assert_eq!(FEEDS.len(), 25, "expected 5 legacy + 20 Wave-1 feeds");
        let mut ids = HashSet::new();
        for f in FEEDS {
            assert!(ids.insert(f.id), "duplicate feed id {}", f.id);
        }

        // RBI press dropped; only rbi-publications remains.
        assert!(find_feed("rbi-press").is_none());
        assert!(find_feed("rbi-publications").is_some());

        // Legacy 5 feeds stay on `just-released` (`auto_project: None`).
        for legacy in ["pib", "cag", "rbi-publications", "sebi", "data-gov-in"] {
            let f = find_feed(legacy).unwrap_or_else(|| panic!("missing legacy feed {legacy}"));
            assert!(
                f.auto_project.is_none(),
                "legacy feed {legacy} must route to just-released"
            );
        }

        // data-gov-in keyless catalog discovery
        assert_eq!(find_feed("data-gov-in").unwrap().requires_env, None);

        // PIB switched to English HTML & web host is manual_only (static.pib.gov.in allowed)
        let pib = find_feed("pib").unwrap();
        assert_eq!(pib.url, "https://www.pib.gov.in/allRel.aspx?reg=3&lang=1");
        assert_eq!(pib.kind, "pib_html");
        assert!(is_non_automatable_release_url(
            "https://www.pib.gov.in/PressReleaseDetail.aspx?PRID=2346154"
        ));
        assert!(is_non_automatable_release_url(
            "https://pib.gov.in/PressReleaseDetail.aspx?PRID=2346154"
        ));
        assert!(is_non_automatable_release_url(
            "https://ncsk.nic.in/sites/default/files/annual-report.pdf"
        ));
        assert!(is_non_automatable_release_url(
            "https://www.ncsk.nic.in/report.pdf"
        ));
        assert!(!is_non_automatable_release_url(
            "https://static.pib.gov.in/WriteReadData/specificdocs/documents/2026/oct/doc.pdf"
        ));

        // CAG spans Union (gt=50 pp 1-2), State (gt=49 pp 1-3), Local Bodies (gt=51 p 1)
        let cag = find_feed("cag").unwrap();
        let cag_urls = resolve_feed_urls(cag);
        assert_eq!(cag_urls.len(), 6);
        assert!(cag_urls.iter().any(|u| u.contains("gt=50&page=1")));
        assert!(cag_urls.iter().any(|u| u.contains("gt=50&page=2")));
        assert!(cag_urls.iter().any(|u| u.contains("gt=49&page=1")));
        assert!(cag_urls.iter().any(|u| u.contains("gt=49&page=2")));
        assert!(cag_urls.iter().any(|u| u.contains("gt=49&page=3")));
        assert!(cag_urls.iter().any(|u| u.contains("gt=51&page=1")));

        // Every non-legacy Wave-1 feed has valid auto-project metadata with priority >= 100
        // and EVERY feed's primary/extra/CDN host passes `is_official_public_record_url`
        // under its S1 `allowed_domains` so agents never hit `policy_blocked`.
        let mut auto_count = 0usize;
        for f in FEEDS {
            if !matches!(
                f.id,
                "pib" | "cag" | "rbi-publications" | "sebi" | "data-gov-in"
            ) {
                let meta = f
                    .auto_project
                    .unwrap_or_else(|| panic!("Wave-1 feed {} missing auto_project", f.id));
                assert!(meta.priority >= 100, "{} priority < 100", f.id);
                assert_ne!(meta.slug, RELEASES_PROJECT_SLUG);
                assert!(!meta.title.is_empty());
                assert!(!meta.description.is_empty());
                assert!(!meta.jurisdiction.is_empty());
                assert!(!meta.agency.is_empty());
                assert!(!meta.category.is_empty());
                auto_count += 1;
            }
            let allowed: BTreeSet<String> =
                build_s1_allowed_domains(f.id, f.url).into_iter().collect();
            for host in f.hosts {
                let probe_url = format!("https://{host}/sample.pdf");
                assert!(
                    is_official_public_record_url(&probe_url, &allowed),
                    "feed {} host {host} would hit policy_blocked under allowed_domains={allowed:?}",
                    f.id
                );
            }
        }
        assert_eq!(auto_count, 20);
    }

    #[test]
    fn wave1_parse_datagovin_synthesizes_index_name_and_parses_dates() {
        let feed = find_feed("data-gov-in").expect("data-gov-in");
        let payload = r#"{
          "status": "ok",
          "records": [
            {
              "index_name": "4c6a8969-bc9b-47cc-a86b-20820e1d437a",
              "title": "District-wise Monthly Health Expenditure FY 2025-26",
              "desc": "Fallback description",
              "created_date": "2026-11-12T07:28:32Z",
              "updated_date": "2026-11-19T11:13:56Z"
            },
            {
              "index_name": "99999999-aaaa-bbbb-cccc-111111111111",
              "title": "",
              "desc": "State Budget Receipts Dataset via Desc Field",
              "created": 1764547200
            },
            {
              "index_name": "4c6a8969-bc9b-47cc-a86b-20820e1d437a",
              "title": "Duplicate Index Name Must Be Deduped",
              "created_date": "2026-11-12T07:28:32Z"
            },
            {
              "index_name": "hindi-only-id",
              "title": "राष्ट्रीय स्वास्थ्य डेटा सेट",
              "created_date": "2026-11-12T07:28:32Z"
            }
          ]
        }"#
        .as_bytes();
        let items = parse_datagovin(payload, feed).expect("parse_datagovin");
        assert_eq!(items.len(), 2, "got {items:?}");
        assert_eq!(
            items[0].url,
            "https://api.data.gov.in/resource/4c6a8969-bc9b-47cc-a86b-20820e1d437a"
        );
        assert_eq!(
            items[0].published_at.as_deref(),
            Some("2026-11-12T07:28:32Z")
        );
        assert_eq!(
            items[1].title,
            "State Budget Receipts Dataset via Desc Field"
        );
        assert_eq!(
            items[1].url,
            "https://api.data.gov.in/resource/99999999-aaaa-bbbb-cccc-111111111111"
        );
        assert!(items[1].published_at.is_some());
    }

    #[test]
    fn wave1_parse_pib_english_html_and_sebi_double_origin_and_consultation_listing() {
        // 1. PIB English allRel.aspx parser
        let pib = find_feed("pib").expect("pib");
        let pib_html = r#"<html lang="en"><body>
          <a href="/PressReleaseDetail.aspx?PRID=2346163">AB PM-JAY Achieves Milestone of 50 Crore Ayushman Cards</a>
          <a href="/PressReleaseDetail.aspx?PRID=2346170">MoSPI Releases Provisional GDP Estimates and CPI Inflation Index</a>
          <a href="/PressReleaseDetail.aspx?PRID=2346171">प्रधानमंत्री ने नई योजना का उद्घाटन किया</a>
          <a href="https://static.pib.gov.in/WriteReadData/doc.pdf">Fact Check in Numbers</a>
        </body></html>"#
        .as_bytes();
        let pib_items = parse_pib_english_html(pib_html, pib.url, pib);
        assert_eq!(pib_items.len(), 2, "got {pib_items:?}");
        assert_eq!(
            pib_items[0].url,
            "https://www.pib.gov.in/PressReleaseDetail.aspx?PRID=2346163"
        );
        assert_eq!(pib_items[0].category, "press");
        assert_eq!(
            pib_items[1].category, "dataset",
            "PIB data release title must classify as dataset"
        );

        // 2. SEBI double-origin URL fix, bare host canonicalization, /enforcement/ exclusion, and evil inner host rejection
        let sebi = find_feed("sebi").expect("sebi");
        assert_eq!(
            clean_link(
                "https://www.sebi.gov.in/https://www.sebi.gov.in/sebi_data/attachdocs/dec-2026/sample.pdf",
                sebi.url,
                sebi
            )
            .as_deref(),
            Some("https://www.sebi.gov.in/sebi_data/attachdocs/dec-2026/sample.pdf")
        );
        assert_eq!(
            clean_link(
                "https://sebi.gov.in/sebi_data/attachdocs/dec-2026/bare.pdf",
                sebi.url,
                sebi
            )
            .as_deref(),
            Some("https://www.sebi.gov.in/sebi_data/attachdocs/dec-2026/bare.pdf")
        );
        assert_eq!(
            clean_link(
                "https://www.sebi.gov.in/enforcement/recovery-proceedings/nov-2026/person-pan.html",
                sebi.url,
                sebi
            ),
            None,
            "SEBI /enforcement/ must stay excluded (DPDP PII)"
        );
        assert_eq!(
            clean_link(
                "https://www.sebi.gov.in/https://evil.example/steal.pdf",
                sebi.url,
                sebi
            ),
            None,
            "double-origin unwrapping must still enforce feed.hosts allowlist"
        );

        // 3. SEBI Consultation Papers & Reports HTML listing parser (handles nested PublicCommentAction <a> inside title attr)
        let sebi_consult = find_feed("sebi-consultation-reports").expect("sebi-consult");
        let consult_html = br#"<table><tbody>
          <tr role='row' class='odd'>
            <td>Nov 25, 2026</td>
            <td><a href="https://www.sebi.gov.in/reports-and-statistics/reports/nov-2026/consultation-paper-on-epo_105850.html" target="_blank" title="Consultation paper on Early Pay Out (EPO) of funds for FPOs&#8203;<a href='https://www.sebi.gov.in/sebiweb/publiccommentv2/PublicCommentAction.do?doPublicComments=yes'> Click here to provide your comments </a>" class="points">Consultation paper on Early Pay Out (EPO) of funds for FPOs<a href='https://www.sebi.gov.in/sebiweb/publiccommentv2/PublicCommentAction.do?doPublicComments=yes'> Click here to provide your comments </a></a></td>
          </tr>
        </tbody></table>"#;
        let consult_items = parse_sebi_listing_html(consult_html, sebi_consult.url, sebi_consult);
        assert_eq!(consult_items.len(), 1, "got {consult_items:?}");
        assert_eq!(
            consult_items[0].url,
            "https://www.sebi.gov.in/reports-and-statistics/reports/nov-2026/consultation-paper-on-epo_105850.html"
        );
        assert_eq!(
            consult_items[0].published_at.as_deref(),
            Some("2026-11-25T00:00:00Z")
        );
        assert!(
            !consult_items[0]
                .title
                .to_ascii_lowercase()
                .contains("click here to provide"),
            "got title: {}",
            consult_items[0].title
        );
        assert!(
            !consult_items[0].title.contains("&#8203;")
                && !consult_items[0].title.contains('\u{200b}'),
            "VB-L30/T-1: numeric zero-width entity must be decoded and stripped, got: {:?}",
            consult_items[0].title
        );
    }

    #[test]
    fn wave1_parse_union_json_apis_sansad_cci_and_mospi() {
        // 1. Sansad 18th Lok Sabha Questions
        let ls = find_feed("sansad-ls-questions").expect("sansad-ls-questions");
        let ls_json = br#"[{
          "listOfQuestions": [
            {
              "quesNo": 360,
              "subjects": "Nuclear Power Generation under Atomic Energy Programme",
              "ministry": "ATOMIC ENERGY",
              "date": "12.08.2026",
              "questionsFilePath": "https://sansad.in/getFile/lsapps/loksabhaquestions/annex/188/AS360_7GaY3g.pdf?source=lsapps"
            }
          ]
        }]"#;
        let ls_items = parse_sansad_ls_questions(ls_json, ls.url, ls).expect("ls");
        assert_eq!(ls_items.len(), 1);
        assert_eq!(
            ls_items[0].title,
            "LS Q.360 (ATOMIC ENERGY): Nuclear Power Generation under Atomic Energy Programme"
        );
        assert_eq!(
            ls_items[0].url,
            "https://sansad.in/getFile/lsapps/loksabhaquestions/annex/188/AS360_7GaY3g.pdf?source=lsapps"
        );
        assert_eq!(
            ls_items[0].published_at.as_deref(),
            Some("2026-08-12T00:00:00Z")
        );

        // 2. Sansad Bills
        let bills = find_feed("sansad-bills").expect("sansad-bills");
        let bills_json = br#"{
          "_metadata": {"totalElements": 2},
          "records": [
            {
              "billName": "The Public Financial Accountability Bill, 2026 ",
              "billIntroducedDate": "2026-03-13 00:00:00.0",
              "billIntroducedFile": "https://sansad.in/getFile/BillsTexts/RSBillTexts/Asintroduced/intro.pdf?source=legislation",
              "billPassedInLSFile": "https://sansad.in/getFile/BillsTexts/LSBillTexts/PassedLoksabha/passed.pdf"
            }
          ]
        }"#;
        let bill_items = parse_sansad_bills(bills_json, bills.url, bills).expect("bills");
        assert_eq!(bill_items.len(), 1);
        assert_eq!(
            bill_items[0].url,
            "https://sansad.in/getFile/BillsTexts/LSBillTexts/PassedLoksabha/passed.pdf?source=legislation"
        );
        assert_eq!(
            bill_items[0].published_at.as_deref(),
            Some("2026-03-13T00:00:00Z")
        );

        // 3. CCI Antitrust Orders
        let cci = find_feed("cci-orders").expect("cci-orders");
        let cci_json = br#"{
          "data": [
            {
              "id": 1289,
              "lang": "en",
              "case_no": "02/2026",
              "type": "Anti-trust Section 19 (1)",
              "description": "Public Procurement Cartel Inquiry",
              "order_date": "10/09/2026",
              "title": "<span class=\"blue\">Section 26(1)</span>",
              "file_content": "[{&quot;title&quot;:&quot;Order&quot;,&quot;file_name&quot;:&quot;images\\/antitrustorder\\/en\\/order1789038268.pdf&quot;}]"
            }
          ]
        }"#;
        let cci_items = parse_cci_orders(cci_json, cci.url, cci).expect("cci");
        assert_eq!(cci_items.len(), 1);
        assert_eq!(
            cci_items[0].url,
            "https://www.cci.gov.in/images/antitrustorder/en/order1789038268.pdf"
        );
        assert_eq!(
            cci_items[0].published_at.as_deref(),
            Some("2026-09-10T00:00:00Z")
        );
        assert!(cci_items[0].title.contains("Case 02/2026"));
        assert!(cci_items[0].title.contains("Section 26(1)"));

        // 4. MoSPI Microdata NADA
        let mospi = find_feed("mospi-microdata").expect("mospi-microdata");
        let mospi_json = br#"{
          "result": {
            "rows": [
              {
                "id": "310",
                "title": "National Household Travel Survey July 2025-June 2026",
                "created": "2026-11-05T11:53:38+00:00",
                "url": "https://microdata.gov.in/NADA/index.php/catalog/310"
              }
            ]
          }
        }"#;
        let mospi_items = parse_mospi_nada(mospi_json, mospi.url, mospi).expect("mospi");
        assert_eq!(mospi_items.len(), 1);
        assert_eq!(
            mospi_items[0].url,
            "https://microdata.gov.in/NADA/index.php/catalog/310"
        );
        assert_eq!(
            mospi_items[0].published_at.as_deref(),
            Some("2026-11-05T11:53:38Z")
        );
    }

    #[test]
    fn wave1_parse_state_and_union_html_pdf_extractors() {
        // 1. TN GOs combines GO number + <p class="event-detail"> and skips non-cms PDFs
        let tn = find_feed("tn-gos").expect("tn-gos");
        let tn_html = br#"
          <a href="sites/default/new_images/tamilthaivazhthusong.pdf">Tamil Song</a>
          <div class="event-info">
            <h4 class="event-name"><a href="https://cms.tn.gov.in/cms_migrated/document/GO/hfw_e_427_MS_2026.pdf">G.O.(MS)No.427</a></h4>
            <p class="event-detail">National Health Mission Tamil Nadu engagement of 1695 staff nurses</p>
          </div>"#;
        let tn_items = parse_tn_gos_html(tn_html, tn.url, tn);
        assert_eq!(tn_items.len(), 1);
        assert_eq!(
            tn_items[0].url,
            "https://cms.tn.gov.in/cms_migrated/document/GO/hfw_e_427_MS_2026.pdf"
        );
        assert!(tn_items[0].title.starts_with("G.O.(MS)No.427"));
        assert!(tn_items[0].title.contains("1695 staff nurses"));

        // 2. Meghalaya notifications (<li> block + date) AND megfinance (`</a >` whitespace closing tag)
        let meg = find_feed("meghalaya-notifications").expect("meghalaya");
        let meg_html = br#"<ul>
          <li>
            <span class="views-field views-field-title"><span class="field-content"><a href="/meghalaya/index.php/notifications/content/52443">Appointment of Sixth Pay Commission Secretary</a></span></span>
            <span class="views-field views-field-field-date1"><small>Date of Released: 02 Dec 2026</small></span>
            <span class="views-field views-field-nothing"><a href="https://meghalaya.gov.in/meghalaya/sites/default/files/circulars/PER_36.pdf"><small>pdf/208.19 KB</small></a></span>
          </li>
        </ul>"#;
        let meg_items = parse_meghalaya_html(meg_html, meg.url, meg);
        assert_eq!(meg_items.len(), 1);
        assert_eq!(
            meg_items[0].title,
            "Appointment of Sixth Pay Commission Secretary"
        );
        assert_eq!(
            meg_items[0].published_at.as_deref(),
            Some("2026-12-02T00:00:00Z")
        );
        assert_eq!(
            meg_items[0].url,
            "https://meghalaya.gov.in/meghalaya/sites/default/files/circulars/PER_36.pdf"
        );

        let megfin_html = br#"<ul>
          <li><a href="assets/docs/MTDS.pdf" target="_blank">Medium-Term Debt Management Strategy 2027-30</a ></li>
          <li><a href="budget_documents/budget_speech.pdf" target="_blank">Budget Speech 2026-2027</a ></li>
        </ul>"#;
        let megfin_items = parse_meghalaya_html(megfin_html, "https://megfinance.gov.in/", meg);
        assert_eq!(megfin_items.len(), 2);
        assert_eq!(
            megfin_items[0].title,
            "Medium-Term Debt Management Strategy 2027-30"
        );

        // 3. TRAI & Ladakh & Haryana aria-label cleaning + AP Finance CloudFront + Tripura uppercase .PDF + Rajasthan relative ../docs + India Budget skips .php
        let trai = find_feed("trai-reports").expect("trai");
        let trai_html = br#"<a href="/sites/default/files/2026-12/QPIR_01122026.pdf" aria-label="Download PDF for The Indian Telecom Services Performance Indicators July - September, 2026 - (2.5 MB), opens in new tab">Download<br>(2.5 MB)</a>"#;
        let trai_items = parse_html_pdf_links(trai_html, trai.url, trai);
        assert_eq!(trai_items.len(), 1);
        assert_eq!(
            trai_items[0].title,
            "The Indian Telecom Services Performance Indicators July - September, 2026"
        );

        let ap = find_feed("ap-finance-gos").expect("ap-finance-gos");
        let ap_html = br#"<a href="https://d1iqs11s118g8j.cloudfront.net/uploads/GO%27s/2026FIN_MS168_E.pdf">Budget Estimates 2027-28 Comprehensive Instructions</a>"#;
        let ap_items = parse_html_pdf_links(ap_html, ap.url, ap);
        assert_eq!(ap_items.len(), 1);
        assert_eq!(
            ap_items[0].url,
            "https://d1iqs11s118g8j.cloudfront.net/uploads/GO%27s/2026FIN_MS168_E.pdf"
        );

        let tripura = find_feed("tripura-finance").expect("tripura-finance");
        let tripura_html = br#"<a href="/sites/default/files/File_28.PDF">Tripura State Civil Services Leave Rules 2026</a>"#;
        let tripura_items = parse_html_pdf_links(tripura_html, tripura.url, tripura);
        assert_eq!(tripura_items.len(), 1);
        assert_eq!(
            tripura_items[0].url,
            "https://finance.tripura.gov.in/sites/default/files/File_28.PDF"
        );

        let raj = find_feed("rajasthan-finance").expect("rajasthan-finance");
        let raj_html =
            br#"<a href="../docs/rules/rsr/rsrrules.pdf">Rajasthan Service Rules Volume I</a>"#;
        let raj_items =
            parse_html_pdf_links(raj_html, "https://finance.rajasthan.gov.in/website/", raj);
        assert_eq!(raj_items.len(), 1);
        assert_eq!(
            raj_items[0].url,
            "https://finance.rajasthan.gov.in/docs/rules/rsr/rsrrules.pdf"
        );

        let ladakh = find_feed("ladakh-press").expect("ladakh-press");
        let ladakh_html = br#"<a href="https://cdnbbsr.s3waas.gov.in/s395192c98732387165bf8e396c0f2dad2/uploads/2026/12/20261203286102531.pdf" aria-label="View, Order No. 758-F of 2026:-Constitution of the Internal Audit Review Committee (IARC). PDF 1 MB - opens in a new window">View</a>"#;
        let ladakh_items = parse_html_pdf_links(ladakh_html, ladakh.url, ladakh);
        assert_eq!(ladakh_items.len(), 1);
        assert_eq!(
            ladakh_items[0].title,
            "Order No. 758-F of 2026:-Constitution of the Internal Audit Review Committee (IARC)."
        );

        let budget = find_feed("indiabudget").expect("indiabudget");
        let budget_html = br#"
          <a href="downloadapp.php">Download Mobile Application</a>
          <a href="doc/bh1.pdf">Budget Highlights Key Features of Union Budget 2026</a>
          <a href="doc/fbill.pdf">The Finance Bill 2026</a>"#;
        let budget_items = parse_html_pdf_links(budget_html, budget.url, budget);
        assert_eq!(budget_items.len(), 2);
        assert_eq!(budget_items[0].category, "dataset");
        assert_eq!(budget_items[1].category, "bill");

        let miz = find_feed("mizoram-dipr").expect("mizoram-dipr");
        let miz_html = br#"<a href="/post/nec-releases-funds">NEC Releases Data &ndash; 25 Projects Completed in November 2026</a>"#;
        let miz_items = parse_mizoram_dipr_html(miz_html, miz.url, miz);
        assert_eq!(miz_items.len(), 1);
        assert_eq!(
            miz_items[0].title,
            "NEC Releases Data – 25 Projects Completed in November 2026"
        );
        assert_eq!(miz_items[0].category, "dataset");
    }

    #[tokio::test]
    async fn wave1_per_feed_cap_auto_projects_listing_source_and_manual_only_guards() {
        let db = Database::open_in_memory().await.expect("db");

        // Simulate post-migration schema having `listing_source` column so we verify `'auto'` write!
        {
            let mut tx = db.tx().await.expect("tx");
            if !missions_has_listing_source_col(&mut tx).await.expect("col") {
                tx.execute(
                    "ALTER TABLE missions ADD COLUMN listing_source TEXT NOT NULL DEFAULT 'manual'",
                    &[],
                )
                .await
                .expect("add listing_source");
            }
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, priority, listing_source, created_at) \
                 VALUES ('mis-jr', 'just-released', 'Just Released', 'desc', 'disclosure', 'S1', 'Union of India', 'CAG', 1, 'manual', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("insert just-released");

            // 1. Keyless data-gov-in item -> must become manual_only when has_datagovin_key=false
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                 VALUES ('rel-dg-1', 'data-gov-in', 'dataset', 'OGD Health Resource', 'https://api.data.gov.in/resource/abc-123', 'OGD', '2026-12-06T01:00:00Z', 'new')",
                &[],
            )
            .await
            .expect("insert dg");

            // 2. PIB web page (dataset via title classifier) -> manual_only; static.pib.gov.in PDF -> automatable into just-released!
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                 VALUES ('rel-pib-web', 'pib', 'dataset', 'PIB CPI Inflation Data', 'https://www.pib.gov.in/PressReleaseDetail.aspx?PRID=123', 'PIB', '2026-12-06T01:01:00Z', 'new')",
                &[],
            )
            .await
            .expect("insert pib web");
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                 VALUES ('rel-pib-pdf', 'pib', 'dataset', 'PIB Statistical Bulletin 2026', 'https://static.pib.gov.in/WriteReadData/stat2026.pdf', 'PIB', '2026-12-06T01:02:00Z', 'new')",
                &[],
            )
            .await
            .expect("insert pib pdf");

            // 3. 10 new TN GOs -> must be capped at per_feed_cap=3 and route to auto-listed `tamil-nadu-government-orders`!
            for i in 0..10 {
                tx.execute(
                    "INSERT INTO release_items (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status) \
                     VALUES (?, 'tn-gos', 'dataset', ?, ?, 'Government of Tamil Nadu', ?, '2026-12-06T01:05:00Z', 'new')",
                    &[
                        DbValue::from(format!("rel-tn-{i:02}")),
                        DbValue::from(format!("G.O.(MS)No.{i} — Health Allocation {i}")),
                        DbValue::from(format!("https://cms.tn.gov.in/cms_migrated/document/GO/go_{i}.pdf")),
                        DbValue::from(format!("2026-12-06T01:{i:02}:00Z")),
                    ],
                )
                .await
                .expect("insert tn");
            }

            // 4. 2 new AP Finance GOs -> route to auto-listed `andhra-pradesh-finance-gos` with CloudFront allowed_domains + --allow-domain!
            for i in 0..2 {
                tx.execute(
                    "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                     VALUES (?, 'ap-finance-gos', 'dataset', ?, ?, 'Finance Department AP', '2026-12-06T01:06:00Z', 'new')",
                    &[
                        DbValue::from(format!("rel-ap-{i:02}")),
                        DbValue::from(format!("AP Budget Release Order {i}")),
                        DbValue::from(format!("https://d1iqs11s118g8j.cloudfront.net/uploads/GO/ap_{i}.pdf")),
                    ],
                )
                .await
                .expect("insert ap");
            }

            // 5. 4 baseline CCI orders (first-scan bootstrap) -> must seed up to 2 without flooding alerts!
            for i in 0..4 {
                tx.execute(
                    "INSERT INTO release_items (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status) \
                     VALUES (?, 'cci-orders', 'audit', ?, ?, 'CCI', ?, '2026-12-06T01:07:00Z', 'baseline')",
                    &[
                        DbValue::from(format!("rel-cci-{i:02}")),
                        DbValue::from(format!("CCI Antitrust Order Case 0{i}/2026")),
                        DbValue::from(format!("https://www.cci.gov.in/images/antitrustorder/en/o{i}.pdf")),
                        DbValue::from(format!("2026-12-06T02:{i:02}:00Z")),
                    ],
                )
                .await
                .expect("insert cci");
            }

            tx.commit().await.expect("commit");
        }

        // Run with per_feed_cap=3, scan_cap=40, daily_cap=120, has_datagovin_key=false
        let res = queue_release_tasks_inner(&db, 120, 3, 40, false)
            .await
            .expect("queue");
        // Expected: 1 (pib static pdf) + 3 (tn-gos capped from 10) + 2 (ap-finance-gos) + 2 (cci bootstrap seed) = 8!
        assert_eq!(res["queued_count"], json!(8), "res={res}");

        let read = db.read().await;
        // data-gov-in & pib web marked manual_only
        assert_eq!(
            read.query_opt(
                "SELECT status FROM release_items WHERE id = 'rel-dg-1'",
                &[]
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("status"),
            "manual_only"
        );
        assert_eq!(
            read.query_opt(
                "SELECT status FROM release_items WHERE id = 'rel-pib-web'",
                &[]
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("status"),
            "manual_only"
        );

        // Verify just-released stayed untouched (`listing_source='manual'`, only 1 task from static PIB PDF)
        let jr = read
            .query_opt(
                "SELECT listing_source, total_tasks FROM missions WHERE slug = 'just-released'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(jr.get_str("listing_source"), "manual");
        assert_eq!(jr.get_i64("total_tasks"), 1);

        // Verify TN GOs auto-listed mission created with listing_source='auto', priority>=100, total_tasks=3 (most recent 3!)
        let tn_mis = read
            .query_opt(
                "SELECT listing_source, priority, total_tasks FROM missions WHERE slug = 'tamil-nadu-government-orders'",
                &[],
            )
            .await
            .unwrap()
            .expect("tn auto mission");
        assert_eq!(tn_mis.get_str("listing_source"), "auto");
        assert!(tn_mis.get_i64("priority") >= 100);
        assert_eq!(tn_mis.get_i64("total_tasks"), 3);
        let tn_task = read
            .query_opt(
                "SELECT payload_json, mission_slug FROM tasks WHERE id = 'tsk-sw-s1-rel-rel-tn-09'",
                &[],
            )
            .await
            .unwrap()
            .expect("most recent TN GO must be queued first");
        assert_eq!(
            tn_task.get_str("mission_slug"),
            "tamil-nadu-government-orders"
        );
        assert!(tn_task.get_str("payload_json").contains(TN_CMS_CDN_HOST));

        // Verify AP Finance GOs auto-listed mission & CloudFront allowed_domains + --allow-domain flag
        let ap_task = read
            .query_opt(
                "SELECT payload_json, instructions, mission_slug FROM tasks WHERE id = 'tsk-sw-s1-rel-rel-ap-00'",
                &[],
            )
            .await
            .unwrap()
            .expect("ap task");
        assert_eq!(
            ap_task.get_str("mission_slug"),
            "andhra-pradesh-finance-gos"
        );
        assert!(ap_task
            .get_str("payload_json")
            .contains(AP_FINANCE_CDN_HOST));
        assert!(ap_task
            .get_str("instructions")
            .contains(&format!("--allow-domain {AP_FINANCE_CDN_HOST}")));

        // Verify CCI bootstrap seed created auto-listed mission with 2 tasks and suppressed alert timestamps
        let cci_mis = read
            .query_opt(
                "SELECT listing_source, total_tasks FROM missions WHERE slug = 'cci-antitrust-orders'",
                &[],
            )
            .await
            .unwrap()
            .expect("cci auto mission");
        assert_eq!(cci_mis.get_str("listing_source"), "auto");
        assert_eq!(cci_mis.get_i64("total_tasks"), 2);
        let cci_seeded = read
            .query_opt(
                "SELECT status, discord_notified_at, telegram_notified_at FROM release_items WHERE id = 'rel-cci-03'",
                &[],
            )
            .await
            .unwrap()
            .expect("cci seeded");
        assert_eq!(cci_seeded.get_str("status"), "queued");
        assert!(cci_seeded.get_opt_str("discord_notified_at").is_some());
        assert!(cci_seeded.get_opt_str("telegram_notified_at").is_some());

        // Verify data-gov-in DOES queue when has_datagovin_key=true
        {
            let mut tx = db.tx().await.expect("tx2");
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                 VALUES ('rel-dg-2', 'data-gov-in', 'dataset', 'OGD Keyed Dataset', 'https://api.data.gov.in/resource/def-456', 'OGD', '2026-12-06T03:00:00Z', 'new')",
                &[],
            )
            .await
            .expect("insert dg2");
            tx.commit().await.expect("commit2");
        }
        let res2 = queue_release_tasks_inner(&db, 120, 1, 2, true)
            .await
            .expect("queue2");
        assert_eq!(
            res2["queued_count"],
            json!(2),
            "scan_cap=2 + per_feed_cap=1 must cap total queued cleanly: {res2}"
        );
    }

    #[tokio::test]
    async fn pr2_store_results_304_no_bump_and_discord_webhook_fallback() {
        // Discord webhook fallback: primary var wins, fallback to AIWATCHDOGS_RELEASES_DISCORD_WEBHOOK works.
        assert_eq!(
            resolve_discord_webhook_url_from(|k| match k {
                "AIWATCHDOGS_DISCORD_WEBHOOK_URL" =>
                    Some("https://discord.com/api/webhooks/1/primary".into()),
                "AIWATCHDOGS_RELEASES_DISCORD_WEBHOOK" =>
                    Some("https://discord.com/api/webhooks/2/fallback".into()),
                _ => None,
            }),
            "https://discord.com/api/webhooks/1/primary"
        );
        assert_eq!(
            resolve_discord_webhook_url_from(|k| match k {
                "AIWATCHDOGS_DISCORD_WEBHOOK_URL" => Some("   ".into()),
                "AIWATCHDOGS_RELEASES_DISCORD_WEBHOOK" =>
                    Some("https://discord.com/api/webhooks/2/fallback".into()),
                _ => None,
            }),
            "https://discord.com/api/webhooks/2/fallback"
        );

        let db = Database::open_in_memory().await.expect("db");
        let item = ReleaseItem {
            id: ReleaseItem::compute_id("https://cag.gov.in/en/audit-report/details/777"),
            feed_id: "cag".into(),
            category: "audit".into(),
            title: "Union Government Audit Report No. 7 of 2026".into(),
            url: "https://cag.gov.in/en/audit-report/details/777".into(),
            publisher: "CAG".into(),
            published_at: Some("2026-12-01T00:00:00Z".into()),
        };

        // Baseline scan stores etag/last_modified and bumps generation
        let gen0 = db.write_generation();
        let r1 = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "cag".into(),
                items: vec![item.clone()],
                etag: Some("\"etag-cag-1\"".into()),
                last_modified: Some("Mon, 01 Dec 2026 00:00:00 GMT".into()),
                ..Default::default()
            }],
        )
        .await
        .expect("baseline");
        assert_eq!(r1["new_count"], json!(0));
        assert!(db.write_generation() > gen0);

        // Steady-state 304 Not Modified preserves total & validators WITHOUT bumping ReadCache generation!
        let gen1 = db.write_generation();
        let r304 = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "cag".into(),
                not_modified: true,
                etag: Some("\"etag-cag-1\"".into()),
                ..Default::default()
            }],
        )
        .await
        .expect("304");
        assert_eq!(r304["new_count"], json!(0));
        assert_eq!(r304["feeds"][0]["not_modified"], json!(true));
        assert_eq!(r304["feeds"][0]["total"], json!(1));
        assert_eq!(
            db.write_generation(),
            gen1,
            "unchanged 304 release scan must not invalidate ReadCache"
        );
        // VB-M41/T-2: Subsequent no-op `queue_release_tasks` after 304 must also keep generation intact.
        let q304 = queue_release_tasks_inner(&db, 120, 5, 40, false)
            .await
            .expect("queue after 304");
        assert_eq!(q304["queued_count"], json!(0));
        assert_eq!(
            db.write_generation(),
            gen1,
            "no-op queue_release_tasks after 304 must not bump ReadCache generation"
        );

        // Duplicate-item scan with 0 new rows also preserves generation
        let r_dup = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "cag".into(),
                items: vec![item],
                ..Default::default()
            }],
        )
        .await
        .expect("dup");
        assert_eq!(r_dup["new_count"], json!(0));
        assert_eq!(db.write_generation(), gen1);
    }

    #[tokio::test]
    async fn vb_h25_m46_m47_l30_l33_l34_releases_alert_isolation_and_helpers() {
        use axum::http::StatusCode;
        use axum::routing::post;
        use axum::{Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        // VB-M46: HTML attribute &amp; entity unescaping in extract_attr & parse_sebi_listing_html
        let sebi_html = br#"<table><tr><td>01 Dec 2026</td><td><a href="/legal/circulars/dec-2026/notice_1.html?a=1&amp;lang=en">SEBI Circular on Mutual Fund Disclosures</a></td></tr></table>"#;
        let sebi_feed = FEEDS
            .iter()
            .find(|f| f.id == "sebi-consultation-reports")
            .expect("sebi feed");
        let sebi_items = parse_sebi_listing_html(sebi_html, sebi_feed.url, sebi_feed);
        assert_eq!(sebi_items.len(), 1);
        assert_eq!(
            sebi_items[0].url,
            "https://www.sebi.gov.in/legal/circulars/dec-2026/notice_1.html?a=1&lang=en",
            "VB-M46: HTML &amp; in href must unescape cleanly"
        );

        // VB-L30: Numeric entities & zero-width strip & &amp; decoded last in clean_text
        assert_eq!(
            clean_text("Budget &#x20B9;100 &amp;lt;tag&amp;gt;\u{200B}  Report &#8212; 2026"),
            "Budget ₹100 &lt;tag&gt; Report — 2026"
        );

        // VB-M47: Discord alert content strictly <= 2,000 Unicode chars while preserving URL
        let long_title = "₹".repeat(2500);
        let msg = format_discord_alert_content("CAG", &long_title, "https://cag.gov.in/report.pdf");
        assert!(msg.chars().count() <= 2000);
        assert!(msg.ends_with("\nhttps://cag.gov.in/report.pdf"));

        // VB-L34: Webhook host/path & Telegram bot token syntax validation
        assert!(is_valid_discord_webhook_url(
            "https://discord.com/api/webhooks/123456/abcdef",
            true,
            false
        ));
        assert!(!is_valid_discord_webhook_url(
            "https://evil.example.com/api/webhooks/123/abc",
            true,
            false
        ));
        assert!(!is_valid_discord_webhook_url(
            "https://discord.com/other/path",
            true,
            false
        ));
        assert!(is_valid_telegram_bot_token(
            "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345"
        ));
        assert!(!is_valid_telegram_bot_token("not-a-valid-token"));

        // VB-L33: Multi-feed auto-project aggregates both Tripura feeds & haryana-finance rotates FY
        let haryana = FEEDS
            .iter()
            .find(|f| f.id == "haryana-finance")
            .expect("haryana feed");
        let h_urls = resolve_feed_urls(haryana);
        assert!(!h_urls.is_empty());
        assert!(h_urls[0].contains("/budget-20"));

        // VB-H25 & VB-M47: Independent Discord vs Telegram scanning + SQL dead-letter exclusion +
        // Discord `allowed_mentions: {parse: []}` + HTTP 429 `Retry-After` without dead-lettering!
        let discord_payloads: Arc<parking_lot::Mutex<Vec<Value>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        let discord_hits = Arc::new(AtomicUsize::new(0));
        let tg_hits = Arc::new(AtomicUsize::new(0));

        let dp = discord_payloads.clone();
        let dh = discord_hits.clone();
        let th = tg_hits.clone();
        let mock = Router::new()
            .route(
                "/discord",
                post(move |Json(body): Json<Value>| {
                    let dp = dp.clone();
                    let dh = dh.clone();
                    async move {
                        dp.lock().push(body);
                        let n = dh.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            (
                                StatusCode::TOO_MANY_REQUESTS,
                                [(axum::http::header::RETRY_AFTER, "45")],
                                "rate limited",
                            )
                        } else {
                            (
                                StatusCode::NO_CONTENT,
                                [(axum::http::header::RETRY_AFTER, "0")],
                                "",
                            )
                        }
                    }
                }),
            )
            .route(
                "/telegram",
                post(move |Json(_body): Json<Value>| {
                    let th = th.clone();
                    async move {
                        th.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, "ok")
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock).await;
        });

        let db = Database::open_in_memory().await.expect("db");
        {
            let mut tx = db.tx().await.expect("tx");
            // Row 1: Discord is dead-lettered, Telegram is STILL pending -> VB-H25 must deliver Telegram!
            let dl_json = json!({
                "discord": {"ok": false, "attempts": 8, "dead_letter": true}
            })
            .to_string();
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status, alert_delivery_json) \
                 VALUES ('rel-dl-discord', 'cag', 'audit', 'Dead-lettered on Discord Only', 'https://cag.gov.in/1.pdf', 'CAG', '2026-12-01T00:00:00Z', 'queued', ?)",
                &[DbValue::from(dl_json.as_str())],
            )
            .await
            .unwrap();
            // Row 2: Eligible on Discord (will hit 429 Retry-After: 45 on first hit) and Telegram
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                 VALUES ('rel-fresh-429', 'cag', 'audit', '@everyone Fresh Audit Report', 'https://cag.gov.in/2.pdf', 'CAG', '2026-12-01T00:01:00Z', 'queued')",
                &[],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        let cfg = AlertDeliveryConfig {
            discord_url: Some(format!("http://{addr}/discord")),
            telegram_url: Some(format!("http://{addr}/telegram")),
            telegram_chat_id: Some("-10012345".into()),
            telegram_secret: Some("secret-tok".into()),
            require_https: false,
            allow_private: true,
            batch_limit_per_channel: 5,
            backoff_base_secs: 60,
            now: Utc::now(),
        };
        let res = send_or_retry_alerts_with_config(&db, &cfg)
            .await
            .expect("send alerts");
        // Telegram succeeded for BOTH rows even though Row 1 was dead-lettered on Discord!
        assert_eq!(res["telegram_sent"], json!(2), "VB-H25: {res}");
        assert_eq!(tg_hits.load(Ordering::SeqCst), 2);
        // Discord attempted ONLY Row 2 (skipped Row 1 in SQL!) and received 429 Retry-After: 45
        assert_eq!(discord_hits.load(Ordering::SeqCst), 1);
        {
            let payloads = discord_payloads.lock();
            assert_eq!(payloads.len(), 1);
            assert_eq!(
                payloads[0]["allowed_mentions"],
                json!({"parse": []}),
                "VB-M47: Discord payload must include allowed_mentions.parse=[]"
            );
        }
        // Verify HTTP 429 scheduled next_attempt_at WITHOUT burning attempts or dead-lettering!
        let r = db.read().await;
        let row2 = r
            .query_opt(
                "SELECT discord_notified_at, telegram_notified_at, alert_delivery_json FROM release_items WHERE id = 'rel-fresh-429'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert!(row2.get_opt_str("discord_notified_at").is_none());
        assert!(row2.get_opt_str("telegram_notified_at").is_some());
        let delivery = loads_json(
            row2.get_opt_str("alert_delivery_json").as_deref(),
            json!({}),
        );
        assert_eq!(delivery["discord"]["attempts"], json!(0));
        assert_eq!(delivery["discord"]["dead_letter"], json!(false));
        assert_eq!(delivery["discord"]["rate_limited"], json!(true));
        assert!(delivery["discord"]["next_attempt_at"].as_str().is_some());

        srv.abort();
    }

    #[tokio::test]
    async fn w2_l06_m15_archived_auto_project_budget_and_atom_prefixed_rss() {
        // VB2-AWD-M15 (HR-13): `atom:`-prefixed Atom feeds must parse title/published/updated
        // cleanly while continuing to ignore foreign prefixes (`media:`, `dc:`).
        let feed = &FEEDS[0];
        let atom_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<atom:feed xmlns:atom="http://www.w3.org/2005/Atom"
           xmlns:media="http://search.yahoo.com/mrss/"
           xmlns:dc="http://purl.org/dc/elements/1.1/">
  <atom:title>Feed Root Title</atom:title>
  <atom:entry>
    <atom:title>Prefixed Atom Annual Audit Report &amp; Data</atom:title>
    <media:title>Foreign Media Title</media:title>
    <dc:title>Foreign DC Title</dc:title>
    <atom:link rel="alternate" href="/reports/2026/audit-prefixed.pdf"/>
    <atom:published>2026-12-02T10:15:00Z</atom:published>
  </atom:entry>
  <atom:entry>
    <atom:title>Prefixed Atom Updated Only</atom:title>
    <atom:link href="https://pib.gov.in/PressReleasePage.aspx?PRID=999111"/>
    <atom:updated>2026-12-03T08:00:00Z</atom:updated>
  </atom:entry>
</atom:feed>"#;
        let parsed = parse_rss_with_base(atom_xml, "https://pib.gov.in/feed.xml", feed)
            .expect("parse atom:-prefixed feed");
        assert_eq!(parsed.len(), 2, "HR-13: both atom:entry items must parse");
        assert_eq!(parsed[0].title, "Prefixed Atom Annual Audit Report & Data");
        assert_eq!(
            parsed[0].url,
            "https://pib.gov.in/reports/2026/audit-prefixed.pdf"
        );
        assert_eq!(
            parsed[0].published_at.as_deref(),
            Some("2026-12-02T10:15:00Z")
        );
        assert_eq!(parsed[1].title, "Prefixed Atom Updated Only");
        assert_eq!(
            parsed[1].published_at.as_deref(),
            Some("2026-12-03T08:00:00Z")
        );

        // VB2-AWD-L06 (HR-16): Archived auto-project feeds must be excluded BEFORE fair-share
        // candidate budget selection so active feeds receive the full scan_cap budget.
        let db = Database::open_in_memory().await.expect("db");
        {
            let mut tx = db.tx().await.expect("tx");
            // Archive `sebi-consultation-reports` auto-project mission.
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, listing_source, created_at) \
                 VALUES ('m-sebi-arch', 'sebi-consultation-reports', 'Archived SEBI', 'd', 'disclosure', 'S1', 'Union', 'SEBI', 'archived', 'auto', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            // Insert 3 newer `new` items for the archived feed + 3 items for an active auto-project feed.
            for i in 1..=3 {
                tx.execute(
                    "INSERT INTO release_items (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status) \
                     VALUES (?, 'sebi-consultation-reports', 'dataset', ?, ?, 'SEBI', ?, ?, 'new')",
                    &[
                        DbValue::from(format!("rel-sebi-arch-{i}")),
                        DbValue::from(format!("Archived SEBI Report {i}")),
                        DbValue::from(format!("https://www.sebi.gov.in/reports/arch-{i}.pdf")),
                        DbValue::from(format!("2026-12-07T1{i}:00:00Z")),
                        DbValue::from(format!("2026-12-07T1{i}:00:00Z")),
                    ],
                )
                .await
                .unwrap();
                tx.execute(
                    "INSERT INTO release_items (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status) \
                     VALUES (?, 'sansad-ls-questions', 'dataset', ?, ?, 'Lok Sabha', ?, ?, 'new')",
                    &[
                        DbValue::from(format!("rel-sansad-act-{i}")),
                        DbValue::from(format!("Active Sansad Question {i}")),
                        DbValue::from(format!("https://sansad.in/ls/q/act-{i}.pdf")),
                        DbValue::from(format!("2026-12-06T1{i}:00:00Z")),
                        DbValue::from(format!("2026-12-06T1{i}:00:00Z")),
                    ],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }
        // With scan_cap = 3 and per_feed_cap = 3, ALL 3 slots must go to `sansad-ls-questions`,
        // zero slots wasted on archived `sebi-consultation-reports`.
        let queued = queue_release_tasks_inner(&db, 50, 3, 3, false)
            .await
            .expect("queue_release_tasks_inner");
        assert_eq!(
            queued["queued_count"],
            json!(3),
            "HR-16: active feed must receive full scan_cap=3 without budget lost to archived auto-project: {queued}"
        );
        let queued_feeds: Vec<&str> = queued["queued"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["feed_id"].as_str())
            .collect();
        assert_eq!(
            queued_feeds,
            vec![
                "sansad-ls-questions",
                "sansad-ls-questions",
                "sansad-ls-questions"
            ]
        );
    }

    #[tokio::test]
    async fn hub12_hub28_hub30_hub44_releases_pipeline_fixes() {
        let db = Database::open_in_memory().await.expect("db");

        // 1. HUB-28: Same-scan SEBI consultation PDF emitted by BOTH `sebi` ('regulation') and
        //    `sebi-consultation-reports` ('dataset') must land under `sebi-consultation-reports`!
        let shared_url =
            "https://www.sebi.gov.in/reports-and-statistics/reports/dec-2026/market-report.pdf";
        let shared_id = ReleaseItem::compute_id(shared_url);
        let sebi_item = ReleaseItem {
            id: shared_id.clone(),
            feed_id: "sebi".into(),
            category: "regulation".into(),
            title: "SEBI Market Report".into(),
            url: shared_url.into(),
            publisher: "SEBI".into(),
            published_at: Some("2026-12-20T00:00:00Z".into()),
        };
        let sebi_consult_item = ReleaseItem {
            id: shared_id,
            feed_id: "sebi-consultation-reports".into(),
            category: "dataset".into(),
            title: "SEBI Market Report".into(),
            url: shared_url.into(),
            publisher: "SEBI".into(),
            published_at: Some("2026-12-20T00:00:00Z".into()),
        };
        let _ = store_results(
            &db,
            &[
                FeedScanResult {
                    feed_id: "sebi".into(),
                    items: vec![sebi_item],
                    ..Default::default()
                },
                FeedScanResult {
                    feed_id: "sebi-consultation-reports".into(),
                    items: vec![sebi_consult_item],
                    ..Default::default()
                },
            ],
        )
        .await
        .expect("store_results same-scan");
        {
            let r = db.read().await;
            let row = r
                .query_opt(
                    "SELECT feed_id, category FROM release_items WHERE url = ?",
                    &[DbValue::from(shared_url)],
                )
                .await
                .unwrap()
                .expect("shared row");
            assert_eq!(row.get_str("feed_id"), "sebi-consultation-reports");
            assert_eq!(row.get_str("category"), "dataset");
        }

        // Cross-scan upgrade: an older unqueued `sebi` ('regulation') row is upgraded when `sebi-consultation-reports` matches it.
        let cross_url =
            "https://www.sebi.gov.in/reports-and-statistics/reports/dec-2026/prior-scan.pdf";
        let cross_id = ReleaseItem::compute_id(cross_url);
        let _ = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "sebi".into(),
                items: vec![ReleaseItem {
                    id: cross_id.clone(),
                    feed_id: "sebi".into(),
                    category: "regulation".into(),
                    title: "Prior Scan Paper".into(),
                    url: cross_url.into(),
                    publisher: "SEBI".into(),
                    published_at: Some("2026-12-21T00:00:00Z".into()),
                }],
                ..Default::default()
            }],
        )
        .await
        .expect("prior sebi scan");
        {
            let r = db.read().await;
            let sebi_before = r
                .query_opt(
                    "SELECT total_items FROM release_feed_status WHERE feed_id = 'sebi'",
                    &[],
                )
                .await
                .unwrap()
                .expect("sebi status before upgrade")
                .get_i64("total_items");
            assert_eq!(sebi_before, 1);
        }
        let _ = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "sebi-consultation-reports".into(),
                items: vec![ReleaseItem {
                    id: cross_id,
                    feed_id: "sebi-consultation-reports".into(),
                    category: "dataset".into(),
                    title: "Prior Scan Paper".into(),
                    url: cross_url.into(),
                    publisher: "SEBI".into(),
                    published_at: Some("2026-12-21T00:00:00Z".into()),
                }],
                ..Default::default()
            }],
        )
        .await
        .expect("upgrade scan");
        {
            let r = db.read().await;
            let row = r
                .query_opt(
                    "SELECT feed_id, category FROM release_items WHERE url = ?",
                    &[DbValue::from(cross_url)],
                )
                .await
                .unwrap()
                .expect("cross row");
            assert_eq!(row.get_str("feed_id"), "sebi-consultation-reports");
            assert_eq!(row.get_str("category"), "dataset");
            let sebi_after = r
                .query_opt(
                    "SELECT total_items FROM release_feed_status WHERE feed_id = 'sebi'",
                    &[],
                )
                .await
                .unwrap()
                .expect("sebi status after upgrade")
                .get_i64("total_items");
            assert_eq!(
                sebi_after, 0,
                "HUB-28: displaced general feed total_items must be refreshed after cross-scan upgrade"
            );
            let consult_after = r
                .query_opt(
                    "SELECT total_items FROM release_feed_status WHERE feed_id = 'sebi-consultation-reports'",
                    &[],
                )
                .await
                .unwrap()
                .expect("sebi-consultation-reports status after upgrade")
                .get_i64("total_items");
            assert_eq!(consult_after, 2);
        }

        // 2. HUB-44: Multi-URL partial failure preserves succeeded items AND records redacted `last_error`.
        let partial_summary = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "haryana-finance".into(),
                items: vec![ReleaseItem {
                    id: ReleaseItem::compute_id("https://finhry.gov.in/budget-2026-27/doc1.pdf"),
                    feed_id: "haryana-finance".into(),
                    category: "dataset".into(),
                    title: "Haryana Budget Doc".into(),
                    url: "https://finhry.gov.in/budget-2026-27/doc1.pdf".into(),
                    publisher: "Haryana Finance".into(),
                    published_at: Some("2026-12-22T00:00:00Z".into()),
                }],
                partial_error: Some(
                    "Partial failure (2 page(s) failed): HTTP 503 on ?api-key=TOPSECRET123".into(),
                ),
                failed_pages: 2,
                ..Default::default()
            }],
        )
        .await
        .expect("store partial failure");
        assert!(partial_summary["feeds"][0]["partial_error"]
            .as_str()
            .is_some_and(
                |s| s.contains("Partial failure (2 page(s) failed)") && !s.contains("TOPSECRET123")
            ));
        {
            let r = db.read().await;
            let status_row = r
                .query_opt(
                    "SELECT last_ok_at, last_error, total_items FROM release_feed_status WHERE feed_id = 'haryana-finance'",
                    &[],
                )
                .await
                .unwrap()
                .expect("feed status");
            assert!(status_row.get_opt_str("last_ok_at").is_some());
            assert_eq!(status_row.get_i64("total_items"), 1);
            let le = status_row.get_opt_str("last_error").unwrap_or_default();
            assert!(
                le.contains("Partial failure (2 page(s) failed)") && !le.contains("TOPSECRET123"),
                "HUB-44: partial failure must be recorded redacted in last_error: {le}"
            );
        }

        // 3. HUB-12: >1000 archived auto-project 'new' rows MUST NOT starve active feed out of LIMIT 1000,
        //    AND >500 older normal 'new' rows MUST NOT starve a newer RBI/manual_only item from being marked manual_only.
        {
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, listing_source, created_at) \
                 VALUES ('m-arch-12', 'cci-antitrust-orders', 'Archived CCI', 'd', 'procurement', 'S1', 'Union', 'CCI', 'archived', 'auto', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            for i in 0..1050 {
                let ts = format!(
                    "2026-12-25T{:02}:{:02}:{:02}Z",
                    i / 3600,
                    (i / 60) % 60,
                    i % 60
                );
                tx.execute(
                    "INSERT INTO release_items (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status) \
                     VALUES (?, 'cci-orders', 'dataset', ?, ?, 'CCI', ?, ?, 'new')",
                    &[
                        DbValue::from(format!("rel-cci-arch-{i:04}")),
                        DbValue::from(format!("Archived CCI Order {i}")),
                        DbValue::from(format!("https://www.cci.gov.in/orders/arch-{i}.pdf")),
                        DbValue::from(ts.as_str()),
                        DbValue::from(ts.as_str()),
                    ],
                )
                .await
                .unwrap();
            }
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status) \
                 VALUES ('rel-sansad-old', 'sansad-ls-questions', 'dataset', 'Older Active Sansad Q', 'https://sansad.in/ls/q/old-1.pdf', 'Lok Sabha', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 'new')",
                &[],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status) \
                 VALUES ('rel-rbi-new', 'rbi', 'audit', 'RBI Blocked PDF', 'https://rbidocs.rbi.org.in/rdocs/new.pdf', 'RBI', '2026-12-26T00:00:00Z', '2026-12-26T00:00:00Z', 'new')",
                &[],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        let queued = queue_release_tasks_inner(&db, 50, 5, 5, false)
            .await
            .expect("queue_release_tasks_inner");
        let queued_ids: Vec<&str> = queued["queued"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["id"].as_str())
            .collect();
        assert!(
            queued_ids.contains(&"rel-sansad-old"),
            "HUB-12: active feed item must not be starved by >1000 archived-feed rows: {queued_ids:?}"
        );
        {
            let r = db.read().await;
            let rbi_status = r
                .query_opt(
                    "SELECT status FROM release_items WHERE id = 'rel-rbi-new'",
                    &[],
                )
                .await
                .unwrap()
                .unwrap()
                .get_str("status");
            assert_eq!(
                rbi_status, "manual_only",
                "HUB-12: RBI item must be classified manual_only even behind >500 older 'new' rows"
            );
        }

        // 4. HUB-30: list_releases returns accurate total + paged rows with top-N join plan.
        let page = list_releases(&db, Some("dataset"), None, 10, 0)
            .await
            .expect("list_releases");
        assert!(page["total"].as_i64().unwrap_or(0) >= 1050);
        assert_eq!(page["items"].as_array().unwrap().len(), 10);
        let past_end = list_releases(&db, Some("dataset"), None, 10, 50_000)
            .await
            .expect("list_releases past end");
        assert_eq!(past_end["total"], page["total"]);
        assert!(past_end["items"].as_array().unwrap().is_empty());
    }

    #[test]
    fn hub14_channel_candidate_dl_filter_sql_is_safe_across_pg16_pg15_and_sqlite() {
        let (pg16_sql, pg16_binds) = channel_candidate_dl_filter_sql(true, true, "discord");
        assert!(pg16_binds);
        assert!(pg16_sql.contains("pg_input_is_valid(alert_delivery_json, 'jsonb')"));
        let regex_pos = pg16_sql
            .find("~ '^[0-9]+$'")
            .expect("HUB-14: regex digit guard must be present");
        let len_pos = pg16_sql
            .find("<= 9")
            .expect("HUB-14: 9-digit length guard must be present");
        assert!(
            regex_pos < len_pos,
            "HUB-14: ~ '^[0-9]+$' must be checked BEFORE LENGTH <= 9: {pg16_sql}"
        );
        assert!(pg16_sql.contains("::bigint"));
        assert!(
            pg16_sql.contains("ELSE 999999999 END"),
            "HUB-14: oversized (>9 digit) numeric attempts must clamp to 999999999 rather than 0: {pg16_sql}"
        );
        assert!(
            !pg16_sql.contains("LEFT(LTRIM"),
            "HUB-14: unsafe LEFT(LTRIM) heuristic must be replaced by pg_input_is_valid"
        );
        assert!(
            !pg16_sql.contains("::integer"),
            "HUB-14: unsafe 32-bit ::integer cast must be replaced by bounded ::bigint"
        );

        let (pg15_sql, pg15_binds) = channel_candidate_dl_filter_sql(true, false, "telegram");
        assert!(!pg15_binds);
        assert!(
            pg15_sql.is_empty(),
            "HUB-14: PG < 16 fallback must omit ::jsonb casts completely"
        );

        let (sqlite_sql, sqlite_binds) = channel_candidate_dl_filter_sql(false, false, "discord");
        assert!(sqlite_binds);
        assert!(sqlite_sql.contains("json_valid(alert_delivery_json)"));
    }
}
