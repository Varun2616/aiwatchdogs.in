//! Lawful RTI Act, 2005 Section 6(1) & Section 2(f) draft generator (`<= 500` words).
//!
//! Resolves record-holder jurisdiction across Union of India, all 28 Indian States,
//! and all 8 Union Territories so State/UT authority drafts never misroute citizens to
//! the Central Ministries portal (`https://rtionline.gov.in`), which returns state-subject
//! applications without refund. Preserves strict human-only filing.

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::safety::{scan_forbidden_terms, scrub_pii, truncate_preserving_redaction_tokens};

pub const RTI_PORTAL_URL: &str = "https://rtionline.gov.in";
pub const CENTRAL_RTI_PORTAL_URL: &str = RTI_PORTAL_URL;
pub const MAX_RTI_WORDS: usize = 500;

const CENTRAL_PORTAL_WARNING: &str =
    "Do NOT file state-authority RTI applications on the Central portal (rtionline.gov.in); applications pertaining to State public authorities are returned without refund.";

const UT_PORTAL_WARNING: &str =
    "Do NOT file Union Territory Administration RTI applications on the Central Ministries portal (rtionline.gov.in) unless the subject belongs to a Central Ministry (e.g. Delhi Police / DDA); file through the concerned UT portal or UT Public Information Officer (PIO).";

/// Metadata for an Indian State or Union Territory RTI filing authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StateRtiInfo {
    pub name: &'static str,
    pub code: &'static str,
    pub is_ut: bool,
    pub portal_url: &'static str,
    pub rules_title: &'static str,
    pub fee_note: &'static str,
    pub filing_channel: &'static str,
    pub pio_title: &'static str,
    pub aliases: &'static [&'static str],
}

/// Complete registry of ALL 28 Indian States and ALL 8 Union Territories.
pub const STATE_RTI_REGISTRY: &[StateRtiInfo] = &[
    // --- 28 Indian States ---
    StateRtiInfo {
        name: "Andhra Pradesh",
        code: "AP",
        is_ut: false,
        portal_url: "https://rtionline.ap.gov.in",
        rules_title: "Andhra Pradesh RTI (Regulation of Fee and Cost) Rules, 2005",
        fee_note: "Rs. 10 (Rs. 5 at Mandal/Village level where prescribed) under the Andhra Pradesh RTI (Regulation of Fee and Cost) Rules, 2005 (payable via state portal, Court Fee Stamp, Treasury Challan, or IPO; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Andhra Pradesh State RTI Online Portal (https://rtionline.ap.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["andhra pradesh", "krishna district", "district krishna"],
    },
    StateRtiInfo {
        name: "Arunachal Pradesh",
        code: "AR",
        is_ut: false,
        portal_url: "",
        rules_title: "Arunachal Pradesh Right to Information Rules, 2005",
        fee_note: "Rs. 10 under the Arunachal Pradesh Right to Information Rules, 2005 (payable via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Physical / Speed Post filing to the concerned State Public Information Officer (SPIO), Government of Arunachal Pradesh",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["arunachal pradesh"],
    },
    StateRtiInfo {
        name: "Assam",
        code: "AS",
        is_ut: false,
        portal_url: "https://rtionline.assam.gov.in",
        rules_title: "Assam Right to Information (Regulation of Fee and Cost) Rules, 2005",
        fee_note: "Rs. 10 under the Assam Right to Information (Regulation of Fee and Cost) Rules, 2005 (payable online on rtionline.assam.gov.in or via Treasury Challan / Court Fee Stamp / IPO / DD; BPL applicants are exempt under Section 7(5) of the RTI Act, 2005)",
        filing_channel: "Assam State RTI Online Portal (https://rtionline.assam.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["assam", "assamtenders", "bodoland", "jorhat"],
    },
    StateRtiInfo {
        name: "Bihar",
        code: "BR",
        is_ut: false,
        portal_url: "https://jaankari.bihar.gov.in",
        rules_title: "Bihar Right to Information Rules, 2005",
        fee_note: "Rs. 10 under the Bihar Right to Information Rules, 2005 (payable via Jaankari portal, non-judicial stamp, Treasury Challan, or IPO/DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Bihar Jaankari RTI Portal (https://jaankari.bihar.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["bihar", "araria", "arwal"],
    },
    StateRtiInfo {
        name: "Chhattisgarh",
        code: "CG",
        is_ut: false,
        portal_url: "https://rtionline.cg.gov.in",
        rules_title: "Chhattisgarh Right to Information (Regulation of Fee and Cost) Rules, 2005",
        fee_note: "Rs. 10 under the Chhattisgarh Right to Information (Regulation of Fee and Cost) Rules, 2005 (payable online or via non-judicial stamp / Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Chhattisgarh State RTI Online Portal (https://rtionline.cg.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["chhattisgarh", "chhatisgarh"],
    },
    StateRtiInfo {
        name: "Goa",
        code: "GA",
        is_ut: false,
        portal_url: "https://rtionline.goa.gov.in",
        rules_title: "Goa Right to Information (Regulation of Fee and Cost) Rules, 2006",
        fee_note: "Rs. 10 under the Goa Right to Information (Regulation of Fee and Cost) Rules, 2006 (payable online or via Treasury Challan / Court Fee Stamp / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Goa State RTI Online Portal (https://rtionline.goa.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["goa"],
    },
    StateRtiInfo {
        name: "Gujarat",
        code: "GJ",
        is_ut: false,
        portal_url: "https://onlinerti.gujarat.gov.in",
        rules_title: "Gujarat Right to Information Rules, 2010",
        fee_note: "Rs. 20 under the Gujarat Right to Information Rules, 2010 (payable online or via non-judicial stamp / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Gujarat Online RTI Portal (https://onlinerti.gujarat.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["gujarat"],
    },
    StateRtiInfo {
        name: "Haryana",
        code: "HR",
        is_ut: false,
        portal_url: "https://rtionline.haryana.gov.in",
        rules_title: "Haryana Right to Information Rules, 2009",
        fee_note: "Rs. 10 under the Haryana Right to Information Rules, 2009 (payable online or via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Haryana RTI Online Portal (https://rtionline.haryana.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["haryana"],
    },
    StateRtiInfo {
        name: "Himachal Pradesh",
        code: "HP",
        is_ut: false,
        portal_url: "https://rtionline.hp.gov.in",
        rules_title: "Himachal Pradesh Right to Information Rules, 2006",
        fee_note: "Rs. 10 under the Himachal Pradesh Right to Information Rules, 2006 (payable online or via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Himachal Pradesh RTI Online Portal (https://rtionline.hp.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["himachal pradesh", "hptenders", "hp i&ph"],
    },
    StateRtiInfo {
        name: "Jharkhand",
        code: "JH",
        is_ut: false,
        portal_url: "https://rtionline.jharkhand.gov.in",
        rules_title: "Jharkhand Right to Information Rules, 2005",
        fee_note: "Rs. 10 under the Jharkhand Right to Information Rules, 2005 (payable online or via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Jharkhand RTI Online Portal (https://rtionline.jharkhand.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["jharkhand"],
    },
    StateRtiInfo {
        name: "Karnataka",
        code: "KA",
        is_ut: false,
        portal_url: "https://rtionline.karnataka.gov.in",
        rules_title: "Karnataka Right to Information Rules, 2005",
        fee_note: "Rs. 10 under the Karnataka Right to Information Rules, 2005 (payable online or via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Karnataka RTI Online Portal (https://rtionline.karnataka.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["karnataka"],
    },
    StateRtiInfo {
        name: "Kerala",
        code: "KL",
        is_ut: false,
        portal_url: "https://rtionline.kerala.gov.in",
        rules_title: "Kerala Right to Information (Regulation of Fee and Cost) Rules, 2006",
        fee_note: "Rs. 10 under the Kerala Right to Information (Regulation of Fee and Cost) Rules, 2006 (payable online or via Court Fee Stamp / Treasury Challan / IPO; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Kerala RTI Online Portal (https://rtionline.kerala.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["kerala"],
    },
    StateRtiInfo {
        name: "Madhya Pradesh",
        code: "MP",
        is_ut: false,
        portal_url: "https://rtionline.mp.gov.in",
        rules_title: "Madhya Pradesh RTI (Fees and Appeal) Rules, 2005",
        fee_note: "Rs. 10 under the Madhya Pradesh RTI (Fees and Appeal) Rules, 2005 (payable online or via non-judicial stamp / Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Madhya Pradesh RTI Online Portal (https://rtionline.mp.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["madhya pradesh", "bhopal"],
    },
    StateRtiInfo {
        name: "Maharashtra",
        code: "MH",
        is_ut: false,
        portal_url: "https://rtionline.maharashtra.gov.in",
        rules_title: "Maharashtra Right to Information Rules, 2005",
        fee_note: "Rs. 10 under the Maharashtra Right to Information Rules, 2005 (payable online or via Court Fee Stamp / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Maharashtra RTI Online Portal (https://rtionline.maharashtra.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["maharashtra"],
    },
    StateRtiInfo {
        name: "Manipur",
        code: "MN",
        is_ut: false,
        portal_url: "",
        rules_title: "Manipur Right to Information (Regulation of Fee and Cost) Rules, 2005",
        fee_note: "Rs. 10 under the Manipur Right to Information (Regulation of Fee and Cost) Rules, 2005 (payable via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Physical / Speed Post filing to the concerned State Public Information Officer (SPIO), Government of Manipur",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["manipur"],
    },
    StateRtiInfo {
        name: "Meghalaya",
        code: "ML",
        is_ut: false,
        portal_url: "",
        rules_title: "Meghalaya Right to Information Rules, 2005",
        fee_note: "Rs. 10 under the Meghalaya Right to Information Rules, 2005 (payable via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Physical / Speed Post filing to the concerned State Public Information Officer (SPIO), Government of Meghalaya",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["meghalaya"],
    },
    StateRtiInfo {
        name: "Mizoram",
        code: "MZ",
        is_ut: false,
        portal_url: "https://rtionline.mizoram.gov.in",
        rules_title: "Mizoram Right to Information (Regulation of Fee and Cost) Rules, 2010",
        fee_note: "Rs. 10 under the Mizoram Right to Information (Regulation of Fee and Cost) Rules, 2010 (payable online or via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Mizoram State RTI Online Portal (https://rtionline.mizoram.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["mizoram"],
    },
    StateRtiInfo {
        name: "Nagaland",
        code: "NL",
        is_ut: false,
        portal_url: "",
        rules_title: "Nagaland Right to Information (Regulation of Fee and Cost) Rules, 2005",
        fee_note: "Rs. 10 under the Nagaland Right to Information (Regulation of Fee and Cost) Rules, 2005 (payable via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Physical / Speed Post filing to the concerned State Public Information Officer (SPIO), Government of Nagaland",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["nagaland"],
    },
    StateRtiInfo {
        name: "Odisha",
        code: "OD",
        is_ut: false,
        portal_url: "https://rtiodisha.gov.in",
        rules_title: "Odisha Right to Information Rules, 2005",
        fee_note: "Rs. 10 under the Odisha Right to Information Rules, 2005 (payable via portal, Treasury Challan, or IPO; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Odisha RTI Central Monitoring Mechanism (https://rtiodisha.gov.in) or speed/registered post to the concerned PIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["odisha", "orissa"],
    },
    StateRtiInfo {
        name: "Punjab",
        code: "PB",
        is_ut: false,
        portal_url: "https://rtionline.punjab.gov.in",
        rules_title: "Punjab Right to Information Rules, 2017",
        fee_note: "Rs. 10 under the Punjab Right to Information Rules, 2017 (payable online or via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Punjab RTI Online Portal (https://rtionline.punjab.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["punjab"],
    },
    StateRtiInfo {
        name: "Rajasthan",
        code: "RJ",
        is_ut: false,
        portal_url: "https://rti.rajasthan.gov.in",
        rules_title: "Rajasthan Right to Information Rules, 2005",
        fee_note: "Rs. 10 under the Rajasthan Right to Information Rules, 2005 (payable via state portal, IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Rajasthan RTI Portal (https://rti.rajasthan.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["rajasthan"],
    },
    StateRtiInfo {
        name: "Sikkim",
        code: "SK",
        is_ut: false,
        portal_url: "",
        rules_title: "Sikkim Right to Information (Regulation of Fee and Cost) Rules, 2005",
        fee_note: "Rs. 10 under the Sikkim Right to Information (Regulation of Fee and Cost) Rules, 2005 (payable via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Physical / Speed Post filing to the concerned State Public Information Officer (SPIO), Government of Sikkim",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["sikkim"],
    },
    StateRtiInfo {
        name: "Tamil Nadu",
        code: "TN",
        is_ut: false,
        portal_url: "https://rtionline.tn.gov.in",
        rules_title: "Tamil Nadu RTI (Fees) Rules, 2005",
        fee_note: "Rs. 10 under the Tamil Nadu RTI (Fees) Rules, 2005 (payable online or via Court Fee Stamp / Treasury Challan / IPO; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Tamil Nadu RTI Online Portal (https://rtionline.tn.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["tamil nadu"],
    },
    StateRtiInfo {
        name: "Telangana",
        code: "TS",
        is_ut: false,
        portal_url: "https://rti.telangana.gov.in",
        rules_title: "Telangana RTI (Regulation of Fee and Cost) Rules",
        fee_note: "Rs. 10 under the Telangana RTI (Regulation of Fee and Cost) Rules (payable via state portal, Court Fee Stamp, or IPO; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Telangana RTI Portal (https://rti.telangana.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["telangana"],
    },
    StateRtiInfo {
        name: "Tripura",
        code: "TR",
        is_ut: false,
        portal_url: "https://rtionline.tripura.gov.in",
        rules_title: "Tripura Right to Information Rules, 2008",
        fee_note: "Rs. 10 under the Tripura Right to Information Rules, 2008 (payable online or via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Tripura State RTI Online Portal (https://rtionline.tripura.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["tripura"],
    },
    StateRtiInfo {
        name: "Uttar Pradesh",
        code: "UP",
        is_ut: false,
        portal_url: "https://rtionline.up.gov.in",
        rules_title: "Uttar Pradesh Right to Information Rules, 2015",
        fee_note: "Rs. 10 under the Uttar Pradesh Right to Information Rules, 2015 (payable online or via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Uttar Pradesh RTI Online Portal (https://rtionline.up.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["uttar pradesh"],
    },
    StateRtiInfo {
        name: "Uttarakhand",
        code: "UK",
        is_ut: false,
        portal_url: "https://rtionline.uk.gov.in",
        rules_title: "Uttarakhand Right to Information Rules, 2013",
        fee_note: "Rs. 10 under the Uttarakhand Right to Information Rules, 2013 (payable online or via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Uttarakhand State RTI Online Portal (https://rtionline.uk.gov.in) or speed/registered post to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["uttarakhand", "uttaranchal"],
    },
    StateRtiInfo {
        name: "West Bengal",
        code: "WB",
        is_ut: false,
        portal_url: "https://wbic.gov.in",
        rules_title: "West Bengal Right to Information Rules, 2006",
        fee_note: "Rs. 10 under the West Bengal Right to Information Rules, 2006 (payable via Court Fee Stamp / IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))",
        filing_channel: "West Bengal State Information Commission guidance (https://wbic.gov.in) — submit by speed/registered post or in person to the concerned SPIO",
        pio_title: "State Public Information Officer (SPIO)",
        aliases: &["west bengal"],
    },
    // --- 8 Union Territories ---
    StateRtiInfo {
        name: "Andaman and Nicobar Islands",
        code: "AN",
        is_ut: true,
        portal_url: "",
        rules_title: "Right to Information Rules, 2012 (Union Territories)",
        fee_note: "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories; payable via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Physical / Speed Post filing to the concerned PIO, Andaman and Nicobar Administration (Union Territory)",
        pio_title: "Public Information Officer (PIO)",
        aliases: &[
            "andaman and nicobar islands",
            "andaman & nicobar islands",
            "andaman and nicobar",
            "andaman & nicobar",
        ],
    },
    StateRtiInfo {
        name: "Chandigarh",
        code: "CH",
        is_ut: true,
        portal_url: "",
        rules_title: "Right to Information Rules, 2012 (Union Territories)",
        fee_note: "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories without legislature; payable via IPO / DD / cash receipt; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Physical / Speed Post filing to the concerned PIO, Chandigarh Administration (Union Territory of Chandigarh)",
        pio_title: "Public Information Officer (PIO)",
        aliases: &["chandigarh"],
    },
    StateRtiInfo {
        name: "Dadra and Nagar Haveli and Daman and Diu",
        code: "DN",
        is_ut: true,
        portal_url: "",
        rules_title: "Right to Information Rules, 2012 (Union Territories)",
        fee_note: "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories; payable via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Physical / Speed Post filing to the concerned PIO, Administration of the Union Territory of Dadra and Nagar Haveli and Daman and Diu",
        pio_title: "Public Information Officer (PIO)",
        aliases: &[
            "dadra and nagar haveli and daman and diu",
            "dadra & nagar haveli and daman & diu",
            "dadra & nagar haveli & daman & diu",
            "dadra and nagar haveli",
            "dadra & nagar haveli",
            "daman and diu",
            "daman & diu",
            "dnhdd",
        ],
    },
    StateRtiInfo {
        name: "Delhi",
        code: "DL",
        is_ut: true,
        portal_url: "https://rtionline.delhi.gov.in",
        rules_title: "Delhi Right to Information (Regulation of Fee and Cost) Rules",
        fee_note: "Rs. 10 under the Delhi Right to Information (Regulation of Fee and Cost) Rules (payable online or via IPO / DD / cash receipt; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Delhi NCT RTI Online Portal (https://rtionline.delhi.gov.in) or speed/registered post to the concerned PIO, Government of NCT of Delhi",
        pio_title: "Public Information Officer (PIO)",
        aliases: &["nct of delhi", "gnctd", "delhi"],
    },
    StateRtiInfo {
        name: "Jammu and Kashmir",
        code: "JK",
        is_ut: true,
        portal_url: "https://rtionline.jk.gov.in",
        rules_title: "Right to Information Rules, 2012 (Union Territory of Jammu and Kashmir)",
        fee_note: "Rs. 10 under the Right to Information Rules, 2012 (applicable to the Union Territory of Jammu and Kashmir; payable online or via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Jammu and Kashmir UT RTI Online Portal (https://rtionline.jk.gov.in) or speed/registered post to the concerned PIO, Administration of the Union Territory of Jammu and Kashmir",
        pio_title: "Public Information Officer (PIO)",
        aliases: &["jammu and kashmir", "jammu & kashmir", "j&k"],
    },
    StateRtiInfo {
        name: "Ladakh",
        code: "LA",
        is_ut: true,
        portal_url: "",
        rules_title: "Right to Information Rules, 2012 (Union Territory of Ladakh)",
        fee_note: "Rs. 10 under the Right to Information Rules, 2012 (applicable to the Union Territory of Ladakh; payable via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Physical / Speed Post filing to the concerned PIO, Administration of the Union Territory of Ladakh",
        pio_title: "Public Information Officer (PIO)",
        aliases: &["ladakh"],
    },
    StateRtiInfo {
        name: "Lakshadweep",
        code: "LD",
        is_ut: true,
        portal_url: "",
        rules_title: "Right to Information Rules, 2012 (Union Territories)",
        fee_note: "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories; payable via IPO / DD; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Physical / Speed Post filing to the concerned PIO, Administration of the Union Territory of Lakshadweep",
        pio_title: "Public Information Officer (PIO)",
        aliases: &["lakshadweep"],
    },
    StateRtiInfo {
        name: "Puducherry",
        code: "PY",
        is_ut: true,
        portal_url: "https://rtionline.py.gov.in",
        rules_title: "Right to Information Rules, 2012 (Union Territories)",
        fee_note: "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories; payable online or via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))",
        filing_channel: "Puducherry UT RTI Online Portal (https://rtionline.py.gov.in) or speed/registered post to the concerned PIO, Government of Puducherry (Union Territory)",
        pio_title: "Public Information Officer (PIO)",
        aliases: &["puducherry", "pondicherry"],
    },
];

const CENTRAL_AUTHORITY_CUES: &[&str] = &[
    "government of india",
    "union of india",
    "ministry of ",
    "controller general of accounts",
    "comptroller and auditor general",
    "election commission of india",
    "ministry of corporate affairs",
    "department of posts",
    "central coalfields",
    "nlc india",
    "union government",
    "national testing agency",
    "union public service commission",
    "staff selection commission",
    "railway recruitment board",
    "national board of examinations",
    // Central PSUs & Public Sector Banks whose names contain state/city names
    "punjab national bank",
    "punjab & sind bank",
    "punjab and sind bank",
    "state bank of india",
    "bank of baroda",
    "bank of maharashtra",
    "bank of india",
    "indian bank",
    "indian overseas bank",
    "canara bank",
    "central bank of india",
    "union bank of india",
    "uco bank",
    "reserve bank of india",
    "securities and exchange board of india",
    "food corporation of india",
    "national highways authority of india",
    "airports authority of india",
    "steel authority of india",
    "life insurance corporation",
    "coal india",
    "bharat heavy electricals",
    "bharat sanchar nigam",
    "indian oil corporation",
    "oil and natural gas corporation",
    "hindustan aeronautics",
    "hindustan petroleum",
    "bharat petroleum",
    "delhi police",
    "delhi development authority",
    "krishna river management board",
    "krishna water disputes tribunal",
];

const UNION_JURISDICTION_VALUES: &[&str] = &[
    "",
    "all-india",
    "all india",
    "india",
    "national",
    "union",
    "union of india",
    "central",
    "government of india",
];

/// Ordered longest-first alias list built once from `STATE_RTI_REGISTRY`.
fn sorted_aliases() -> &'static [(String, usize)] {
    static ALIASES: OnceLock<Vec<(String, usize)>> = OnceLock::new();
    ALIASES.get_or_init(|| {
        let mut pairs = Vec::new();
        for (idx, info) in STATE_RTI_REGISTRY.iter().enumerate() {
            for &alias in info.aliases {
                pairs.push((alias.to_ascii_lowercase(), idx));
            }
        }
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        pairs
    })
}

fn govt_of_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bgovernment\s+of\s+(?:the\s+state\s+of\s+)?([A-Za-z][A-Za-z\s&.-]{1,48})")
            .expect("valid govt_of_re")
    })
}

fn ctrl_chars_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\x00-\x1f\x7f]+").expect("valid ctrl_chars_re"))
}

fn ws_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").expect("valid ws_re"))
}

/// Resolved RTI jurisdiction & statutory filing metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RtiJurisdiction {
    pub jurisdiction: String,
    /// One of `"union"`, `"state"`, `"ut"`, or `"unresolved"`.
    pub jurisdiction_level: String,
    pub state_name: Option<String>,
    pub pio_title: String,
    pub portal_url: String,
    pub rules_title: String,
    pub fee_rules: String,
    pub filing_channel: String,
    pub filing_mode: String,
    pub central_portal_warning: Option<String>,
}

/// Generated lawful RTI Act, 2005 Section 6(1) draft (`<= 500` words, human-filing only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RtiDraft {
    pub public_authority: String,
    pub cpio_designation: String,
    pub jurisdiction: String,
    pub jurisdiction_level: String,
    pub state_name: Option<String>,
    pub rti_portal_url: String,
    pub filing_channel: String,
    pub filing_mode: String,
    pub fee_rules: String,
    pub central_portal_warning: Option<String>,
    pub human_filing_required: bool,
    pub statutory_sections: Vec<String>,
    pub subject: String,
    pub body_text: String,
    pub word_count: usize,
    pub requested_records: Vec<String>,
}

fn clean_single_line(raw: Option<&str>, max_len: usize, default: &str) -> String {
    let input = raw.unwrap_or("");
    let no_ctrl = ctrl_chars_re().replace_all(input, " ");
    let collapsed = ws_re().replace_all(&no_ctrl, " ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        return default.to_string();
    }
    let scrubbed = scrub_pii(trimmed);
    let rescanned = ws_re().replace_all(&scrubbed, " ");
    let out = truncate_preserving_redaction_tokens(rescanned.trim(), max_len);
    if out.is_empty() {
        default.to_string()
    } else {
        out
    }
}

fn val_str<'a>(obj: &'a Value, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn val_to_clean_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn format_commas_u64(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    let len = bytes.len();
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Format an INR amount, rounding BEFORE unit-boundary selection so `9_999_999.99`
/// renders as `"INR 1.00 crore"` (never `"INR 100.00 lakh"`).
pub fn format_inr(amount: f64) -> String {
    if !amount.is_finite() || amount <= 0.0 {
        return "recorded public outlay".to_string();
    }
    let lakh_rounded_2 = ((amount / 100_000.0) * 100.0).round() / 100.0;
    if amount >= 10_000_000.0 || lakh_rounded_2 >= 100.0 {
        return format!("INR {:.2} crore", amount / 10_000_000.0);
    }
    if amount >= 100_000.0 || amount.round() >= 100_000.0 {
        return format!("INR {:.2} lakh", amount / 100_000.0);
    }
    format!("INR {}", format_commas_u64(amount.round() as u64))
}

fn contains_letter_bounded(haystack_lower: &str, needle_lower: &str) -> bool {
    let mut start = 0usize;
    while let Some(pos) = haystack_lower[start..].find(needle_lower) {
        let abs_start = start + pos;
        let abs_end = abs_start + needle_lower.len();
        let left_ok = !haystack_lower[..abs_start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphabetic());
        let right_ok = !haystack_lower[abs_end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic());
        if left_ok && right_ok {
            return true;
        }
        start = abs_start + 1;
    }
    false
}

fn find_registry_by_exact_name(lower_name: &str) -> Option<&'static StateRtiInfo> {
    STATE_RTI_REGISTRY
        .iter()
        .find(|info| info.name.eq_ignore_ascii_case(lower_name))
}

enum MatchedRegion {
    Known(&'static StateRtiInfo),
    Unknown(String),
}

fn match_region(text: &str) -> Option<MatchedRegion> {
    let lower = text.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if let Some(rest) = lower
        .strip_prefix("state:")
        .or_else(|| lower.strip_prefix("ut:"))
    {
        let cand = rest.trim();
        if let Some(info) = find_registry_by_exact_name(cand) {
            return Some(MatchedRegion::Known(info));
        }
    }
    for (alias, idx) in sorted_aliases() {
        if contains_letter_bounded(&lower, alias) {
            return Some(MatchedRegion::Known(&STATE_RTI_REGISTRY[*idx]));
        }
    }
    if let Some(caps) = govt_of_re().captures(text) {
        if let Some(m) = caps.get(1) {
            let target = m
                .as_str()
                .split([',', ';', '(', '['])
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !target.is_empty()
                && !matches!(
                    target.as_str(),
                    "india" | "the union" | "union of india" | "republic of india"
                )
            {
                if let Some(info) = find_registry_by_exact_name(&target) {
                    return Some(MatchedRegion::Known(info));
                }
                for (alias, idx) in sorted_aliases() {
                    if contains_letter_bounded(&target, alias) {
                        return Some(MatchedRegion::Known(&STATE_RTI_REGISTRY[*idx]));
                    }
                }
                return Some(MatchedRegion::Unknown(target));
            }
        }
    }
    None
}

fn is_central_authority_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    CENTRAL_AUTHORITY_CUES
        .iter()
        .any(|cue| lower.contains(cue))
}

fn title_case_region(s: &str) -> String {
    s.split_whitespace()
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    let mut out = first.to_uppercase().to_string();
                    out.push_str(&chars.as_str().to_ascii_lowercase());
                    out
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Resolve the RTI record-holder jurisdiction (`union`, `state`, `ut`, or `unresolved`)
/// for a serialized finding JSON value.
pub fn resolve_rti_jurisdiction(finding: &Value) -> RtiJurisdiction {
    resolve_rti_jurisdiction_with_authority(finding, None)
}

/// Resolve the RTI record-holder jurisdiction with an optional explicit `public_authority` override.
pub fn resolve_rti_jurisdiction_with_authority(
    finding: &Value,
    authority_override: Option<&str>,
) -> RtiJurisdiction {
    let raw_jurisdiction = val_str(finding, "jurisdiction").unwrap_or("").trim();
    let authority_text = authority_override.unwrap_or("").trim();
    let suggested_text = val_str(finding, "suggested_authority").unwrap_or("").trim();
    let entity_text = val_str(finding, "entity_name").unwrap_or("").trim();

    let mut region: Option<MatchedRegion> = None;
    let mut explicit_central = false;
    let mut explicit_ut_prefix = false;

    // 1. Explicit authority override takes highest priority when clearly central, state, or UT.
    if !authority_text.is_empty() {
        if is_central_authority_text(authority_text) {
            explicit_central = true;
        } else {
            region = match_region(authority_text);
        }
    }

    // 2. Check finding jurisdiction and authority/entity cues if not resolved by override.
    if !explicit_central && region.is_none() {
        let jur_lower = raw_jurisdiction.to_ascii_lowercase();
        if matches!(
            jur_lower.as_str(),
            "union" | "union of india" | "india" | "central" | "government of india"
        ) || jur_lower.starts_with("union of india (")
        {
            explicit_central = true;
        } else if (jur_lower.starts_with("state:") || jur_lower.starts_with("ut:"))
            && !jur_lower.contains('&')
            && !jur_lower.contains(',')
        {
            explicit_ut_prefix = jur_lower.starts_with("ut:");
            let raw_region = raw_jurisdiction
                .split_once(':')
                .map(|(_, r)| r.trim())
                .unwrap_or("");
            region = match_region(raw_region)
                .or_else(|| (!raw_region.is_empty()).then(|| MatchedRegion::Unknown(raw_region.to_ascii_lowercase())));
        } else {
            // Check explicit Central authority cues BEFORE state/UT aliases so Central PSUs
            // and banks naming a state/city (Punjab National Bank, Bank of Maharashtra, etc.)
            // never misroute to a State portal.
            let combined_auth = format!("{suggested_text} {entity_text}");
            if is_central_authority_text(combined_auth.trim()) {
                explicit_central = true;
            } else {
                region = match_region(raw_jurisdiction)
                    .or_else(|| match_region(suggested_text))
                    .or_else(|| match_region(entity_text));
                if region.is_none() && UNION_JURISDICTION_VALUES.contains(&jur_lower.as_str()) {
                    explicit_central = true;
                }
            }
        }
    }

    if explicit_central {
        return RtiJurisdiction {
            jurisdiction: "Union of India".to_string(),
            jurisdiction_level: "union".to_string(),
            state_name: None,
            pio_title: "Central Public Information Officer (CPIO)".to_string(),
            portal_url: CENTRAL_RTI_PORTAL_URL.to_string(),
            rules_title: "Right to Information Rules, 2012".to_string(),
            fee_rules: format!(
                "Rs. 10 under Rule 3 of the Right to Information Rules, 2012 (payable online via {CENTRAL_RTI_PORTAL_URL} or via Indian Postal Order / DD / Bankers Cheque; BPL applicants are exempt under Section 7(5) of the RTI Act, 2005)"
            ),
            filing_channel: format!(
                "Central RTI Online Portal ({CENTRAL_RTI_PORTAL_URL}) or speed/registered post to the concerned CPIO"
            ),
            filing_mode: "online_portal".to_string(),
            central_portal_warning: None,
        };
    }

    let Some(matched) = region else {
        let pretty_jur = clean_single_line(Some(raw_jurisdiction), 64, "Unresolved Jurisdiction");
        return RtiJurisdiction {
            jurisdiction: pretty_jur,
            jurisdiction_level: "unresolved".to_string(),
            state_name: None,
            pio_title: "Public Information Officer (PIO)".to_string(),
            portal_url: String::new(),
            rules_title: "Applicable Central or State RTI Rules".to_string(),
            fee_rules: "Prescribed statutory RTI application fee (typically Rs. 10 under the applicable Central or State RTI Rules; BPL applicants are exempt under Section 7(5) of the RTI Act, 2005)".to_string(),
            filing_channel: "Verify whether the concerned public authority falls under the Central Government, a State Government, or a Union Territory Administration before filing via the corresponding official RTI portal or by speed/registered post to the concerned PIO".to_string(),
            filing_mode: "verify_jurisdiction".to_string(),
            central_portal_warning: Some(CENTRAL_PORTAL_WARNING.to_string()),
        };
    };

    match matched {
        MatchedRegion::Known(info) => {
            let filing_mode = if info.portal_url.is_empty() {
                "post_or_in_person"
            } else {
                "online_portal"
            };
            if info.is_ut {
                RtiJurisdiction {
                    jurisdiction: format!("UT:{}", info.name),
                    jurisdiction_level: "ut".to_string(),
                    state_name: Some(info.name.to_string()),
                    pio_title: info.pio_title.to_string(),
                    portal_url: info.portal_url.to_string(),
                    rules_title: info.rules_title.to_string(),
                    fee_rules: info.fee_note.to_string(),
                    filing_channel: info.filing_channel.to_string(),
                    filing_mode: filing_mode.to_string(),
                    central_portal_warning: Some(UT_PORTAL_WARNING.to_string()),
                }
            } else {
                RtiJurisdiction {
                    jurisdiction: format!("State:{}", info.name),
                    jurisdiction_level: "state".to_string(),
                    state_name: Some(info.name.to_string()),
                    pio_title: info.pio_title.to_string(),
                    portal_url: info.portal_url.to_string(),
                    rules_title: info.rules_title.to_string(),
                    fee_rules: info.fee_note.to_string(),
                    filing_channel: info.filing_channel.to_string(),
                    filing_mode: filing_mode.to_string(),
                    central_portal_warning: Some(CENTRAL_PORTAL_WARNING.to_string()),
                }
            }
        }
        MatchedRegion::Unknown(key) => {
            if explicit_ut_prefix {
                let pretty_ut = clean_single_line(
                    Some(&title_case_region(&key)),
                    64,
                    "Concerned Union Territory",
                );
                RtiJurisdiction {
                    jurisdiction: format!("UT:{pretty_ut}"),
                    jurisdiction_level: "ut".to_string(),
                    state_name: Some(pretty_ut.clone()),
                    pio_title: "Public Information Officer (PIO)".to_string(),
                    portal_url: String::new(),
                    rules_title: "Right to Information Rules, 2012 (Union Territories)".to_string(),
                    fee_rules: "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories; payable via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))".to_string(),
                    filing_channel: format!(
                        "Physical / Speed Post filing to the concerned PIO, Administration of the Union Territory of {pretty_ut}"
                    ),
                    filing_mode: "post_or_in_person".to_string(),
                    central_portal_warning: Some(UT_PORTAL_WARNING.to_string()),
                }
            } else {
                let pretty_state =
                    clean_single_line(Some(&title_case_region(&key)), 64, "Concerned State");
                RtiJurisdiction {
                    jurisdiction: format!("State:{pretty_state}"),
                    jurisdiction_level: "state".to_string(),
                    state_name: Some(pretty_state.clone()),
                    pio_title: "State Public Information Officer (SPIO)".to_string(),
                    portal_url: String::new(),
                    rules_title: format!("{pretty_state} State RTI Rules"),
                    fee_rules: format!(
                        "Prescribed State RTI application fee (typically Rs. 10 under {pretty_state} State RTI Rules, payable via Treasury Challan / Court Fee Stamp / IPO / DD; BPL applicants are exempt under Section 7(5))"
                    ),
                    filing_channel: format!(
                        "Official {pretty_state} State RTI portal (if available) or speed/registered post to the concerned SPIO, Government of {pretty_state}"
                    ),
                    filing_mode: "post_or_in_person".to_string(),
                    central_portal_warning: Some(CENTRAL_PORTAL_WARNING.to_string()),
                }
            }
        }
    }
}

fn methodology_records(code: &str) -> Vec<String> {
    let slice: &[&str] = match code {
        "M1" => &[
            "Certified copies of the single-tender justification certificate and competent authority approval recorded under applicable financial and procurement rules (GFR 2017 Rule 166 or equivalent State Procurement Rules).",
            "Certified copies of Technical Evaluation Committee minutes showing reasons for bid rejection or disqualification in the referenced tenders.",
            "Certified copies of the published Notice Inviting Tender (NIT), corrigenda, and approval notes for any bid submission period under 14 days.",
        ],
        "M2" => &[
            "Certified copies of the consolidated annual procurement plan and demand assessment for the referenced item category during the fiscal year.",
            "Certified copies of purchase orders, award letters, purchase committee certificates, and competent authority sanction notes for the referenced procurements.",
            "Certified copies of any internal audit observations or circular compliance records governing tendering monetary ceilings for this authority.",
        ],
        "M3" => &[
            "Certified copies of the bid comparative statement (L1/L2/L3 financial tabulations) and tender evaluation minutes for the referenced contracts.",
            "Certified copies of eligibility criteria approval notes and pre-bid meeting minutes for the referenced tenders.",
            "Certified copies of vendor empanelment or bidder qualification lists maintained for the referenced procurement category.",
        ],
        "M4" => &[
            "Certified copies of the Rate Reasonability Certificate, market survey, and L1 price comparison sheet used prior to award.",
            "Certified copies of the original Bill of Quantities (BOQ), award letter, actual disbursement ledger, and any post-award amendment or variation order sanctions.",
            "Certified copies of competent authority financial concurrence notes approving any contract value above the published tender estimate or awarded amount.",
        ],
        "M5" => &[
            "Certified copies of the approved Monthly Expenditure Plan (MEP) and Quarterly Expenditure Plan (QEP) for the referenced fiscal year.",
            "Certified copies of Finance Department cash-management relaxation or CapEx waiver letters, if issued, permitting Q4 or March expenditure above standard pacing ceilings.",
            "Certified copies of signed Grant/Appropriation accounts, supplementary grant proposals, re-appropriation orders, and PAC Explanatory Notes where applicable.",
        ],
        "M6" => &[
            "Certified copy of the latest Action Taken Note (ATN) uploaded on APMS or submitted to the Audit Office regarding the referenced CAG Audit Paragraph.",
            "Certified copies of documentary records showing recovery status, departmental inquiry closure orders, or remedial circulars issued pursuant to the audit paragraph.",
            "Certified copy of the Public Accounts Committee (PAC) Action Taken Reply (ATR) correspondence, if tabled.",
        ],
        "M7" => &[
            "Certified copies of package-level Detailed Project Reports (DPRs), administrative sanction orders, and fund-release Utilization Certificates (UCs) for the referenced works.",
            "Certified copies of the Measurement Book (MB) abstract, physical progress inspection reports (NQM/SQM/District Authority), and geotagged stage inspection logs.",
            "Certified copies of Gram Sabha Social Audit Action Taken Reports (ATRs), recovery notices, or Defect Liability Period (DLP) notices issued for the referenced works.",
        ],
        "M8" => &[
            "Certified copies of statutory proactive disclosure records published under Section 4(1)(b) of the RTI Act, 2005 relevant to the referenced public disclosures.",
            "Certified copies of corporate registration / CIN verification records or conflict-of-interest declarations where a public tender award exists.",
            "Certified copies of Tender Evaluation Committee minutes recording bidder ownership and eligibility scrutiny, if any public procurement contract was awarded.",
        ],
        "P1" => &[
            "Certified copies of the approved Detailed Demands for Grants / Budget Estimate (BE), Revised Estimate (RE), and Appropriation Accounts (Actuals) sheets for the referenced Police Major Head (2055 / 4055) budget line.",
            "Certified copies of Finance Department or Home Department supplementary grant proposals, re-appropriation orders, surrender memos, or explanatory notes recording reasons for the variance between BE, RE, and Actuals.",
            "Certified copies of head-wise quarterly expenditure statements and utilization reconciliations published or submitted under Section 4(1)(b) of the RTI Act, 2005.",
        ],
        "P5" => &[
            "Certified copies of the verified UDISE+ state/district abstract showing single-teacher schools, student enrolment in those schools, and sanctioned versus in-position teacher posts in government primary schools (Classes I–V) for the referenced academic year.",
            "Certified copies of teacher recruitment, rationalization, redeployment, or Samagra Shiksha Annual Work Plan & Budget (AWP&B) sanction orders addressing single-teacher or understaffed primary schools.",
            "Certified copies of proactive disclosures under Section 4(1)(b) of the RTI Act, 2005 regarding school-wise Pupil-Teacher Ratio (PTR) compliance under the Right of Children to Free and Compulsory Education Act, 2009.",
        ],
        "UB1" => &[
            "Certified copies of the Expenditure Budget / Notes on Demands for Grants and Appropriation Accounts working sheets for the referenced Demand and budget line comparing Budget Estimate (BE), Revised Estimate (RE), and Actual expenditure.",
            "Certified copies of surrender orders, re-appropriation memos, savings notes, or Ministry of Finance (Department of Expenditure) correspondence recording the reasons for unspent balances or mid-year downward revision.",
            "Certified copies of Public Accounts Committee (PAC) explanatory notes on savings or scheme-level physical and financial progress reports proactively disclosed under Section 4(1)(b) of the RTI Act, 2005.",
        ],
        "OR1" => &[
            "Certified copy of the Action Taken Note (ATN) submitted to the Audit Office / APMS and departmental verification reply addressing the referenced CAG Audit Report paragraph and page.",
            "Certified copies of payment reconciliation statements, bill/voucher verification abstracts, or inter-agency coordination records confirming whether distinct works or disbursements correspond to the cited passage.",
            "Certified copies of recovery memos, audit para settlement orders, or Public Accounts Committee (PAC) Action Taken Replies (ATRs) held on record under Section 4(1)(b) of the RTI Act, 2005.",
        ],
        "P6" => &[
            "Certified copy of the latest Implementation Report or Action Taken Status submitted to the Ministry of Parliamentary Affairs (OAMS) and the Committee on Government Assurances for the referenced parliamentary assurance.",
            "Certified copies of all extension requests sought from and granted by the Committee on Government Assurances, along with recorded reasons for pendency or dropping.",
            "Certified copies of supporting official correspondence, DPR/progress status sheets, or follow-up replies prepared pursuant to the original ministerial assurance.",
        ],
        "P7" => &[
            "Certified copies of any Proprietary Article Certificate (PAC), single-tender justification note, or competent authority approval recording rate reasonableness for the referenced single-bidder tender (GFR 2017 Rule 166 / CVC Single-Bid Guidelines or applicable State Procurement Rules).",
            "Certified copies of the Technical and Financial Bid Evaluation Committee minutes (including reasons recorded for disqualification of any non-responsive bids) and the comparative bid statement.",
            "Certified copy of the Award of Contract (AOC) / work order register for the referenced procuring authority and category covering repeat awards disclosed under Section 4(1)(b) of the RTI Act, 2005.",
        ],
        "P8" => &[
            "Certified copies of the original Gazette notification, Government Order (GO), circular, or scheme guidelines establishing the launch terms (tax treatment, benefit/subsidy rate, eligibility, lock-in, or exit conditions) of the referenced public scheme.",
            "Certified copies of all subsequent amending notifications, circulars, Finance Department/Cabinet notes, or discontinuance orders modifying, restricting, capping, or suspending those launch terms.",
            "Certified copies of any published fiscal-impact assessment, grandfathering/transitional relief consideration note, or beneficiary/outlay arrears statement held on record under Section 4(1)(b) of the RTI Act, 2005.",
        ],
        "P9" => &[
            "Certified copies of the original examination schedule notification, agency/testing-vendor conduct order, and all subsequent postponement, rescheduling, cancellation, or re-examination notices issued for the referenced public examination.",
            "Certified copies of official committee notes, administrative orders, or technical incident summaries recording the grounds for exam postponement, rescheduling, cancellation, or partial re-examination — including any safeguard action recorded under the Public Examinations (Prevention of Unfair Means) Act, 2024 or applicable State examination rules (with personal PII redacted under Section 8(1)(j)).",
            "Certified copies of aggregate candidate statistics (registered, appeared, and affected candidates), re-examination timelines, and fee-refund or facilitation circulars proactively disclosed under Section 4(1)(b) of the RTI Act, 2005.",
        ],
        "P10" => &[
            "Certified copies of the relevant prison admission/release register abstract, receipt log of the court acquittal or release warrant (parwana / FASTER electronic transmission), and actual date/time of physical release under the applicable Prison Manual.",
            "Certified copies of all official correspondence, verification notings, or administrative memos recording the reasons for any delay between receipt of the court release/acquittal order and release from custody.",
            "Certified copies of compliance affidavits, departmental action-taken reports, compensation disbursement orders, or FASTER compliance circulars issued pursuant to court contempt/habeas corpus/NHRC/SHRC/UTRC directions under Section 4(1)(b) of the RTI Act, 2005.",
        ],
        "W1" => &[
            "Certified copies of proactive disclosure registers and annual compliance audit records maintained under Section 4(1)(b) of the RTI Act, 2005 and Guidelines for Indian Government Websites (GIGW) for the referenced official portal.",
            "Certified copies of archived electronic PDFs or current working official URLs for any public budget, tender, or statutory disclosure document reported broken or inaccessible on the portal.",
            "Certified copy of the Web Information Manager (WIM) designation and latest website accessibility/uptime review note on record.",
        ],
        _ => &[
            "Certified copies of the administrative approval and financial sanction order for the referenced public expenditure record.",
            "Certified copies of the evaluation committee minutes, comparative statement, and utilization or completion certificate on file.",
            "Certified copies of proactive disclosure records published under Section 4(1)(b) of the RTI Act, 2005 for the referenced activity.",
        ],
    };
    slice.iter().map(|s| (*s).to_string()).collect()
}

fn extract_reference_ids(finding: &Value) -> String {
    let mut refs: Vec<String> = Vec::new();
    if let Some(metrics) = finding.get("anomaly_metrics").and_then(Value::as_object) {
        for mkey in [
            "assurance_ref",
            "para_number",
            "tender_id",
            "ocid",
            "promise_document_ref",
            "walkback_document_ref",
            "schedule_document_ref",
            "outcome_document_ref",
            "acquittal_case_number",
            "contempt_case_number",
            "document_ref",
            "case_key",
            "scheme_slug",
            "exam_slug",
        ] {
            if let Some(raw) = metrics.get(mkey).and_then(val_to_clean_string) {
                let cleaned = clean_single_line(Some(&raw), 64, "");
                if !cleaned.is_empty() && !refs.contains(&cleaned) {
                    refs.push(cleaned);
                }
            }
        }
    }
    if let Some(citations) = finding.get("citations").and_then(Value::as_array) {
        for cit in citations.iter().take(4) {
            if let Some(obj) = cit.as_object() {
                for key in [
                    "assurance_ref",
                    "record_id",
                    "row_id",
                    "tender_id",
                    "para_id",
                    "work_id",
                    "ocid",
                ] {
                    if let Some(raw) = obj.get(key).and_then(val_to_clean_string) {
                        let cleaned = clean_single_line(Some(&raw), 64, "");
                        if !cleaned.is_empty() && !refs.contains(&cleaned) {
                            refs.push(cleaned);
                        }
                    }
                }
            }
        }
    }
    if refs.is_empty() {
        if let Some(rule) = val_str(finding, "rule_triggered") {
            let cleaned = clean_single_line(Some(rule), 64, "");
            if !cleaned.is_empty() {
                refs.push(cleaned);
            }
        }
    }
    if refs.is_empty() {
        "cited public portal records".to_string()
    } else {
        refs.into_iter().take(4).collect::<Vec<_>>().join(", ")
    }
}

fn trim_to_word_limit(text: &str, max_words: usize) -> String {
    if text.split_whitespace().count() <= max_words {
        return text.to_string();
    }
    let mut kept = Vec::new();
    let mut running = 0usize;
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if running + words.len() <= max_words {
            kept.push(line.to_string());
            running += words.len();
        } else {
            let remaining = max_words.saturating_sub(running);
            if remaining > 0 {
                kept.push(words[..remaining].join(" "));
            }
            break;
        }
    }
    let result = kept.join("\n").trim().to_string();
    if result.split_whitespace().count() > max_words {
        result
            .split_whitespace()
            .take(max_words)
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        result
    }
}

fn compose_bounded_rti_body(
    header_and_middle: &[String],
    mandatory_footer: &[String],
    max_words: usize,
) -> String {
    let footer_text = mandatory_footer.join("\n").trim().to_string();
    let footer_words = footer_text.split_whitespace().count();
    let middle_budget = max_words.saturating_sub(footer_words).max(40);
    let middle_text = trim_to_word_limit(header_and_middle.join("\n").trim(), middle_budget);
    let combined = format!("{middle_text}\n\n{footer_text}").trim().to_string();
    if combined.split_whitespace().count() > max_words {
        trim_to_word_limit(&combined, max_words)
    } else {
        combined
    }
}

/// Generate a lawful RTI Act, 2005 Sec 6(1) & Sec 2(f) application draft (`<= 500` words).
///
/// Scrubs PII and enforces BNS Sec 356 neutrality on all inputs and generated text,
/// resolves Union vs State vs UT jurisdiction, and always includes the mandatory
/// human-filing notice.
pub fn generate_rti_draft(
    finding: &Value,
    authority_override: Option<&str>,
) -> Result<RtiDraft, String> {
    let cleaned_override = authority_override
        .map(|s| clean_single_line(Some(s), 160, ""))
        .unwrap_or_default();
    if !cleaned_override.is_empty() {
        let forbidden = scan_forbidden_terms(&cleaned_override);
        if !forbidden.is_empty() {
            return Err(format!(
                "public_authority contains disallowed accusatory term(s): {}",
                forbidden.join(", ")
            ));
        }
    }

    let cleaned_suggested = clean_single_line(val_str(finding, "suggested_authority"), 160, "");
    if !cleaned_suggested.is_empty() {
        let forbidden = scan_forbidden_terms(&cleaned_suggested);
        if !forbidden.is_empty() {
            return Err(format!(
                "suggested_authority contains disallowed accusatory term(s): {}",
                forbidden.join(", ")
            ));
        }
    }

    let cleaned_entity = clean_single_line(val_str(finding, "entity_name"), 160, "");
    if !cleaned_entity.is_empty() {
        let forbidden = scan_forbidden_terms(&cleaned_entity);
        if !forbidden.is_empty() {
            return Err(format!(
                "entity_name contains disallowed accusatory term(s): {}",
                forbidden.join(", ")
            ));
        }
    }

    let authority = if !cleaned_override.is_empty() {
        cleaned_override.clone()
    } else if !cleaned_suggested.is_empty() {
        cleaned_suggested.clone()
    } else if !cleaned_entity.is_empty() {
        cleaned_entity.clone()
    } else {
        "Concerned Public Authority".to_string()
    };

    let resolved = resolve_rti_jurisdiction_with_authority(
        finding,
        (!cleaned_override.is_empty()).then_some(cleaned_override.as_str()),
    );
    let jurisdiction = clean_single_line(Some(&resolved.jurisdiction), 100, "Union of India");
    let jurisdiction_level = resolved.jurisdiction_level.clone();
    let pio_title = resolved.pio_title.clone();
    let portal_url = resolved.portal_url.clone();
    let filing_channel = clean_single_line(Some(&resolved.filing_channel), 240, "");
    let fee_rules = clean_single_line(Some(&resolved.fee_rules), 300, "");
    let central_warning = resolved.central_portal_warning.clone();

    let fiscal_year = clean_single_line(val_str(finding, "fiscal_year"), 48, "Relevant Fiscal Year");
    let entity_name = if cleaned_entity.is_empty() {
        authority.clone()
    } else {
        cleaned_entity
    };
    let method_code =
        clean_single_line(val_str(finding, "methodology_code"), 16, "M1").to_ascii_uppercase();

    let exposure_inr = finding
        .get("monetary_exposure_inr")
        .and_then(|v| {
            if v.is_boolean() {
                None
            } else if let Some(f) = v.as_f64() {
                Some(f)
            } else {
                v.as_str().and_then(|s| s.trim().parse::<f64>().ok())
            }
        })
        .filter(|&v| v.is_finite() && v >= 0.0)
        .unwrap_or(0.0);

    let cpio_designation = clean_single_line(Some(&format!("{pio_title}, {authority}")), 220, "");
    let requested_records = methodology_records(&method_code);
    let ref_ids = extract_reference_ids(finding);
    let exposure_str = format_inr(exposure_inr);

    let raw_subject = format!(
        "RTI Application u/s 6(1) for certified public records regarding {entity_name} ({fiscal_year}, Ref: {ref_ids})"
    );
    let mut subject = scrub_pii(&raw_subject);
    if subject.split_whitespace().count() > 35 {
        subject = subject
            .split_whitespace()
            .take(35)
            .collect::<Vec<_>>()
            .join(" ");
    }

    let numbered_records = requested_records
        .iter()
        .enumerate()
        .map(|(i, rec)| format!("{}. {rec}", i + 1))
        .collect::<Vec<_>>()
        .join("\n");

    let portal_line = if jurisdiction_level == "union" && !portal_url.is_empty() {
        format!("Online Filing Portal: {portal_url}")
    } else {
        format!("Filing Channel: {filing_channel}")
    };

    let authority_level_label = match jurisdiction_level.as_str() {
        "union" => "Central Public Authority",
        "state" => "State Public Authority",
        "ut" => "Union Territory Public Authority",
        "unresolved" => "Unresolved Jurisdiction — verify authority level before filing",
        _ => "Public Authority",
    };

    let body_middle = vec![
        "To,".to_string(),
        format!("The {cpio_designation}"),
        format!("Jurisdiction: {jurisdiction} ({authority_level_label})"),
        portal_line,
        String::new(),
        format!("Subject: {subject}"),
        String::new(),
        "Sir/Madam,".to_string(),
        String::new(),
        format!(
            "Under Section 6(1) read with Section 2(f) and Section 4(1)(b) of the Right to Information Act, 2005, I respectfully request certified copies (electronic PDF or photocopy) of the following existing public records held by {authority} pertaining to {entity_name} for {fiscal_year} (Reference IDs: {ref_ids}; noted record figure approx. {exposure_str}):"
        ),
        String::new(),
        numbered_records,
        String::new(),
        "Where any sought record is already proactively published under Section 4(1)(b), kindly provide the exact official URL and document reference.".to_string(),
    ];

    let mut mandatory_footer = vec![format!(
        "Fee & Timeline Note: Prescribed fee: {fee_rules}. Kindly furnish the requested information within the statutory period of 30 days under Section 7(1), or transfer under Section 6(3) within 5 days if held by another public authority. Details of the First Appellate Authority under Section 19(1) may also be indicated in the reply."
    )];
    if let Some(ref warn) = central_warning {
        mandatory_footer.push(String::new());
        mandatory_footer.push(format!("Jurisdiction Notice: {warn}"));
    }
    mandatory_footer.extend([
        String::new(),
        "Human Filing Note: Draft for citizen review and manual submission only (never auto-filed)."
            .to_string(),
        "Applicant Name: [Citizen Name]".to_string(),
        "Address / Email: [Citizen Address / Email]".to_string(),
        "Date: [DD/MM/YYYY]".to_string(),
    ]);

    let scrubbed_middle: Vec<String> = body_middle.iter().map(|l| scrub_pii(l)).collect();
    let scrubbed_footer: Vec<String> = mandatory_footer.iter().map(|l| scrub_pii(l)).collect();
    let final_body = compose_bounded_rti_body(&scrubbed_middle, &scrubbed_footer, MAX_RTI_WORDS);

    let forbidden_body = scan_forbidden_terms(&final_body);
    if !forbidden_body.is_empty() {
        return Err(format!(
            "Generated RTI draft body_text contains disallowed accusatory term(s): {}",
            forbidden_body.join(", ")
        ));
    }

    let word_count = final_body.split_whitespace().count();
    Ok(RtiDraft {
        public_authority: authority,
        cpio_designation,
        jurisdiction,
        jurisdiction_level,
        state_name: resolved.state_name,
        rti_portal_url: portal_url,
        filing_channel,
        filing_mode: resolved.filing_mode,
        fee_rules,
        central_portal_warning: central_warning,
        human_filing_required: true,
        statutory_sections: vec![
            "Section 6(1)".to_string(),
            "Section 2(f)".to_string(),
            "Section 4(1)(b)".to_string(),
            "Section 7(1)".to_string(),
            "Section 7(5)".to_string(),
        ],
        subject,
        body_text: final_body,
        word_count,
        requested_records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ALL_28_STATES: &[&str] = &[
        "Andhra Pradesh", "Arunachal Pradesh", "Assam", "Bihar", "Chhattisgarh", "Goa",
        "Gujarat", "Haryana", "Himachal Pradesh", "Jharkhand", "Karnataka", "Kerala",
        "Madhya Pradesh", "Maharashtra", "Manipur", "Meghalaya", "Mizoram", "Nagaland",
        "Odisha", "Punjab", "Rajasthan", "Sikkim", "Tamil Nadu", "Telangana",
        "Tripura", "Uttar Pradesh", "Uttarakhand", "West Bengal",
    ];

    const ALL_8_UTS: &[&str] = &[
        "Andaman and Nicobar Islands",
        "Chandigarh",
        "Dadra and Nagar Haveli and Daman and Diu",
        "Delhi",
        "Jammu and Kashmir",
        "Ladakh",
        "Lakshadweep",
        "Puducherry",
    ];

    #[test]
    fn registry_covers_all_28_states_and_8_uts() {
        assert_eq!(STATE_RTI_REGISTRY.len(), 36);
        assert_eq!(STATE_RTI_REGISTRY.iter().filter(|s| !s.is_ut).count(), 28);
        assert_eq!(STATE_RTI_REGISTRY.iter().filter(|s| s.is_ut).count(), 8);

        for state in ALL_28_STATES {
            for jur in [format!("State:{state}"), (*state).to_string()] {
                let res = resolve_rti_jurisdiction(&json!({
                    "jurisdiction": jur,
                    "entity_name": format!("Department of {state}")
                }));
                assert_eq!(res.jurisdiction_level, "state", "state={state}");
                assert_eq!(res.jurisdiction, format!("State:{state}"));
                assert_ne!(res.portal_url, CENTRAL_RTI_PORTAL_URL);
                assert!(res.central_portal_warning.is_some());
            }
        }

        for ut in ALL_8_UTS {
            for jur in [format!("UT:{ut}"), (*ut).to_string()] {
                let res = resolve_rti_jurisdiction(&json!({
                    "jurisdiction": jur,
                    "entity_name": format!("Administration of {ut}")
                }));
                assert_eq!(res.jurisdiction_level, "ut", "ut={ut}");
                assert_eq!(res.jurisdiction, format!("UT:{ut}"));
                assert!(!res.jurisdiction.starts_with("State:"));
                assert!(!res.fee_rules.contains("State RTI Rules"));
                assert_ne!(res.portal_url, CENTRAL_RTI_PORTAL_URL);
            }
        }
    }

    #[test]
    fn central_psus_and_banks_stay_union_and_unknown_stays_unresolved() {
        for psu in [
            "Punjab National Bank",
            "State Bank of India",
            "Bank of Baroda",
            "Bank of Maharashtra",
            "Indian Bank",
            "Canara Bank",
            "Central Bank of India",
        ] {
            let res = resolve_rti_jurisdiction(&json!({
                "jurisdiction": "",
                "suggested_authority": psu,
                "entity_name": psu
            }));
            assert_eq!(res.jurisdiction_level, "union", "psu={psu}");
            assert_eq!(res.portal_url, CENTRAL_RTI_PORTAL_URL);
            assert!(res.central_portal_warning.is_none());
        }

        let unresolved = resolve_rti_jurisdiction(&json!({
            "jurisdiction": "Atlantis Province",
            "entity_name": "Harbour Board"
        }));
        assert_eq!(unresolved.jurisdiction_level, "unresolved");
        assert_eq!(unresolved.portal_url, "");
        assert!(unresolved.central_portal_warning.is_some());
    }

    #[test]
    fn format_inr_rounds_before_unit_boundary() {
        assert_eq!(format_inr(9_999_999.99), "INR 1.00 crore");
        assert_eq!(format_inr(9_999_500.0), "INR 1.00 crore");
        assert_eq!(format_inr(99_999.9), "INR 1.00 lakh");
        assert_eq!(format_inr(99_999.0), "INR 99,999");
        assert_eq!(format_inr(0.0), "recorded public outlay");
        assert_eq!(format_inr(f64::NAN), "recorded public outlay");
    }

    #[test]
    fn generate_rti_draft_enforces_neutrality_pii_word_limit_and_templates() {
        // Accusatory inputs rejected
        assert!(generate_rti_draft(
            &json!({"entity_name": "Corrupt Scam Agency", "jurisdiction": "Union of India"}),
            None
        )
        .is_err());
        assert!(generate_rti_draft(
            &json!({"suggested_authority": "Bribe Commission", "jurisdiction": "Union of India"}),
            None
        )
        .is_err());

        // Methodology-specific templates (P1, P5, UB1, OR1, P6..P10, W1, M1..M8)
        for (code, expected) in [
            ("P1", "Police Major Head"),
            ("P5", "UDISE+"),
            ("UB1", "Notes on Demands for Grants"),
            ("OR1", "CAG Audit Report"),
            ("P6", "Committee on Government Assurances"),
            ("P7", "Proprietary Article Certificate"),
            ("P8", "Gazette notification"),
            ("P9", "Public Examinations"),
            ("P10", "Prison Manual"),
            ("W1", "Guidelines for Indian Government Websites"),
        ] {
            let draft = generate_rti_draft(
                &json!({
                    "methodology_code": code,
                    "entity_name": "Sample Department 9876543210",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2024-25",
                    "monetary_exposure_inr": 9_999_999.99,
                    "citations": "malformed-not-array"
                }),
                None,
            )
            .expect("valid draft");
            assert!(draft.body_text.contains(expected), "code={code}");
            assert!(draft.body_text.contains("INR 1.00 crore"), "code={code}");
            assert!(!draft.body_text.contains("9876543210"));
            assert!(draft.body_text.contains("Human Filing Note:"));
            assert!(draft.human_filing_required);
            assert!(draft.word_count <= MAX_RTI_WORDS);
            assert!(scan_forbidden_terms(&draft.body_text).is_empty());
        }
    }
}
