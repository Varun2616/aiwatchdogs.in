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

use crate::constants::EDITORIAL_HOLD_STATUSES;
use crate::safety::{scan_forbidden_terms, scrub_pii, truncate_preserving_redaction_tokens};

pub const RTI_PORTAL_URL: &str = "https://rtionline.gov.in";
pub const CENTRAL_RTI_PORTAL_URL: &str = RTI_PORTAL_URL;
pub const MAX_RTI_WORDS: usize = 500;

const CENTRAL_PORTAL_WARNING: &str =
    "Do NOT file state-authority RTI applications on the Central portal (rtionline.gov.in); applications pertaining to State public authorities are returned without refund.";

const UT_PORTAL_WARNING: &str =
    "Do NOT file Union Territory Administration RTI applications on the Central Ministries portal (rtionline.gov.in) unless the subject belongs to a Central Ministry (e.g. Delhi Police / DDA); file through the concerned UT portal or UT Public Information Officer (PIO).";

/// Marker prepended to RTI draft text whenever the draft or parent finding is on editorial hold.
pub const EDITORIAL_HOLD_BANNER_TAG: &str = "[EDITORIAL HOLD — DO NOT FILE]";

/// Default editorial hold warning embedded when a held RTI draft has no custom notice text.
pub const DEFAULT_EDITORIAL_HOLD_NOTICE: &str = "This RTI draft is under editorial review and may contain outdated or unverified figures. Do not copy, download, or submit this application until the editorial hold is lifted.";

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
        portal_url: "",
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
    // Major Union constitutional, judicial, statutory, regulatory, and research bodies
    "supreme court of india",
    "supreme court",
    "central board of secondary education",
    "cbse",
    "national human rights commission",
    "nhrc",
    "university grants commission",
    "ugc",
    "all india council for technical education",
    "aicte",
    "all india institute of medical sciences",
    "aiims",
    "central bureau of investigation",
    "cbi",
    "enforcement directorate",
    "directorate of enforcement",
    "central vigilance commission",
    "cvc",
    "niti aayog",
    "unique identification authority",
    "uidai",
    "employees' provident fund",
    "employees provident fund",
    "epfo",
    "telecom regulatory authority of india",
    "trai",
    "indian council of medical research",
    "icmr",
    "indian space research organisation",
    "indian space research organization",
    "isro",
    "defence research and development organisation",
    "defence research and development organization",
    "drdo",
    "central board of direct taxes",
    "cbdt",
    "central board of indirect taxes",
    "cbic",
    "central information commission",
    "competition commission of india",
    "insolvency and bankruptcy board",
    "ibbi",
    "insurance regulatory and development authority",
    "irdai",
    "pension fund regulatory and development authority",
    "pfrda",
    "central pollution control board",
    "cpcb",
    "national green tribunal",
    "ngt",
    "national commission for women",
    "national commission for scheduled castes",
    "national commission for scheduled tribes",
    "national commission for protection of child rights",
    "national highways and infrastructure development",
    "nhidcl",
    "indian railways",
    "railway board",
    "national medical commission",
    "indian institute of technology",
    "indian institute of management",
    "national institute of technology",
    "central university of ",
    "bureau of indian standards",
    "food safety and standards authority",
    "fssai",
    "national investigation agency",
    "central electricity authority",
    "central water commission",
    // Unambiguous Central institute, PSU, regulator, and commission acronyms
    // Note: bare "nit" is intentionally excluded because Indian state PWD/municipal tenders use
    // "NIT" for "Notice Inviting Tender"; National Institute of Technology campuses are matched
    // via `is_nit_institute_text`.
    "iit",
    "iim",
    "bhel",
    "nhai",
    "ongc",
    "ntpc",
    "rbi",
    "sebi",
    "upsc",
    "nta",
];

const EXPLICIT_UNION_JURISDICTION_VALUES: &[&str] =
    &["union", "union of india", "central", "government of india"];

const BROAD_INDIA_JURISDICTION_VALUES: &[&str] = &["all-india", "all india", "india", "national"];

/// Cues indicating a local, municipal, district, or state-level public authority that must NOT
/// default to the Central Ministries portal (`rtionline.gov.in`) when jurisdiction is missing or broad.
const LOCAL_OR_STATE_AUTHORITY_CUES: &[&str] = &[
    "municipal corporation",
    "municipality",
    "nagar nigam",
    "nagar palika",
    "nagar parishad",
    "gram panchayat",
    "zilla parishad",
    "zila parishad",
    "panchayat samiti",
    "panchayat",
    "block development",
    "district collector",
    "district magistrate",
    "collectorate",
    "tehsildar",
    "taluka",
    "district court",
    "sessions court",
    "high court",
    "urban local body",
    "water supply and sewerage board",
    "jal board",
    "metropolitan development authority",
    "state electricity",
    "state transport",
    "state public service commission",
    "state information commission",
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
    RE.get_or_init(|| Regex::new(r"[\p{Cc}\p{Cf}]+").expect("valid ctrl_chars_re"))
}

fn trailing_new_delhi_hq_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:,\s*new\s+delhi(?:\s*[-–]?\s*\d{6})?|\(\s*new\s+delhi(?:\s*[-–]?\s*\d{6})?\s*\))\s*\z",
        )
        .expect("valid trailing_new_delhi_hq_re")
    })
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
    let mut cur = trimmed.to_string();
    for _ in 0..16 {
        let scrubbed = scrub_pii(&cur);
        let rescanned = ws_re().replace_all(&scrubbed, " ");
        let next = truncate_preserving_redaction_tokens(rescanned.trim(), max_len)
            .trim_end()
            .to_string();
        if next == cur {
            break;
        }
        cur = next;
    }
    if cur.is_empty() || crate::safety::contains_pii(&cur) {
        default.to_string()
    } else {
        cur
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
    if !amount.is_finite() || amount < 0.5 {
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

enum RegionScan {
    Single(MatchedRegion),
    Ambiguous,
}

fn strip_new_delhi_hq_suffix(lower: &str) -> String {
    if lower.contains("nct of delhi")
        || lower.contains("gnctd")
        || lower.contains("government of delhi")
        || lower.contains("govt. of delhi")
        || lower.contains("govt of delhi")
        || lower.contains("delhi government")
    {
        return lower.to_string();
    }
    let stripped = trailing_new_delhi_hq_re().replace(lower, "");
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        lower.to_string()
    } else {
        trimmed.to_string()
    }
}

fn scan_region(text: &str) -> Option<RegionScan> {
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
            return Some(RegionScan::Single(MatchedRegion::Known(info)));
        }
    }
    let effective = strip_new_delhi_hq_suffix(&lower);
    let mut first_idx: Option<usize> = None;
    for (alias, idx) in sorted_aliases() {
        if contains_letter_bounded(&effective, alias) {
            match first_idx {
                None => first_idx = Some(*idx),
                Some(prev) if prev != *idx => return Some(RegionScan::Ambiguous),
                Some(_) => {}
            }
        }
    }
    if let Some(idx) = first_idx {
        return Some(RegionScan::Single(MatchedRegion::Known(
            &STATE_RTI_REGISTRY[idx],
        )));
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
                    return Some(RegionScan::Single(MatchedRegion::Known(info)));
                }
                let mut t_first: Option<usize> = None;
                for (alias, idx) in sorted_aliases() {
                    if contains_letter_bounded(&target, alias) {
                        match t_first {
                            None => t_first = Some(*idx),
                            Some(prev) if prev != *idx => return Some(RegionScan::Ambiguous),
                            Some(_) => {}
                        }
                    }
                }
                if let Some(idx) = t_first {
                    return Some(RegionScan::Single(MatchedRegion::Known(
                        &STATE_RTI_REGISTRY[idx],
                    )));
                }
                return Some(RegionScan::Single(MatchedRegion::Unknown(target)));
            }
        }
    }
    None
}

fn match_region_single(text: &str) -> Option<MatchedRegion> {
    match scan_region(text) {
        Some(RegionScan::Single(r)) => Some(r),
        _ => None,
    }
}

fn nit_procurement_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:notice\s+inviting\s+tenders?|\b(?:e|re)[\s-]?nits?\b|\bnits?[\s/.-]*(?:cell|division|branch|section|wing|unit|circle|sub[\s-]?division|no\.?|number|ref\.?|reference|date|dated|id|tender|tenders|bid|bids|procurement|notice|work|works)\b|\b(?:pwd|public\s+works|municipal|panchayat|zilla|zila|state\s+govt|state\s+government|tenders?)\b)",
        )
        .expect("valid nit_procurement_re")
    })
}

fn nit_campus_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\bnit[\s,./-]+(?:agartala|allahabad|andhra\s+pradesh|arunachal\s+pradesh|bhopal|calicut|delhi|durgapur|goa|hamirpur|jaipur|jalandhar|jamshedpur|karnataka|kurukshetra|manipur|meghalaya|mizoram|nagaland|nagpur|patna|puducherry|raipur|rourkela|sikkim|silchar|srinagar|surat|surathkal|tiruchirappalli|trichy|uttarakhand|warangal|campus|hostel|institute|engineering|technology|registrar|director|dean)\b|\b(?:registrar|director|dean|hostel|campus|institute|engineering|technology)\b.*\bnit\b)",
        )
        .expect("valid nit_campus_re")
    })
}

fn is_nit_institute_text(lower: &str) -> bool {
    if !contains_letter_bounded(lower, "nit") {
        return false;
    }
    if nit_procurement_re().is_match(lower) {
        return false;
    }
    nit_campus_re().is_match(lower)
}

fn is_central_authority_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    CENTRAL_AUTHORITY_CUES.iter().any(|&cue| {
        if cue.ends_with(' ') {
            lower.contains(cue)
        } else {
            contains_letter_bounded(&lower, cue)
        }
    }) || is_nit_institute_text(&lower)
}

fn is_local_or_state_authority_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    LOCAL_OR_STATE_AUTHORITY_CUES
        .iter()
        .any(|cue| lower.contains(cue))
}

/// Return `true` when a serialized finding indicates an active editorial hold, retraction,
/// dispute, or quarantine where its RTI draft must not be filed without review.
pub fn is_finding_under_editorial_hold(finding: &Value) -> bool {
    if finding
        .get("editorial_hold")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || finding
            .get("quarantined")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return true;
    }
    let status_low = val_str(finding, "status")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let ed_low = val_str(finding, "editorial_status")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    EDITORIAL_HOLD_STATUSES.contains(&status_low.as_str())
        || matches!(
            ed_low.as_str(),
            "editorial_hold" | "under_review" | "editorial_review" | "retracted" | "quarantined"
        )
}

/// Idempotently prepend a prominent editorial-hold notice banner to an RTI draft body so
/// copied, downloaded, or API-returned text can never omit the hold warning.
pub fn apply_editorial_hold_notice(body_text: &str, editorial_notice: Option<&str>) -> String {
    let trimmed_body = body_text.trim();
    if trimmed_body.starts_with(EDITORIAL_HOLD_BANNER_TAG) {
        return trimmed_body.to_string();
    }
    let cleaned_notice = editorial_notice
        .map(|n| clean_single_line(Some(n), 320, ""))
        .filter(|n| !n.is_empty() && scan_forbidden_terms(n).is_empty())
        .unwrap_or_else(|| DEFAULT_EDITORIAL_HOLD_NOTICE.to_string());
    let header = format!(
        "{EDITORIAL_HOLD_BANNER_TAG}\nNotice: {cleaned_notice}\n================================================================"
    );
    if trimmed_body.is_empty() {
        header
    } else {
        format!("{header}\n\n{trimmed_body}")
    }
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
    let mut override_blocks_central = false;

    // 1. Explicit authority override takes highest priority when clearly central, state, UT, or local.
    if !authority_text.is_empty() {
        if is_central_authority_text(authority_text) {
            explicit_central = true;
        } else {
            match scan_region(authority_text) {
                Some(RegionScan::Single(r)) => {
                    region = Some(r);
                }
                Some(RegionScan::Ambiguous) => {
                    override_blocks_central = true;
                }
                None => {
                    if is_local_or_state_authority_text(authority_text) {
                        override_blocks_central = true;
                    }
                }
            }
        }
    }

    // 2. Check finding jurisdiction and authority/entity cues if not resolved by override.
    if !explicit_central && region.is_none() {
        let jur_lower = raw_jurisdiction.to_ascii_lowercase();
        let suggested_is_state_or_local = !suggested_text.is_empty()
            && (scan_region(suggested_text).is_some()
                || is_local_or_state_authority_text(suggested_text));
        let explicit_central_authority = !override_blocks_central
            && ((!suggested_text.is_empty() && is_central_authority_text(suggested_text))
                || (!suggested_is_state_or_local && is_central_authority_text(entity_text)));
        if !override_blocks_central
            && (EXPLICIT_UNION_JURISDICTION_VALUES.contains(&jur_lower.as_str())
                || jur_lower.starts_with("union of india (")
                || explicit_central_authority)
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
            region = match scan_region(raw_region) {
                Some(RegionScan::Single(r)) => Some(r),
                Some(RegionScan::Ambiguous) => None,
                None => (!raw_region.is_empty())
                    .then(|| MatchedRegion::Unknown(raw_region.to_ascii_lowercase())),
            };
        } else {
            let jur_scan = scan_region(raw_jurisdiction);
            let jur_ambiguous = matches!(jur_scan, Some(RegionScan::Ambiguous));
            let allow_central = !override_blocks_central && !suggested_is_state_or_local;
            // Check explicit Central authority cues BEFORE state/UT aliases so Central PSUs
            // and banks naming a state/city (Punjab National Bank, Bank of Maharashtra, etc.)
            // never misroute to a State portal.
            let combined_auth = format!("{authority_text} {suggested_text} {entity_text}");
            if allow_central && is_central_authority_text(combined_auth.trim()) {
                explicit_central = true;
            } else if !jur_ambiguous {
                let jur_single = match jur_scan {
                    Some(RegionScan::Single(r)) => Some(r),
                    _ => None,
                };
                if override_blocks_central {
                    region = jur_single;
                } else {
                    region = jur_single
                        .or_else(|| match_region_single(suggested_text))
                        .or_else(|| match_region_single(entity_text));
                }
                if allow_central
                    && region.is_none()
                    && BROAD_INDIA_JURISDICTION_VALUES.contains(&jur_lower.as_str())
                    && !is_local_or_state_authority_text(combined_auth.trim())
                {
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
        _ => return Vec::new(),
    };
    slice.iter().map(|s| (*s).to_string()).collect()
}

fn contains_any_cue(haystack: &str, cues: &[&str]) -> bool {
    cues.iter().any(|c| contains_letter_bounded(haystack, c))
}

const JUDICIAL_RECORDS: &[&str] = &[
    "Certified copies of the latest sanctioned strength, working strength, and vacancy statements (court-wise / cadre-wise) for the referenced judicial posts and reporting period.",
    "Certified copies of pending recruitment, appointment recommendation status abstracts, and court infrastructure / eCourts fund-utilization progress statements held on record (excluding personal data exempt under Section 8(1)(j)).",
    "Certified copies of proactive disclosures published under Section 4(1)(b) of the RTI Act, 2005 regarding judicial vacancies, case pendency, and court infrastructure timelines.",
];

const HIGHER_ED_RECORDS: &[&str] = &[
    "Certified copies of sanctioned versus filled faculty and teaching staff strength statements (department-wise and category-wise) along with recruitment advertisement status for the referenced institution(s).",
    "Certified copies of scholarship or fellowship fund-release statements, pending disbursement counts, and recorded administrative reasons for delays for the referenced academic year.",
    "Certified copies of statutory proactive disclosures published under Section 4(1)(b) of the RTI Act, 2005 for the referenced educational institution or scholarship scheme.",
];

const HEALTH_RECORDS: &[&str] = &[
    "Certified copies of sanctioned versus in-position staffing statements for doctors, specialists, and paramedical personnel at the referenced public health facilities or districts.",
    "Certified copies of National Health Mission (NHM) / health programme fund releases, expenditure statements, and unspent balance reconciliations for the referenced fiscal year.",
    "Certified copies of proactive disclosures under Section 4(1)(b) of the RTI Act, 2005 regarding public health staffing and recruitment drives.",
];

const RTI_COMMISSION_RECORDS: &[&str] = &[
    "Certified copies of annual RTI statistical returns showing applications received, section-wise rejections, pending first and second appeals, and penalties imposed or recovered under Section 20 for the referenced period.",
    "Certified copies of Section 4(1)(b) proactive disclosure audit reports and compliance action-taken notes for the referenced public authority.",
    "Certified copies of published official URLs or archival documents corresponding to the referenced public disclosure records.",
];

const RAILWAY_RECORDS: &[&str] = &[
    "Certified copies of sanctioned versus working strength and vacancy statements for safety-category posts across the referenced Railway zone(s) or division(s).",
    "Certified copies of Rashtriya Rail Sanraksha Kosh (RRSK) / railway safety budget allocations, actual expenditure statements, and unspent balance notes for the referenced fiscal year.",
    "Certified copies of Commissioner of Railway Safety (CRS) / CAG safety audit Action Taken Notes (ATNs) and safety compliance circulars published under Section 4(1)(b) of the RTI Act, 2005.",
];

const INFRA_RECORDS: &[&str] = &[
    "Certified copies of the official project / blackspot inventory, baseline schedule, and latest physical milestone or rectification status report for the referenced corridor or stretch.",
    "Certified copies of safety audit inspection reports, independent engineer progress abstracts, and revised completion timeline approvals on record.",
    "Certified copies of proactive disclosures under Section 4(1)(b) of the RTI Act, 2005 showing sanctioned outlay, releases, and physical progress for the referenced infrastructure works.",
];

const POLLUTION_RECORDS: &[&str] = &[
    "Certified copies of environmental compensation / penalty demand registers showing amounts imposed, collected, and pending recovery pursuant to NGT, CPCB, or SPCB directions.",
    "Certified copies of compliance affidavits, inspection monitoring reports, and enforcement action-taken status filed for the referenced pollution orders.",
    "Certified copies of proactive disclosures under Section 4(1)(b) of the RTI Act, 2005 regarding environmental penalty recovery and remediation fund utilization.",
];

const WRITEOFF_RECORDS: &[&str] = &[
    "Certified copies of aggregate (institution-level, non-personal) statements of loan write-offs, recoveries against written-off accounts, and IBC resolution realization percentages for the referenced reporting period (excluding third-party borrower data exempt under Section 8(1)(d)/(j)).",
    "Certified copies of published RBI / IBBI statistical abstracts or parliamentary reply backup tables underlying the referenced aggregate figures.",
    "Certified copies of proactive disclosures under Section 4(1)(b) of the RTI Act, 2005 regarding aggregate recovery performance.",
];

const SEWER_RECORDS: &[&str] = &[
    "Certified copies of official district/state survey counts of manual scavengers and recorded hazardous sewer/septic-tank cleaning fatalities for the referenced period.",
    "Certified copies of statutory compensation disbursement status statements and rehabilitation/mechanization scheme expenditure records pursuant to the 2013 Act and Supreme Court directions (with personal PII redacted under Section 8(1)(j)).",
    "Certified copies of proactive disclosures under Section 4(1)(b) of the RTI Act, 2005 regarding monitoring committee meetings and compliance reports.",
];

const SCHEME_CESS_RECORDS: &[&str] = &[
    "Certified copies of statutory cess, grant, or scheme-wise receipts, transfers, actual beneficiary/project expenditure, and closing unspent balance statements for the referenced period.",
    "Certified copies of physical progress dashboards, project completion status sheets, and official review meeting minutes explaining delays or under-utilization.",
    "Certified copies of proactive disclosures published under Section 4(1)(b) of the RTI Act, 2005 for the referenced public welfare or urban scheme.",
];

const CAG_AUDIT_RECORDS: &[&str] = &[
    "Certified copy of the latest Action Taken Note (ATN) submitted to the Audit Office / APMS addressing the referenced CAG Audit Report paragraph.",
    "Certified copies of recovery status statements, reconciliation abstracts, or PAC Action Taken Replies (ATRs) held on file for the referenced audit observation.",
    "Certified copies of proactive disclosures under Section 4(1)(b) of the RTI Act, 2005 relating to settlement of the referenced audit paragraph.",
];

const PROCUREMENT_RECORDS: &[&str] = &[
    "Certified copies of the tender notice, bid comparative statement, and competent authority sanction or award order for the referenced procurement record.",
    "Certified copies of Evaluation Committee minutes, audit observations (if any), and payment/reconciliation abstracts on record.",
    "Certified copies of proactive procurement disclosures published under Section 4(1)(b) of the RTI Act, 2005.",
];

fn records_for_known_slug(slug: &str) -> Option<&'static [&'static str]> {
    if slug.is_empty() {
        return None;
    }
    if slug.contains("bench") {
        Some(JUDICIAL_RECORDS)
    } else if slug.contains("lecture-hall") {
        Some(HIGHER_ED_RECORDS)
    } else if slug.contains("doctor") {
        Some(HEALTH_RECORDS)
    } else if slug.contains("right-to-wait") {
        Some(RTI_COMMISSION_RECORDS)
    } else if slug.contains("off-the-tracks") {
        Some(RAILWAY_RECORDS)
    } else if slug.contains("highway") || slug.contains("black-spot") || slug.contains("metro") {
        Some(INFRA_RECORDS)
    } else if slug.contains("fined-on-paper") {
        Some(POLLUTION_RECORDS)
    } else if slug.contains("written-off") {
        Some(WRITEOFF_RECORDS)
    } else if slug.contains("sewer-death") {
        Some(SEWER_RECORDS)
    } else if slug.contains("cess-without-benefit") || slug.contains("smart-on-paper") {
        Some(SCHEME_CESS_RECORDS)
    } else if slug.contains("flagged-and-forgotten") {
        Some(CAG_AUDIT_RECORDS)
    } else if slug.contains("procurement") {
        Some(PROCUREMENT_RECORDS)
    } else {
        None
    }
}

fn requested_records_for_finding(method_code: &str, finding: &Value) -> Vec<String> {
    let direct = methodology_records(method_code);
    if !direct.is_empty() {
        return direct;
    }

    let slug = val_str(finding, "mission_slug")
        .or_else(|| val_str(finding, "project_slug"))
        .unwrap_or("")
        .to_ascii_lowercase();
    if let Some(slug_slice) = records_for_known_slug(&slug) {
        return slug_slice.iter().map(|s| (*s).to_string()).collect();
    }

    let pillar = val_str(finding, "pillar")
        .unwrap_or("")
        .to_ascii_lowercase();
    let title = val_str(finding, "title").unwrap_or("").to_ascii_lowercase();
    let summary = val_str(finding, "summary")
        .unwrap_or("")
        .to_ascii_lowercase();
    let entity = val_str(finding, "entity_name")
        .unwrap_or("")
        .to_ascii_lowercase();
    let authority = val_str(finding, "suggested_authority")
        .unwrap_or("")
        .to_ascii_lowercase();
    let rule = val_str(finding, "rule_triggered")
        .unwrap_or("")
        .to_ascii_lowercase();
    let combined = format!("{slug} {pillar} {title} {summary} {entity} {authority} {rule}");

    let slice: &[&str] = if pillar == "justice" {
        JUDICIAL_RECORDS
    } else if pillar == "procurement" {
        PROCUREMENT_RECORDS
    } else if contains_any_cue(
        &combined,
        &[
            "ngt",
            "national green tribunal",
            "pollution",
            "environmental compensation",
            "cpcb",
            "spcb",
            "effluent",
            "effluents",
            "air quality",
        ],
    ) {
        POLLUTION_RECORDS
    } else if contains_any_cue(
        &combined,
        &[
            "judicial",
            "judiciary",
            "high court",
            "district court",
            "supreme court",
            "judge",
            "judges",
            "court infrastructure",
            "njdg",
            "ecourts",
            "collegium",
            "tribunal",
            "tribunals",
        ],
    ) {
        JUDICIAL_RECORDS
    } else if contains_any_cue(
        &combined,
        &[
            "faculty",
            "university",
            "universities",
            "scholarship",
            "scholarships",
            "fellowship",
            "fellowships",
            "iit",
            "iits",
            "national institute of technology",
            "national institutes of technology",
            "iim",
            "iims",
            "higher education",
            "academic",
        ],
    ) || is_nit_institute_text(&combined)
        || (contains_letter_bounded(&combined, "nits") && !nit_procurement_re().is_match(&combined))
    {
        HIGHER_ED_RECORDS
    } else if contains_any_cue(
        &combined,
        &[
            "doctor",
            "doctors",
            "specialist",
            "specialists",
            "nhm",
            "national health mission",
            "hospital",
            "hospitals",
            "primary health",
            "community health",
            "medical officer",
            "medical officers",
            "rural health statistics",
        ],
    ) {
        HEALTH_RECORDS
    } else if contains_any_cue(
        &combined,
        &[
            "rti rejection",
            "rti rejections",
            "information commission",
            "pending appeal",
            "pending appeals",
            "second appeal",
            "second appeals",
            "section 20",
            "section 4(1)(b)",
        ],
    ) {
        RTI_COMMISSION_RECORDS
    } else if contains_any_cue(
        &combined,
        &[
            "railway",
            "railways",
            "rrsk",
            "rashtriya rail sanraksha",
            "derailment",
            "derailments",
            "loco pilot",
            "loco pilots",
            "zonal railway",
            "zonal railways",
        ],
    ) {
        RAILWAY_RECORDS
    } else if pillar == "infra"
        || contains_any_cue(
            &combined,
            &[
                "highway",
                "highways",
                "blackspot",
                "blackspots",
                "black spot",
                "black spots",
                "road crash",
                "road crashes",
                "accident",
                "accidents",
                "metro rail",
                "corridor",
                "corridors",
                "expressway",
                "expressways",
            ],
        )
    {
        INFRA_RECORDS
    } else if contains_any_cue(
        &combined,
        &[
            "write-off",
            "write-offs",
            "written off",
            "ibc",
            "haircut",
            "haircuts",
            "insolvency",
            "npa",
            "npas",
            "scheduled commercial bank",
            "scheduled commercial banks",
        ],
    ) {
        WRITEOFF_RECORDS
    } else if contains_any_cue(
        &combined,
        &[
            "sewer",
            "sewers",
            "manual scavenging",
            "septic tank",
            "septic tanks",
            "safai karamchari",
            "safai karamcharis",
            "namaste scheme",
        ],
    ) {
        SEWER_RECORDS
    } else if pillar == "scheme"
        || contains_any_cue(
            &combined,
            &[
                "bocw",
                "construction worker",
                "construction workers",
                "district mineral",
                "dmf",
                "smart city",
                "smart cities",
                "amrut",
                "cess",
                "cesses",
            ],
        )
    {
        SCHEME_CESS_RECORDS
    } else if pillar == "audit"
        && contains_any_cue(
            &combined,
            &[
                "cag",
                "audit para",
                "audit paras",
                "audit report",
                "audit reports",
                "atn",
                "atns",
            ],
        )
    {
        CAG_AUDIT_RECORDS
    } else if contains_any_cue(
        &combined,
        &[
            "tender",
            "tenders",
            "procurement",
            "bidder",
            "bidders",
            "award of contract",
        ],
    ) {
        PROCUREMENT_RECORDS
    } else if pillar == "budget"
        || contains_any_cue(
            &combined,
            &[
                "budget",
                "budgets",
                "subsidy",
                "subsidies",
                "appropriation",
                "appropriations",
                "expenditure",
            ],
        )
    {
        &[
            "Certified copies of the approved Budget Estimate (BE), Revised Estimate (RE), and Actual expenditure / disbursement statements for the referenced head or scheme.",
            "Certified copies of surrender orders, re-appropriation memos, or finance reconciliation notes explaining material variances or unspent balances.",
            "Certified copies of proactive fiscal disclosures published under Section 4(1)(b) of the RTI Act, 2005 for the referenced fiscal year.",
        ]
    } else if pillar == "disclosure" {
        &[
            "Certified copies of the official published source report, dataset, or circular referenced in this record along with its authoritative portal URL.",
            "Certified copies of any errata, corrigenda, or departmental status updates issued after publication of the referenced record.",
            "Certified copies of proactive disclosures maintained under Section 4(1)(b) of the RTI Act, 2005 for the referenced subject.",
        ]
    } else {
        &[
            "Certified copies of the official published source dataset, statistical statement, or underlying administrative record cited for the referenced finding.",
            "Certified copies of any official reconciliation note, corrigendum, status update, or departmental action-taken summary held on record for the referenced matter.",
            "Certified copies of proactive disclosures published under Section 4(1)(b) of the RTI Act, 2005 covering the referenced subject and reporting period.",
        ]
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
    let jurisdiction =
        clean_single_line(Some(&resolved.jurisdiction), 100, "Unresolved Jurisdiction");
    let jurisdiction_level = resolved.jurisdiction_level.clone();
    let pio_title = resolved.pio_title.clone();
    let portal_url = resolved.portal_url.clone();
    let filing_channel = clean_single_line(Some(&resolved.filing_channel), 240, "");
    let fee_rules = clean_single_line(Some(&resolved.fee_rules), 300, "");
    let central_warning = resolved.central_portal_warning.clone();

    let fiscal_year =
        clean_single_line(val_str(finding, "fiscal_year"), 48, "Relevant Fiscal Year");
    let entity_name = if cleaned_entity.is_empty() {
        authority.clone()
    } else {
        cleaned_entity
    };
    let method_code =
        clean_single_line(val_str(finding, "methodology_code"), 16, "").to_ascii_uppercase();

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
    let requested_records = requested_records_for_finding(&method_code, finding);
    let ref_ids = extract_reference_ids(finding);
    let exposure_str = format_inr(exposure_inr);
    let exposure_clause = if exposure_inr >= 0.5 {
        format!("; noted record figure approx. {exposure_str}")
    } else {
        String::new()
    };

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

    let mut body_middle: Vec<String> = Vec::new();
    if is_finding_under_editorial_hold(finding) {
        let notice = val_str(finding, "editorial_notice")
            .or_else(|| val_str(finding, "editorial_warning"))
            .map(|n| clean_single_line(Some(n), 240, ""))
            .filter(|n| !n.is_empty() && scan_forbidden_terms(n).is_empty())
            .unwrap_or_else(|| DEFAULT_EDITORIAL_HOLD_NOTICE.to_string());
        body_middle.push(EDITORIAL_HOLD_BANNER_TAG.to_string());
        body_middle.push(format!("Notice: {notice}"));
        body_middle.push(String::new());
    }
    body_middle.extend([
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
            "Under Section 6(1) read with Section 2(f) and Section 4(1)(b) of the Right to Information Act, 2005, I respectfully request certified copies (electronic PDF or photocopy) of the following existing public records held by {authority} pertaining to {entity_name} for {fiscal_year} (Reference IDs: {ref_ids}{exposure_clause}):"
        ),
        String::new(),
        numbered_records,
        String::new(),
        "Where any sought record is already proactively published under Section 4(1)(b), kindly provide the exact official URL and document reference.".to_string(),
    ]);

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
        "Andhra Pradesh",
        "Arunachal Pradesh",
        "Assam",
        "Bihar",
        "Chhattisgarh",
        "Goa",
        "Gujarat",
        "Haryana",
        "Himachal Pradesh",
        "Jharkhand",
        "Karnataka",
        "Kerala",
        "Madhya Pradesh",
        "Maharashtra",
        "Manipur",
        "Meghalaya",
        "Mizoram",
        "Nagaland",
        "Odisha",
        "Punjab",
        "Rajasthan",
        "Sikkim",
        "Tamil Nadu",
        "Telangana",
        "Tripura",
        "Uttar Pradesh",
        "Uttarakhand",
        "West Bengal",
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

    #[test]
    fn d69_missing_jurisdiction_local_matter_never_routes_to_union_portal() {
        for entity in [
            "Indore Municipal Corporation",
            "Gram Panchayat Rampur",
            "District Collectorate, Unlisted District",
            "Unlisted Town Urban Local Body",
        ] {
            let res = resolve_rti_jurisdiction(&json!({
                "jurisdiction": "",
                "entity_name": entity,
            }));
            assert_eq!(res.jurisdiction_level, "unresolved", "entity={entity}");
            assert_eq!(
                res.portal_url, "",
                "must not route to rtionline.gov.in: {entity}"
            );
            assert_eq!(res.filing_mode, "verify_jurisdiction");
            assert!(res.central_portal_warning.is_some());

            let draft = generate_rti_draft(
                &json!({
                    "entity_name": entity,
                    "methodology_code": "S1",
                    "fiscal_year": "FY2025-26",
                }),
                None,
            )
            .expect("draft");
            assert_eq!(draft.jurisdiction_level, "unresolved");
            assert_eq!(draft.rti_portal_url, "");
            assert!(!draft
                .body_text
                .contains("Online Filing Portal: https://rtionline.gov.in"));
            assert!(draft.central_portal_warning.is_some());
        }

        // Broad "India" / "All India" with a local municipal or state entity must NOT misroute to Union
        for jur in ["All India", "India", "National"] {
            let broad_local = resolve_rti_jurisdiction(&json!({
                "jurisdiction": jur,
                "entity_name": "Surat Municipal Corporation",
            }));
            assert_eq!(broad_local.jurisdiction_level, "unresolved", "jur={jur}");
            assert_eq!(broad_local.portal_url, "", "jur={jur}");
            assert!(broad_local.central_portal_warning.is_some());
        }

        // Broad "India" with a state entity resolves to that state's portal, not Union
        let broad_state = resolve_rti_jurisdiction(&json!({
            "jurisdiction": "India",
            "entity_name": "Tamil Nadu Public Works Department",
        }));
        assert_eq!(broad_state.jurisdiction_level, "state");
        assert_eq!(broad_state.jurisdiction, "State:Tamil Nadu");

        // Broad "India" with a central or generic non-local entity still resolves to Union
        let broad_central = resolve_rti_jurisdiction(&json!({
            "jurisdiction": "India",
            "entity_name": "Ministry of Finance",
        }));
        assert_eq!(broad_central.jurisdiction_level, "union");
        assert_eq!(broad_central.portal_url, CENTRAL_RTI_PORTAL_URL);

        let broad_generic = resolve_rti_jurisdiction(&json!({
            "jurisdiction": "India",
            "entity_name": "Central Statistical Office",
        }));
        assert_eq!(broad_generic.jurisdiction_level, "union");
        assert_eq!(broad_generic.portal_url, CENTRAL_RTI_PORTAL_URL);

        // Explicit Central ministry with empty jurisdiction STILL routes to Union
        let central = resolve_rti_jurisdiction(&json!({
            "jurisdiction": "",
            "entity_name": "Ministry of Finance",
        }));
        assert_eq!(central.jurisdiction_level, "union");
        assert_eq!(central.portal_url, CENTRAL_RTI_PORTAL_URL);
    }

    #[test]
    fn d70_s1_r1_x1_and_empty_methodology_match_domain_records() {
        // Judicial vacancy S1 finding (empty-benches) must request vacancy/court records, NOT procurement minutes
        let judicial = generate_rti_draft(
            &json!({
                "mission_slug": "empty-benches",
                "pillar": "justice",
                "methodology_code": "S1",
                "title": "Judicial Vacancies in District Judiciary",
                "entity_name": "Department of Justice, Ministry of Law and Justice",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2025-26",
                "monetary_exposure_inr": 0.0
            }),
            None,
        )
        .expect("judicial draft");
        assert!(
            judicial
                .body_text
                .contains("sanctioned strength, working strength, and vacancy statements"),
            "got:\n{}",
            judicial.body_text
        );
        assert!(!judicial
            .body_text
            .to_ascii_lowercase()
            .contains("evaluation committee minutes"));
        assert!(!judicial
            .body_text
            .to_ascii_lowercase()
            .contains("single-tender"));
        assert!(!judicial.body_text.contains("recorded public outlay"));
        assert!(judicial.word_count <= MAX_RTI_WORDS);
        assert!(scan_forbidden_terms(&judicial.body_text).is_empty());

        // Other active S1/R1/X1 domains
        for (slug, pillar, method, expected) in [
            (
                "empty-lecture-halls",
                "scheme",
                "S1",
                "faculty and teaching staff strength",
            ),
            (
                "no-doctor-on-duty",
                "scheme",
                "S1",
                "doctors, specialists, and paramedical",
            ),
            (
                "right-to-wait",
                "disclosure",
                "S1",
                "annual RTI statistical returns",
            ),
            (
                "off-the-tracks",
                "audit",
                "S1",
                "Rashtriya Rail Sanraksha Kosh",
            ),
            ("deadly-highways", "infra", "S1", "blackspot inventory"),
            (
                "fined-on-paper",
                "audit",
                "R1",
                "environmental compensation",
            ),
            (
                "written-off-never-recovered",
                "audit",
                "X1",
                "loan write-offs",
            ),
            (
                "sewer-deaths-vs-manual-scavenging-count",
                "scheme",
                "S1",
                "manual scavengers",
            ),
            (
                "cess-without-benefit",
                "budget",
                "S1",
                "statutory cess, grant, or scheme-wise",
            ),
            (
                "flagged-and-forgotten",
                "audit",
                "S1",
                "Action Taken Note (ATN)",
            ),
        ] {
            let draft = generate_rti_draft(
                &json!({
                    "mission_slug": slug,
                    "pillar": pillar,
                    "methodology_code": method,
                    "entity_name": "Ministry of Statistics",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2025-26",
                }),
                None,
            )
            .expect("domain draft");
            assert!(
                draft.body_text.contains(expected),
                "slug={slug} expected={expected:?} got:\n{}",
                draft.body_text
            );
            assert!(draft.word_count <= MAX_RTI_WORDS);
            assert!(scan_forbidden_terms(&draft.body_text).is_empty());
        }

        // Empty methodology_code must NOT default to M1 single-tender procurement minutes
        let empty_method = generate_rti_draft(
            &json!({
                "methodology_code": "",
                "entity_name": "Ministry of Culture",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2025-26",
            }),
            None,
        )
        .expect("empty method draft");
        assert!(!empty_method
            .body_text
            .to_ascii_lowercase()
            .contains("single-tender"));
        assert!(!empty_method
            .body_text
            .to_ascii_lowercase()
            .contains("evaluation committee minutes"));
        assert!(empty_method
            .body_text
            .contains("official published source dataset"));
    }

    #[test]
    fn d71_editorial_hold_notice_embedded_and_idempotent() {
        let held = generate_rti_draft(
            &json!({
                "methodology_code": "UB1",
                "status": "editorial_hold",
                "editorial_notice": "Figures under verification against revised Appropriation Accounts.",
                "entity_name": "Ministry of Finance",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2024-25",
            }),
            None,
        )
        .expect("held draft");
        assert!(held.body_text.starts_with(EDITORIAL_HOLD_BANNER_TAG));
        assert!(held.body_text.contains("Figures under verification"));
        assert!(held.word_count <= MAX_RTI_WORDS);

        let wrapped =
            apply_editorial_hold_notice("To,\nThe CPIO", Some("Do not file pending re-audit."));
        assert!(wrapped.starts_with(EDITORIAL_HOLD_BANNER_TAG));
        assert!(wrapped.contains("Do not file pending re-audit."));
        assert!(wrapped.contains("To,\nThe CPIO"));
        // Idempotent when applied twice
        assert_eq!(
            apply_editorial_hold_notice(&wrapped, Some("Other")),
            wrapped
        );
        // Uses default notice when empty
        let fallback = apply_editorial_hold_notice("To,\nThe CPIO", Some("   "));
        assert!(fallback.contains(DEFAULT_EDITORIAL_HOLD_NOTICE));
    }

    #[test]
    fn co10_co15_co22_rti_slug_precedence_central_bodies_and_subrupee_bidi() {
        // CO-10: mission_slug takes precedence over incidental cues like "Supreme Court",
        // and word-bounded cues never falsely trigger on "audit"/"necessary"/"committee".
        let sewer_with_sc = generate_rti_draft(
            &json!({
                "mission_slug": "sewer-deaths-vs-manual-scavenging-count",
                "methodology_code": "S1",
                "title": "Compensation compliance pursuant to Supreme Court directions",
                "entity_name": "Ministry of Social Justice and Empowerment",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2025-26",
            }),
            None,
        )
        .expect("sewer draft");
        assert!(
            sewer_with_sc.body_text.contains("manual scavengers"),
            "CO-10 misclassified sewer-deaths as judicial:\n{}",
            sewer_with_sc.body_text
        );
        assert!(!sewer_with_sc.body_text.contains("judicial vacancies"));

        let no_substr_fp = generate_rti_draft(
            &json!({
                "methodology_code": "S1",
                "title": "Committee audit confirms necessary process checks completed",
                "entity_name": "Department of Administrative Reforms",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2025-26",
            }),
            None,
        )
        .expect("generic S1 draft");
        assert!(
            !no_substr_fp
                .body_text
                .contains("faculty and teaching staff"),
            "CO-10 false matched 'audit'/'committee' on iit/nit"
        );
        assert!(
            !no_substr_fp.body_text.contains("statutory cess"),
            "CO-10 false matched 'necessary'/'process' on cess"
        );

        // CO-15: major Union statutory/judicial bodies, New Delhi HQ suffix, and State: override
        for auth in [
            "Supreme Court of India",
            "Central Board of Secondary Education (CBSE), New Delhi",
            "National Human Rights Commission, New Delhi",
            "University Grants Commission (UGC)",
            "All India Institute of Medical Sciences, New Delhi",
            "Central Vigilance Commission, New Delhi",
            "Unique Identification Authority of India (UIDAI)",
            "Employees' Provident Fund Organisation (EPFO)",
        ] {
            let res = resolve_rti_jurisdiction(&json!({
                "jurisdiction": "",
                "suggested_authority": auth,
                "entity_name": auth,
            }));
            assert_eq!(res.jurisdiction_level, "union", "CO-15 auth={auth}");
            assert_eq!(res.portal_url, CENTRAL_RTI_PORTAL_URL, "CO-15 auth={auth}");
        }

        // Trailing ", New Delhi" HQ address must NOT misroute an unlisted body to GNCTD UT portal
        let hq = resolve_rti_jurisdiction(&json!({
            "jurisdiction": "",
            "entity_name": "National Statistical Office, New Delhi",
        }));
        assert_ne!(
            hq.jurisdiction_level, "ut",
            "CO-15 New Delhi HQ misrouted to UT"
        );

        // Explicit Union Ministry in suggested_authority beats geographic State: tag
        let union_in_state = resolve_rti_jurisdiction(&json!({
            "jurisdiction": "State:Maharashtra",
            "suggested_authority": "Ministry of Railways, Government of India",
            "entity_name": "Central Railway Zone",
        }));
        assert_eq!(union_in_state.jurisdiction_level, "union");
        assert_eq!(union_in_state.portal_url, CENTRAL_RTI_PORTAL_URL);

        // CO-22: sub-rupee exposure never prints "INR 0", and Bidi/format chars are stripped
        assert_eq!(format_inr(0.4), "recorded public outlay");
        let sub_rupee = generate_rti_draft(
            &json!({
                "methodology_code": "UB1",
                "entity_name": "Ministry\u{202e} of \u{200b}Finance",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2024-25",
                "monetary_exposure_inr": 0.4,
            }),
            None,
        )
        .expect("sub-rupee draft");
        assert!(
            !sub_rupee.body_text.contains("INR 0"),
            "{}",
            sub_rupee.body_text
        );
        assert!(
            !sub_rupee
                .body_text
                .contains("approx. recorded public outlay"),
            "{}",
            sub_rupee.body_text
        );
        assert!(!sub_rupee.subject.contains('\u{202e}'));
        assert!(!sub_rupee.body_text.contains('\u{200b}'));
    }

    #[test]
    fn audit06_15_16_west_bengal_offline_jurisdiction_routing_and_hold_notice_neutrality() {
        // #6: West Bengal must report post_or_in_person (not online_portal) with guidance URL in filing_channel
        let wb = resolve_rti_jurisdiction(&json!({"jurisdiction": "State:West Bengal"}));
        assert_eq!(wb.jurisdiction_level, "state");
        assert_eq!(wb.filing_mode, "post_or_in_person");
        assert_eq!(wb.portal_url, "");
        assert!(wb.filing_channel.contains("https://wbic.gov.in"));
        let wb_draft = generate_rti_draft(
            &json!({
                "methodology_code": "P1",
                "jurisdiction": "State:West Bengal",
                "entity_name": "West Bengal Police",
                "fiscal_year": "FY2024-25"
            }),
            None,
        )
        .expect("wb draft");
        assert_eq!(wb_draft.filing_mode, "post_or_in_person");
        assert_eq!(wb_draft.rti_portal_url, "");
        assert!(wb_draft.filing_channel.contains("https://wbic.gov.in"));

        // #15.1: local/municipal authority_override must NOT route to Central portal via finding entity/India
        let municipal_override = resolve_rti_jurisdiction_with_authority(
            &json!({"jurisdiction": "India", "entity_name": "Ministry of Finance"}),
            Some("Surat Municipal Corporation"),
        );
        assert_eq!(municipal_override.jurisdiction_level, "unresolved");
        assert_eq!(municipal_override.portal_url, "");

        // #15.2: generic non-state suggested_authority must not suppress Central PSU entity_name
        let pnb = resolve_rti_jurisdiction(&json!({
            "jurisdiction": "State:Punjab",
            "suggested_authority": "Circle Office, Amritsar",
            "entity_name": "Punjab National Bank"
        }));
        assert_eq!(pnb.jurisdiction_level, "union");
        assert_eq!(pnb.portal_url, CENTRAL_RTI_PORTAL_URL);

        // #15.3: multi-state jurisdictions must resolve to "unresolved" rather than longest alias
        for multi in [
            "State:Punjab, Haryana",
            "State:Punjab & Haryana",
            "State:Punjab and Haryana",
        ] {
            let res = resolve_rti_jurisdiction(&json!({
                "jurisdiction": multi,
                "entity_name": "Regional Water Board"
            }));
            assert_eq!(
                res.jurisdiction_level, "unresolved",
                "multi-state {multi:?} misrouted to {:?}",
                res.jurisdiction
            );
            assert_eq!(res.portal_url, "");
        }

        // #15.4: unambiguous central acronyms (IIT, IIM, NIT, BHEL, NHAI, ONGC, NTPC, RBI, SEBI, UPSC, NTA)
        for entity in [
            "IIT Delhi",
            "IIM Bhopal",
            "NIT Delhi",
            "BHEL Bhopal",
            "NHAI Project Implementation Unit, Bhopal",
            "ONGC Assam Asset",
            "NTPC Vindhyachal, Madhya Pradesh",
            "RBI Regional Office, Bhopal",
            "SEBI Western Regional Office, Gujarat",
            "UPSC New Delhi",
            "NTA Examination Cell, Delhi",
        ] {
            let res = resolve_rti_jurisdiction(&json!({
                "jurisdiction": "",
                "entity_name": entity
            }));
            assert_eq!(res.jurisdiction_level, "union", "entity={entity}");
            assert_eq!(res.portal_url, CENTRAL_RTI_PORTAL_URL, "entity={entity}");
        }

        // #16: apply_editorial_hold_notice rejects accusatory/forbidden terms in editorial_notice
        let held =
            apply_editorial_hold_notice("To,\nThe CPIO", Some("Held due to fraud allegations"));
        assert!(held.starts_with(EDITORIAL_HOLD_BANNER_TAG));
        assert!(held.contains(DEFAULT_EDITORIAL_HOLD_NOTICE));
        assert!(!held.to_ascii_lowercase().contains("fraud"));
        assert!(scan_forbidden_terms(&held).is_empty());
    }

    #[test]
    fn stack01_vb_h29_nit_procurement_stays_state_while_nit_campus_stays_union() {
        let assam_nit = resolve_rti_jurisdiction(&json!({
            "jurisdiction": "State:Assam",
            "suggested_authority": "Executive Engineer, NIT Cell, PWD Assam",
            "entity_name": "Assam Public Works Department"
        }));
        assert_eq!(assam_nit.jurisdiction_level, "state");
        assert_eq!(assam_nit.state_name.as_deref(), Some("Assam"));
        assert_ne!(assam_nit.portal_url, CENTRAL_RTI_PORTAL_URL);

        let goa_nit = resolve_rti_jurisdiction_with_authority(
            &json!({"jurisdiction": "State:Goa", "entity_name": "Goa PWD"}),
            Some("Goa PWD NIT Division"),
        );
        assert_eq!(goa_nit.jurisdiction_level, "state");
        assert_eq!(goa_nit.state_name.as_deref(), Some("Goa"));

        // Real National Institute of Technology campuses stay Union of India
        for campus in [
            "NIT Trichy",
            "NIT Surathkal",
            "NIT Warangal",
            "National Institute of Technology Calicut",
        ] {
            let res = resolve_rti_jurisdiction(&json!({
                "jurisdiction": "State:Tamil Nadu",
                "entity_name": campus
            }));
            assert_eq!(res.jurisdiction_level, "union", "campus={campus}");
            assert_eq!(res.portal_url, CENTRAL_RTI_PORTAL_URL, "campus={campus}");
        }

        // Canonical editorial_review hold status recognized
        assert!(is_finding_under_editorial_hold(
            &json!({"status": "editorial_review"})
        ));
    }

    #[test]
    fn wave2_vb2_awd_h15_rti_clean_single_line_post_truncation_pii_guard() {
        for payload in [
            "my-custom-agent-v1-build-refx-98765432101",
            "my-agent-prefix-padded-to-30x-ABCDE1234FX",
            "my-agent-prefix-padded-to-28x-2345678901249",
        ] {
            let cleaned = clean_single_line(Some(payload), 40, "fallback");
            assert!(
                !crate::safety::contains_pii(&cleaned),
                "VB2-AWD-H15 rti::clean_single_line leaked PII: {payload:?} -> {cleaned:?}"
            );
            assert!(cleaned.chars().count() <= 40, "exceeded 40: {cleaned:?}");
            assert_eq!(
                clean_single_line(Some(&cleaned), 40, "fallback"),
                cleaned,
                "clean_single_line not idempotent: {cleaned:?}"
            );
        }
    }

    #[test]
    fn core02_ngt_pollution_and_nit_procurement_record_routing() {
        // National Green Tribunal pollution findings must route to POLLUTION_RECORDS, not JUDICIAL_RECORDS
        let ngt_draft = generate_rti_draft(
            &json!({
                "methodology_code": "S1",
                "pillar": "audit",
                "title": "Unrecovered environmental compensation ordered by National Green Tribunal",
                "entity_name": "Central Pollution Control Board",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2025-26"
            }),
            None,
        )
        .expect("NGT pollution draft");
        assert!(
            ngt_draft
                .body_text
                .to_ascii_lowercase()
                .contains("environmental compensation"),
            "CORE-02 NGT finding misrouted: {}",
            ngt_draft.body_text
        );
        assert!(
            !ngt_draft.body_text.to_ascii_lowercase().contains("ecourts"),
            "CORE-02 NGT finding leaked judicial template: {}",
            ngt_draft.body_text
        );

        // Non-NGT tribunals still route to JUDICIAL_RECORDS
        let cat_draft = generate_rti_draft(
            &json!({
                "methodology_code": "S1",
                "pillar": "audit",
                "title": "Sanctioned post vacancies at Central Administrative Tribunal",
                "entity_name": "Central Administrative Tribunal",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2025-26"
            }),
            None,
        )
        .expect("CAT tribunal draft");
        assert!(
            cat_draft
                .body_text
                .to_ascii_lowercase()
                .contains("judicial posts"),
            "non-NGT tribunal should still route to judicial records: {}",
            cat_draft.body_text
        );

        // Notice Inviting Tender ("NIT" / "NITs") must route to PROCUREMENT_RECORDS, not HIGHER_ED_RECORDS
        let nit_proc_draft = generate_rti_draft(
            &json!({
                "methodology_code": "S1",
                "pillar": "procurement",
                "title": "Single-bid road tender NIT 2025/PWD/12",
                "entity_name": "Assam Public Works Department",
                "jurisdiction": "State:Assam",
                "fiscal_year": "FY2025-26"
            }),
            None,
        )
        .expect("NIT procurement draft");
        let nit_low = nit_proc_draft.body_text.to_ascii_lowercase();
        assert!(
            nit_low.contains("tender") || nit_low.contains("bid"),
            "CORE-02 NIT tender misrouted: {}",
            nit_proc_draft.body_text
        );
        assert!(
            !nit_low.contains("faculty") && !nit_low.contains("scholarship"),
            "CORE-02 NIT tender leaked higher-ed template: {}",
            nit_proc_draft.body_text
        );

        // Even without pillar == "procurement", plural "NITs" in a PWD tender context must not hit HIGHER_ED_RECORDS
        let nits_audit_draft = generate_rti_draft(
            &json!({
                "methodology_code": "S1",
                "pillar": "audit",
                "title": "Multiple NITs issued for state road tenders",
                "entity_name": "Assam Public Works Department",
                "jurisdiction": "State:Assam",
                "fiscal_year": "FY2025-26"
            }),
            None,
        )
        .expect("PWD NITs draft");
        assert!(
            !nits_audit_draft
                .body_text
                .to_ascii_lowercase()
                .contains("faculty"),
            "CORE-02 PWD NITs misrouted to higher-ed: {}",
            nits_audit_draft.body_text
        );

        // Plural "NITs" with plural "tenders" on a central agency (no PWD cue) must route to
        // procurement/infra records, NEVER HIGHER_ED_RECORDS (`CORE-02`).
        let nhai_nits_proc_draft = generate_rti_draft(
            &json!({
                "methodology_code": "S1",
                "pillar": "audit",
                "title": "Multiple NITs issued for NHAI road tenders",
                "entity_name": "NHAI",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2025-26"
            }),
            None,
        )
        .expect("NHAI NITs procurement draft");
        let nhai_proc_low = nhai_nits_proc_draft.body_text.to_ascii_lowercase();
        assert!(
            nhai_proc_low.contains("tender") || nhai_proc_low.contains("bid"),
            "CORE-02 NHAI NITs road tenders should route to procurement: {}",
            nhai_nits_proc_draft.body_text
        );
        assert!(
            !nhai_proc_low.contains("faculty") && !nhai_proc_low.contains("scholarship"),
            "CORE-02 NHAI NITs road tenders misrouted to higher-ed: {}",
            nhai_nits_proc_draft.body_text
        );

        let nhai_full_nits_draft = generate_rti_draft(
            &json!({
                "methodology_code": "S1",
                "pillar": "audit",
                "title": "Multiple NITs issued for NHAI road tenders",
                "entity_name": "National Highways Authority of India",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2025-26"
            }),
            None,
        )
        .expect("NHAI full name NITs draft");
        let nhai_full_low = nhai_full_nits_draft.body_text.to_ascii_lowercase();
        assert!(
            !nhai_full_low.contains("faculty") && !nhai_full_low.contains("scholarship"),
            "CORE-02 NHAI full name NITs road tenders misrouted to higher-ed: {}",
            nhai_full_nits_draft.body_text
        );

        // Real National Institute of Technology campuses still route to HIGHER_ED_RECORDS
        let nit_campus_draft = generate_rti_draft(
            &json!({
                "methodology_code": "S1",
                "pillar": "scheme",
                "title": "Teaching staff review at NIT Surathkal",
                "entity_name": "NIT Surathkal",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2025-26"
            }),
            None,
        )
        .expect("NIT campus draft");
        assert!(
            nit_campus_draft
                .body_text
                .to_ascii_lowercase()
                .contains("faculty and teaching staff strength"),
            "NIT campus should route to higher-ed records: {}",
            nit_campus_draft.body_text
        );
    }
}
