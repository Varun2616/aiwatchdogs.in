"""Lawful RTI Act, 2005 Section 6(1) & Section 2(f) draft generator (<= 500 words).

Resolves record-holder jurisdiction (Central vs State) so State-authority RTI drafts
never direct citizens to the Central portal (https://rtionline.gov.in), which returns
state-subject applications without refund. Preserves strict human-only filing.
"""

from __future__ import annotations

import math
import re
from typing import Any

from aiwatchdogs.core.models import AuditLeadCandidate
from aiwatchdogs.core.safety import scan_forbidden_terms, scrub_pii, truncate_preserving_redaction_tokens

RTI_PORTAL_URL = "https://rtionline.gov.in"
CENTRAL_RTI_PORTAL_URL = RTI_PORTAL_URL
MAX_RTI_WORDS = 500

_CENTRAL_PORTAL_WARNING = (
    "Do NOT file state-authority RTI applications on the Central portal (rtionline.gov.in); "
    "applications pertaining to State public authorities are returned without refund."
)

_UT_PORTAL_WARNING = (
    "Do NOT file Union Territory Administration RTI applications on the Central Ministries portal "
    "(rtionline.gov.in) unless the subject belongs to a Central Ministry (e.g. Delhi Police / DDA); "
    "file through the concerned UT portal or UT Public Information Officer (PIO)."
)

# Official State RTI portals, filing channels, and statutory fee rules (all 28 Indian States).
_STATE_RTI_REGISTRY: dict[str, dict[str, Any]] = {
    "andhra pradesh": {
        "state_name": "Andhra Pradesh",
        "portal_url": "https://rtionline.ap.gov.in",
        "filing_channel": "Andhra Pradesh State RTI Online Portal (https://rtionline.ap.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 (Rs. 5 at Mandal/Village level where prescribed) under the Andhra Pradesh RTI "
            "(Regulation of Fee and Cost) Rules, 2005 (payable via state portal, Court Fee Stamp, "
            "Treasury Challan, or IPO; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "arunachal pradesh": {
        "state_name": "Arunachal Pradesh",
        "portal_url": "",
        "filing_channel": "Physical / Speed Post filing to the concerned State Public Information Officer (SPIO), Government of Arunachal Pradesh",
        "fee_rules": (
            "Rs. 10 under the Arunachal Pradesh Right to Information Rules, 2005 (payable via "
            "Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "assam": {
        "state_name": "Assam",
        "portal_url": "https://rtionline.assam.gov.in",
        "filing_channel": "Assam State RTI Online Portal (https://rtionline.assam.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Assam Right to Information (Regulation of Fee and Cost) Rules, 2005 "
            "(payable online on rtionline.assam.gov.in or via Treasury Challan / Court Fee Stamp / IPO / DD; "
            "BPL applicants are exempt under Section 7(5) of the RTI Act, 2005)"
        ),
    },
    "bihar": {
        "state_name": "Bihar",
        "portal_url": "https://jaankari.bihar.gov.in",
        "filing_channel": "Bihar Jaankari RTI Portal (https://jaankari.bihar.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Bihar Right to Information Rules, 2005 (payable via Jaankari portal, "
            "non-judicial stamp, Treasury Challan, or IPO/DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "chhattisgarh": {
        "state_name": "Chhattisgarh",
        "portal_url": "https://rtionline.cg.gov.in",
        "filing_channel": "Chhattisgarh State RTI Online Portal (https://rtionline.cg.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Chhattisgarh Right to Information (Regulation of Fee and Cost) Rules, 2005 "
            "(payable online or via non-judicial stamp / Treasury Challan / IPO / DD; "
            "BPL applicants are exempt under Section 7(5))"
        ),
    },
    "goa": {
        "state_name": "Goa",
        "portal_url": "https://rtionline.goa.gov.in",
        "filing_channel": "Goa State RTI Online Portal (https://rtionline.goa.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Goa Right to Information (Regulation of Fee and Cost) Rules, 2006 "
            "(payable online or via Treasury Challan / Court Fee Stamp / IPO / DD; "
            "BPL applicants are exempt under Section 7(5))"
        ),
    },
    "gujarat": {
        "state_name": "Gujarat",
        "portal_url": "https://onlinerti.gujarat.gov.in",
        "filing_channel": "Gujarat Online RTI Portal (https://onlinerti.gujarat.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 20 under the Gujarat Right to Information Rules, 2010 (payable online or via "
            "non-judicial stamp / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "haryana": {
        "state_name": "Haryana",
        "portal_url": "https://rtionline.haryana.gov.in",
        "filing_channel": "Haryana RTI Online Portal (https://rtionline.haryana.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Haryana Right to Information Rules, 2009 (payable online or via "
            "IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "himachal pradesh": {
        "state_name": "Himachal Pradesh",
        "portal_url": "https://rtionline.hp.gov.in",
        "filing_channel": "Himachal Pradesh RTI Online Portal (https://rtionline.hp.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Himachal Pradesh Right to Information Rules, 2006 (payable online or via "
            "Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "jharkhand": {
        "state_name": "Jharkhand",
        "portal_url": "https://rtionline.jharkhand.gov.in",
        "filing_channel": "Jharkhand RTI Online Portal (https://rtionline.jharkhand.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Jharkhand Right to Information Rules, 2005 (payable online or via "
            "IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "karnataka": {
        "state_name": "Karnataka",
        "portal_url": "https://rtionline.karnataka.gov.in",
        "filing_channel": "Karnataka RTI Online Portal (https://rtionline.karnataka.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Karnataka Right to Information Rules, 2005 (payable online or via "
            "IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "kerala": {
        "state_name": "Kerala",
        "portal_url": "https://rtionline.kerala.gov.in",
        "filing_channel": "Kerala RTI Online Portal (https://rtionline.kerala.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Kerala Right to Information (Regulation of Fee and Cost) Rules, 2006 "
            "(payable online or via Court Fee Stamp / Treasury Challan / IPO; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "madhya pradesh": {
        "state_name": "Madhya Pradesh",
        "portal_url": "https://rtionline.mp.gov.in",
        "filing_channel": "Madhya Pradesh RTI Online Portal (https://rtionline.mp.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Madhya Pradesh RTI (Fees and Appeal) Rules, 2005 (payable online or via "
            "non-judicial stamp / Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "maharashtra": {
        "state_name": "Maharashtra",
        "portal_url": "https://rtionline.maharashtra.gov.in",
        "filing_channel": "Maharashtra RTI Online Portal (https://rtionline.maharashtra.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Maharashtra Right to Information Rules, 2005 (payable online or via "
            "Court Fee Stamp / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "manipur": {
        "state_name": "Manipur",
        "portal_url": "",
        "filing_channel": "Physical / Speed Post filing to the concerned State Public Information Officer (SPIO), Government of Manipur",
        "fee_rules": (
            "Rs. 10 under the Manipur Right to Information (Regulation of Fee and Cost) Rules, 2005 "
            "(payable via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "meghalaya": {
        "state_name": "Meghalaya",
        "portal_url": "",
        "filing_channel": "Physical / Speed Post filing to the concerned State Public Information Officer (SPIO), Government of Meghalaya",
        "fee_rules": (
            "Rs. 10 under the Meghalaya Right to Information Rules, 2005 (payable via Treasury Challan / "
            "IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "mizoram": {
        "state_name": "Mizoram",
        "portal_url": "https://rtionline.mizoram.gov.in",
        "filing_channel": "Mizoram State RTI Online Portal (https://rtionline.mizoram.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Mizoram Right to Information (Regulation of Fee and Cost) Rules, 2010 "
            "(payable online or via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "nagaland": {
        "state_name": "Nagaland",
        "portal_url": "",
        "filing_channel": "Physical / Speed Post filing to the concerned State Public Information Officer (SPIO), Government of Nagaland",
        "fee_rules": (
            "Rs. 10 under the Nagaland Right to Information (Regulation of Fee and Cost) Rules, 2005 "
            "(payable via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "odisha": {
        "state_name": "Odisha",
        "portal_url": "https://rtiodisha.gov.in",
        "filing_channel": "Odisha RTI Central Monitoring Mechanism (https://rtiodisha.gov.in) or speed/registered post to the concerned PIO",
        "fee_rules": (
            "Rs. 10 under the Odisha Right to Information Rules, 2005 (payable via portal, Treasury "
            "Challan, or IPO; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "punjab": {
        "state_name": "Punjab",
        "portal_url": "https://rtionline.punjab.gov.in",
        "filing_channel": "Punjab RTI Online Portal (https://rtionline.punjab.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Punjab Right to Information Rules, 2017 (payable online or via "
            "IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "rajasthan": {
        "state_name": "Rajasthan",
        "portal_url": "https://rti.rajasthan.gov.in",
        "filing_channel": "Rajasthan RTI Portal (https://rti.rajasthan.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Rajasthan Right to Information Rules, 2005 (payable via state portal, "
            "IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "sikkim": {
        "state_name": "Sikkim",
        "portal_url": "",
        "filing_channel": "Physical / Speed Post filing to the concerned State Public Information Officer (SPIO), Government of Sikkim",
        "fee_rules": (
            "Rs. 10 under the Sikkim Right to Information (Regulation of Fee and Cost) Rules, 2005 "
            "(payable via Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "tamil nadu": {
        "state_name": "Tamil Nadu",
        "portal_url": "https://rtionline.tn.gov.in",
        "filing_channel": "Tamil Nadu RTI Online Portal (https://rtionline.tn.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Tamil Nadu RTI (Fees) Rules, 2005 (payable online or via Court Fee Stamp / "
            "Treasury Challan / IPO; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "telangana": {
        "state_name": "Telangana",
        "portal_url": "https://rti.telangana.gov.in",
        "filing_channel": "Telangana RTI Portal (https://rti.telangana.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Telangana RTI (Regulation of Fee and Cost) Rules (payable via state portal, "
            "Court Fee Stamp, or IPO; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "tripura": {
        "state_name": "Tripura",
        "portal_url": "https://rtionline.tripura.gov.in",
        "filing_channel": "Tripura State RTI Online Portal (https://rtionline.tripura.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Tripura Right to Information Rules, 2008 (payable online or via "
            "Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "uttar pradesh": {
        "state_name": "Uttar Pradesh",
        "portal_url": "https://rtionline.up.gov.in",
        "filing_channel": "Uttar Pradesh RTI Online Portal (https://rtionline.up.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Uttar Pradesh Right to Information Rules, 2015 (payable online or via "
            "Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "uttarakhand": {
        "state_name": "Uttarakhand",
        "portal_url": "https://rtionline.uk.gov.in",
        "filing_channel": "Uttarakhand State RTI Online Portal (https://rtionline.uk.gov.in) or speed/registered post to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the Uttarakhand Right to Information Rules, 2013 (payable online or via "
            "Treasury Challan / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "west bengal": {
        "state_name": "West Bengal",
        "portal_url": "https://wbic.gov.in",
        "filing_channel": "West Bengal State Information Commission guidance (https://wbic.gov.in) — submit by speed/registered post or in person to the concerned SPIO",
        "fee_rules": (
            "Rs. 10 under the West Bengal Right to Information Rules, 2006 (payable via Court Fee Stamp / "
            "IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
        ),
    },
}

# Official Union Territory RTI channels and rules (all 8 Union Territories of India).
# Union Territories are administered under UT Administrations / NCT rules — never rewritten as "State:*".
_UT_RTI_REGISTRY: dict[str, dict[str, Any]] = {
    "andaman and nicobar islands": {
        "ut_name": "Andaman and Nicobar Islands",
        "pio_title": "Public Information Officer (PIO)",
        "portal_url": "",
        "filing_channel": "Physical / Speed Post filing to the concerned PIO, Andaman and Nicobar Administration (Union Territory)",
        "fee_rules": (
            "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories; "
            "payable via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "chandigarh": {
        "ut_name": "Chandigarh",
        "pio_title": "Public Information Officer (PIO)",
        "portal_url": "",
        "filing_channel": "Physical / Speed Post filing to the concerned PIO, Chandigarh Administration (Union Territory of Chandigarh)",
        "fee_rules": (
            "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories without legislature; "
            "payable via IPO / DD / cash receipt; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "dadra and nagar haveli and daman and diu": {
        "ut_name": "Dadra and Nagar Haveli and Daman and Diu",
        "pio_title": "Public Information Officer (PIO)",
        "portal_url": "",
        "filing_channel": (
            "Physical / Speed Post filing to the concerned PIO, Administration of the Union Territory "
            "of Dadra and Nagar Haveli and Daman and Diu"
        ),
        "fee_rules": (
            "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories; "
            "payable via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "delhi": {
        "ut_name": "Delhi",
        "pio_title": "Public Information Officer (PIO)",
        "portal_url": "https://rtionline.delhi.gov.in",
        "filing_channel": "Delhi NCT RTI Online Portal (https://rtionline.delhi.gov.in) or speed/registered post to the concerned PIO, Government of NCT of Delhi",
        "fee_rules": (
            "Rs. 10 under the Delhi Right to Information (Regulation of Fee and Cost) Rules "
            "(payable online or via IPO / DD / cash receipt; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "jammu and kashmir": {
        "ut_name": "Jammu and Kashmir",
        "pio_title": "Public Information Officer (PIO)",
        "portal_url": "https://rtionline.jk.gov.in",
        "filing_channel": (
            "Jammu and Kashmir UT RTI Online Portal (https://rtionline.jk.gov.in) or speed/registered post "
            "to the concerned PIO, Administration of the Union Territory of Jammu and Kashmir"
        ),
        "fee_rules": (
            "Rs. 10 under the Right to Information Rules, 2012 (applicable to the Union Territory of Jammu and Kashmir; "
            "payable online or via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "ladakh": {
        "ut_name": "Ladakh",
        "pio_title": "Public Information Officer (PIO)",
        "portal_url": "",
        "filing_channel": "Physical / Speed Post filing to the concerned PIO, Administration of the Union Territory of Ladakh",
        "fee_rules": (
            "Rs. 10 under the Right to Information Rules, 2012 (applicable to the Union Territory of Ladakh; "
            "payable via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "lakshadweep": {
        "ut_name": "Lakshadweep",
        "pio_title": "Public Information Officer (PIO)",
        "portal_url": "",
        "filing_channel": "Physical / Speed Post filing to the concerned PIO, Administration of the Union Territory of Lakshadweep",
        "fee_rules": (
            "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories; "
            "payable via IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
    },
    "puducherry": {
        "ut_name": "Puducherry",
        "pio_title": "Public Information Officer (PIO)",
        "portal_url": "https://rtionline.py.gov.in",
        "filing_channel": (
            "Puducherry UT RTI Online Portal (https://rtionline.py.gov.in) or speed/registered post "
            "to the concerned PIO, Government of Puducherry (Union Territory)"
        ),
        "fee_rules": (
            "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories; "
            "payable online or via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
        ),
    },
}

# Short/alias cues for resolving all 28 States and 8 Union Territories (ordered longest-first).
_STATE_ALIASES: tuple[tuple[str, str], ...] = (
    ("dadra and nagar haveli and daman and diu", "dadra and nagar haveli and daman and diu"),
    ("dadra & nagar haveli and daman & diu", "dadra and nagar haveli and daman and diu"),
    ("dadra & nagar haveli & daman & diu", "dadra and nagar haveli and daman and diu"),
    ("andaman and nicobar islands", "andaman and nicobar islands"),
    ("andaman & nicobar islands", "andaman and nicobar islands"),
    ("dadra and nagar haveli", "dadra and nagar haveli and daman and diu"),
    ("dadra & nagar haveli", "dadra and nagar haveli and daman and diu"),
    ("andaman and nicobar", "andaman and nicobar islands"),
    ("andaman & nicobar", "andaman and nicobar islands"),
    ("jammu and kashmir", "jammu and kashmir"),
    ("jammu & kashmir", "jammu and kashmir"),
    ("arunachal pradesh", "arunachal pradesh"),
    ("himachal pradesh", "himachal pradesh"),
    ("krishna district", "andhra pradesh"),
    ("district krishna", "andhra pradesh"),
    ("andhra pradesh", "andhra pradesh"),
    ("madhya pradesh", "madhya pradesh"),
    ("uttar pradesh", "uttar pradesh"),
    ("daman and diu", "dadra and nagar haveli and daman and diu"),
    ("daman & diu", "dadra and nagar haveli and daman and diu"),
    ("nct of delhi", "delhi"),
    ("chhattisgarh", "chhattisgarh"),
    ("chhatisgarh", "chhattisgarh"),
    ("uttarakhand", "uttarakhand"),
    ("uttaranchal", "uttarakhand"),
    ("west bengal", "west bengal"),
    ("lakshadweep", "lakshadweep"),
    ("maharashtra", "maharashtra"),
    ("pondicherry", "puducherry"),
    ("puducherry", "puducherry"),
    ("chandigarh", "chandigarh"),
    ("tamil nadu", "tamil nadu"),
    ("assamtenders", "assam"),
    ("hptenders", "himachal pradesh"),
    ("karnataka", "karnataka"),
    ("rajasthan", "rajasthan"),
    ("telangana", "telangana"),
    ("jharkhand", "jharkhand"),
    ("meghalaya", "meghalaya"),
    ("nagaland", "nagaland"),
    ("bodoland", "assam"),
    ("gujarat", "gujarat"),
    ("haryana", "haryana"),
    ("manipur", "manipur"),
    ("mizoram", "mizoram"),
    ("tripura", "tripura"),
    ("hp i&ph", "himachal pradesh"),
    ("kerala", "kerala"),
    ("ladakh", "ladakh"),
    ("odisha", "odisha"),
    ("orissa", "odisha"),
    ("punjab", "punjab"),
    ("sikkim", "sikkim"),
    ("jorhat", "assam"),
    ("bhopal", "madhya pradesh"),
    ("araria", "bihar"),
    ("dnhdd", "dadra and nagar haveli and daman and diu"),
    ("gnctd", "delhi"),
    ("assam", "assam"),
    ("arwal", "bihar"),
    ("bihar", "bihar"),
    ("delhi", "delhi"),
    ("j&k", "jammu and kashmir"),
    ("goa", "goa"),
)

_CENTRAL_AUTHORITY_CUES: tuple[str, ...] = (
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
    # Central PSUs & Public Sector Banks whose names include state/city names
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
)
_GOVT_OF_RE = re.compile(r"\bgovernment\s+of\s+(?:the\s+state\s+of\s+)?([A-Za-z][A-Za-z\s&.-]{1,48})", re.IGNORECASE)
_UNION_JURISDICTION_VALUES = frozenset(
    {"", "all-india", "all india", "india", "national", "union", "union of india", "central", "government of india"}
)

_METHODOLOGY_RECORDS: dict[str, list[str]] = {
    "M1": [
        "Certified copies of the single-tender justification certificate and competent authority approval recorded under applicable financial and procurement rules (GFR 2017 Rule 166 or equivalent State Procurement Rules).",
        "Certified copies of Technical Evaluation Committee minutes showing reasons for bid rejection or disqualification in the referenced tenders.",
        "Certified copies of the published Notice Inviting Tender (NIT), corrigenda, and approval notes for any bid submission period under 14 days.",
    ],
    "M2": [
        "Certified copies of the consolidated annual procurement plan and demand assessment for the referenced item category during the fiscal year.",
        "Certified copies of purchase orders, award letters, purchase committee certificates, and competent authority sanction notes for the referenced procurements.",
        "Certified copies of any internal audit observations or circular compliance records governing tendering monetary ceilings for this authority.",
    ],
    "M3": [
        "Certified copies of the bid comparative statement (L1/L2/L3 financial tabulations) and tender evaluation minutes for the referenced contracts.",
        "Certified copies of eligibility criteria approval notes and pre-bid meeting minutes for the referenced tenders.",
        "Certified copies of vendor empanelment or bidder qualification lists maintained for the referenced procurement category.",
    ],
    "M4": [
        "Certified copies of the Rate Reasonability Certificate, market survey, and L1 price comparison sheet used prior to award.",
        "Certified copies of the original Bill of Quantities (BOQ), award letter, actual disbursement ledger, and any post-award amendment or variation order sanctions.",
        "Certified copies of competent authority financial concurrence notes approving any contract value above the published tender estimate or awarded amount.",
    ],
    "M5": [
        "Certified copies of the approved Monthly Expenditure Plan (MEP) and Quarterly Expenditure Plan (QEP) for the referenced fiscal year.",
        "Certified copies of Finance Department cash-management relaxation or CapEx waiver letters, if issued, permitting Q4 or March expenditure above standard pacing ceilings.",
        "Certified copies of signed Grant/Appropriation accounts, supplementary grant proposals, re-appropriation orders, and PAC Explanatory Notes where applicable.",
    ],
    "M6": [
        "Certified copy of the latest Action Taken Note (ATN) uploaded on APMS or submitted to the Audit Office regarding the referenced CAG Audit Paragraph.",
        "Certified copies of documentary records showing recovery status, departmental inquiry closure orders, or remedial circulars issued pursuant to the audit paragraph.",
        "Certified copy of the Public Accounts Committee (PAC) Action Taken Reply (ATR) correspondence, if tabled.",
    ],
    "M7": [
        "Certified copies of package-level Detailed Project Reports (DPRs), administrative sanction orders, and fund-release Utilization Certificates (UCs) for the referenced works.",
        "Certified copies of the Measurement Book (MB) abstract, physical progress inspection reports (NQM/SQM/District Authority), and geotagged stage inspection logs.",
        "Certified copies of Gram Sabha Social Audit Action Taken Reports (ATRs), recovery notices, or Defect Liability Period (DLP) notices issued for the referenced works.",
    ],
    "M8": [
        "Certified copies of statutory proactive disclosure records published under Section 4(1)(b) of the RTI Act, 2005 relevant to the referenced public disclosures.",
        "Certified copies of corporate registration / CIN verification records or conflict-of-interest declarations where a public tender award exists.",
        "Certified copies of Tender Evaluation Committee minutes recording bidder ownership and eligibility scrutiny, if any public procurement contract was awarded.",
    ],
    "P1": [
        "Certified copies of the approved Detailed Demands for Grants / Budget Estimate (BE), Revised Estimate (RE), and Appropriation Accounts (Actuals) sheets for the referenced Police Major Head (2055 / 4055) budget line.",
        "Certified copies of Finance Department or Home Department supplementary grant proposals, re-appropriation orders, surrender memos, or explanatory notes recording reasons for the variance between BE, RE, and Actuals.",
        "Certified copies of head-wise quarterly expenditure statements and utilization reconciliations published or submitted under Section 4(1)(b) of the RTI Act, 2005.",
    ],
    "P5": [
        "Certified copies of the verified UDISE+ state/district abstract showing single-teacher schools, student enrolment in those schools, and sanctioned versus in-position teacher posts in government primary schools (Classes I–V) for the referenced academic year.",
        "Certified copies of teacher recruitment, rationalization, redeployment, or Samagra Shiksha Annual Work Plan & Budget (AWP&B) sanction orders addressing single-teacher or understaffed primary schools.",
        "Certified copies of proactive disclosures under Section 4(1)(b) of the RTI Act, 2005 regarding school-wise Pupil-Teacher Ratio (PTR) compliance under the Right of Children to Free and Compulsory Education Act, 2009.",
    ],
    "UB1": [
        "Certified copies of the Expenditure Budget / Notes on Demands for Grants and Appropriation Accounts working sheets for the referenced Demand and budget line comparing Budget Estimate (BE), Revised Estimate (RE), and Actual expenditure.",
        "Certified copies of surrender orders, re-appropriation memos, savings notes, or Ministry of Finance (Department of Expenditure) correspondence recording the reasons for unspent balances or mid-year downward revision.",
        "Certified copies of Public Accounts Committee (PAC) explanatory notes on savings or scheme-level physical and financial progress reports proactively disclosed under Section 4(1)(b) of the RTI Act, 2005.",
    ],
    "OR1": [
        "Certified copy of the Action Taken Note (ATN) submitted to the Audit Office / APMS and departmental verification reply addressing the referenced CAG Audit Report paragraph and page.",
        "Certified copies of payment reconciliation statements, bill/voucher verification abstracts, or inter-agency coordination records confirming whether distinct works or disbursements correspond to the cited passage.",
        "Certified copies of recovery memos, audit para settlement orders, or Public Accounts Committee (PAC) Action Taken Replies (ATRs) held on record under Section 4(1)(b) of the RTI Act, 2005.",
    ],
    "P6": [
        "Certified copy of the latest Implementation Report or Action Taken Status submitted to the Ministry of Parliamentary Affairs (OAMS) and the Committee on Government Assurances for the referenced parliamentary assurance.",
        "Certified copies of all extension requests sought from and granted by the Committee on Government Assurances, along with recorded reasons for pendency or dropping.",
        "Certified copies of supporting official correspondence, DPR/progress status sheets, or follow-up replies prepared pursuant to the original ministerial assurance.",
    ],
    "P7": [
        "Certified copies of any Proprietary Article Certificate (PAC), single-tender justification note, or competent authority approval recording rate reasonableness for the referenced single-bidder tender (GFR 2017 Rule 166 / CVC Single-Bid Guidelines or applicable State Procurement Rules).",
        "Certified copies of the Technical and Financial Bid Evaluation Committee minutes (including reasons recorded for disqualification of any non-responsive bids) and the comparative bid statement.",
        "Certified copy of the Award of Contract (AOC) / work order register for the referenced procuring authority and category covering repeat awards disclosed under Section 4(1)(b) of the RTI Act, 2005.",
    ],
    "P8": [
        "Certified copies of the original Gazette notification, Government Order (GO), circular, or scheme guidelines establishing the launch terms (tax treatment, benefit/subsidy rate, eligibility, lock-in, or exit conditions) of the referenced public scheme.",
        "Certified copies of all subsequent amending notifications, circulars, Finance Department/Cabinet notes, or discontinuance orders modifying, restricting, capping, or suspending those launch terms.",
        "Certified copies of any published fiscal-impact assessment, grandfathering/transitional relief consideration note, or beneficiary/outlay arrears statement held on record under Section 4(1)(b) of the RTI Act, 2005.",
    ],
    "P9": [
        "Certified copies of the original examination schedule notification, agency/testing-vendor conduct order, and all subsequent postponement, rescheduling, cancellation, or re-examination notices issued for the referenced public examination.",
        "Certified copies of official committee notes, administrative orders, or technical incident summaries recording the grounds for exam postponement, rescheduling, cancellation, or partial re-examination — including any safeguard action recorded under the Public Examinations (Prevention of Unfair Means) Act, 2024 or applicable State examination rules (with personal PII redacted under Section 8(1)(j)).",
        "Certified copies of aggregate candidate statistics (registered, appeared, and affected candidates), re-examination timelines, and fee-refund or facilitation circulars proactively disclosed under Section 4(1)(b) of the RTI Act, 2005.",
    ],
    "P10": [
        "Certified copies of the relevant prison admission/release register abstract, receipt log of the court acquittal or release warrant (parwana / FASTER electronic transmission), and actual date/time of physical release under the applicable Prison Manual.",
        "Certified copies of all official correspondence, verification notings, or administrative memos recording the reasons for any delay between receipt of the court release/acquittal order and release from custody.",
        "Certified copies of compliance affidavits, departmental action-taken reports, compensation disbursement orders, or FASTER compliance circulars issued pursuant to court contempt/habeas corpus/NHRC/SHRC/UTRC directions under Section 4(1)(b) of the RTI Act, 2005.",
    ],
}

_DEFAULT_RECORDS: list[str] = [
    "Certified copies of the administrative approval and financial sanction order for the referenced public expenditure record.",
    "Certified copies of the evaluation committee minutes, comparative statement, and utilization or completion certificate on file.",
    "Certified copies of proactive disclosure records published under Section 4(1)(b) of the RTI Act, 2005 for the referenced activity.",
]


_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _clean_single_line(raw: Any, *, max_len: int = 160, default: str = "") -> str:
    """Scrub PII before length capping, strip control/newline chars, and never bisect redaction tokens."""
    text = str(raw or "")
    text = _CTRL_CHARS_RE.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return default
    scrubbed, _ = scrub_pii(text)
    cleaned = truncate_preserving_redaction_tokens(re.sub(r"\s+", " ", scrubbed).strip(), max_len)
    return cleaned or default


def _format_inr(amount: float) -> str:
    if not math.isfinite(amount) or amount <= 0:
        return "recorded public outlay"
    if amount >= 10_000_000 or round(amount / 100_000, 2) >= 100.0:
        return f"INR {amount / 10_000_000:.2f} crore"
    if amount >= 100_000 or round(amount) >= 100_000:
        return f"INR {amount / 100_000:.2f} lakh"
    return f"INR {amount:,.0f}"


def _extract_reference_ids(finding: dict[str, Any]) -> str:
    refs: list[str] = []
    metrics = finding.get("anomaly_metrics") if isinstance(finding.get("anomaly_metrics"), dict) else {}
    for mkey in (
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
    ):
        val = metrics.get(mkey)
        cleaned = _clean_single_line(val, max_len=64) if val else ""
        if cleaned and cleaned not in refs:
            refs.append(cleaned)
    raw_citations = finding.get("citations")
    citations = raw_citations if isinstance(raw_citations, (list, tuple)) else []
    for cit in citations[:4]:
        if not isinstance(cit, dict):
            continue
        for key in ("assurance_ref", "record_id", "row_id", "tender_id", "para_id", "work_id", "ocid"):
            val = cit.get(key)
            cleaned = _clean_single_line(val, max_len=64) if val else ""
            if cleaned and cleaned not in refs:
                refs.append(cleaned)
    if not refs:
        rule = finding.get("rule_triggered")
        if rule:
            cleaned_rule = _clean_single_line(rule, max_len=64)
            if cleaned_rule:
                refs.append(cleaned_rule)
    return ", ".join(refs[:4]) if refs else "cited public portal records"


def _match_state_key(text: str) -> str | None:
    lower = text.lower().strip()
    if not lower:
        return None
    if lower.startswith(("state:", "ut:")):
        candidate = lower.split(":", 1)[1].strip()
        if candidate in _STATE_RTI_REGISTRY or candidate in _UT_RTI_REGISTRY:
            return candidate
    for cue, state_key in _STATE_ALIASES:
        if re.search(rf"(?<![a-z]){re.escape(cue)}(?![a-z])", lower):
            return state_key
    gov_match = _GOVT_OF_RE.search(text)
    if gov_match:
        gov_target = re.split(r"[,;(\[]", gov_match.group(1), maxsplit=1)[0].strip().lower()
        if gov_target and gov_target not in {"india", "the union", "union of india", "republic of india"}:
            if gov_target in _STATE_RTI_REGISTRY or gov_target in _UT_RTI_REGISTRY:
                return gov_target
            for cue, state_key in _STATE_ALIASES:
                if re.search(rf"(?<![a-z]){re.escape(cue)}(?![a-z])", gov_target):
                    return state_key
            return gov_target
    return None


def _is_central_authority_text(text: str) -> bool:
    lower = text.lower()
    return any(cue in lower for cue in _CENTRAL_AUTHORITY_CUES)


def resolve_rti_jurisdiction(
    finding: dict[str, Any] | AuditLeadCandidate,
    public_authority: str | None = None,
) -> dict[str, Any]:
    """Resolve the record-holder jurisdiction (Central vs State vs UT vs Unresolved), portal, channel, and fee rules."""
    data = finding.model_dump() if isinstance(finding, AuditLeadCandidate) else dict(finding)

    raw_jurisdiction = str(data.get("jurisdiction") or "").strip()
    authority_text = (public_authority or "").strip()
    suggested_text = str(data.get("suggested_authority") or "").strip()
    entity_text = str(data.get("entity_name") or "").strip()

    # 1. Explicit public_authority override takes highest priority when clearly central, state, or UT.
    region_key: str | None = None
    explicit_central = False
    explicit_ut_prefix = False
    if authority_text:
        if _is_central_authority_text(authority_text):
            explicit_central = True
        else:
            region_key = _match_state_key(authority_text)

    # 2. Check finding jurisdiction and authority/entity cues if not resolved by explicit override.
    if not explicit_central and region_key is None:
        jur_lower = raw_jurisdiction.lower()
        # "Union of India (Delhi Police)" names a body run by the Union: a force such as Delhi Police
        # answers to the Home Ministry, so its records are asked for through the central route even
        # though the force is named after a State or Union Territory.
        if jur_lower in {"union", "union of india", "india", "central", "government of india"} or jur_lower.startswith(
            "union of india ("
        ):
            explicit_central = True
        elif (jur_lower.startswith("state:") or jur_lower.startswith("ut:")) and "&" not in jur_lower and "," not in jur_lower:
            explicit_ut_prefix = jur_lower.startswith("ut:")
            raw_region = raw_jurisdiction.split(":", 1)[1].strip()
            region_key = _match_state_key(raw_region) or raw_region.lower()
        else:
            # Multi-state / All-India / unprefixed jurisdiction: check explicit Central authority cues
            # before state/UT aliases so Central bodies naming a state/river/city (e.g. Punjab National Bank,
            # Bank of Maharashtra, Krishna River Management Board) never misroute to a State RTI portal.
            combined_auth = f"{suggested_text} {entity_text}".strip()
            if _is_central_authority_text(combined_auth):
                explicit_central = True
            else:
                region_key = (
                    _match_state_key(raw_jurisdiction)
                    or _match_state_key(suggested_text)
                    or _match_state_key(entity_text)
                )
                if region_key is None and jur_lower in _UNION_JURISDICTION_VALUES:
                    explicit_central = True

    if explicit_central:
        return {
            "jurisdiction": "Union of India",
            "jurisdiction_level": "central",
            "state_name": None,
            "pio_title": "Central Public Information Officer (CPIO)",
            "rti_portal_url": CENTRAL_RTI_PORTAL_URL,
            "filing_channel": f"Central RTI Online Portal ({CENTRAL_RTI_PORTAL_URL}) or speed/registered post to the concerned CPIO",
            "fee_rules": (
                "Rs. 10 under Rule 3 of the Right to Information Rules, 2012 (payable online via "
                f"{CENTRAL_RTI_PORTAL_URL} or via Indian Postal Order / DD / Bankers Cheque; "
                "BPL applicants are exempt under Section 7(5) of the RTI Act, 2005)"
            ),
            "central_portal_warning": None,
        }

    # Unrecognized non-Union jurisdiction: NEVER silently fall through to Central rtionline.gov.in!
    if region_key is None:
        pretty_jur = _clean_single_line(raw_jurisdiction, max_len=64, default="Unresolved Jurisdiction")
        return {
            "jurisdiction": pretty_jur,
            "jurisdiction_level": "unresolved",
            "state_name": None,
            "pio_title": "Public Information Officer (PIO)",
            "rti_portal_url": "",
            "filing_channel": (
                "Verify whether the concerned public authority falls under the Central Government, "
                "a State Government, or a Union Territory Administration before filing via the corresponding "
                "official RTI portal or by speed/registered post to the concerned PIO"
            ),
            "fee_rules": (
                "Prescribed statutory RTI application fee (typically Rs. 10 under the applicable Central "
                "or State RTI Rules; BPL applicants are exempt under Section 7(5) of the RTI Act, 2005)"
            ),
            "central_portal_warning": _CENTRAL_PORTAL_WARNING,
        }

    ut_entry = _UT_RTI_REGISTRY.get(region_key)
    if ut_entry is not None:
        ut_name = ut_entry["ut_name"]
        return {
            "jurisdiction": f"UT:{ut_name}",
            "jurisdiction_level": "ut",
            "state_name": ut_name,
            "pio_title": ut_entry["pio_title"],
            "rti_portal_url": ut_entry["portal_url"],
            "filing_channel": ut_entry["filing_channel"],
            "fee_rules": ut_entry["fee_rules"],
            "central_portal_warning": _UT_PORTAL_WARNING,
        }

    state_entry = _STATE_RTI_REGISTRY.get(region_key)
    if state_entry is not None:
        state_name = state_entry["state_name"]
        return {
            "jurisdiction": f"State:{state_name}",
            "jurisdiction_level": "state",
            "state_name": state_name,
            "pio_title": "State Public Information Officer (SPIO)",
            "rti_portal_url": state_entry["portal_url"],
            "filing_channel": state_entry["filing_channel"],
            "fee_rules": state_entry["fee_rules"],
            "central_portal_warning": _CENTRAL_PORTAL_WARNING,
        }

    # Unmapped UT prefix: never rewrite as "State:*" or bogus "State RTI Rules".
    if explicit_ut_prefix:
        pretty_ut = _clean_single_line(region_key.title(), max_len=64, default="Concerned Union Territory")
        return {
            "jurisdiction": f"UT:{pretty_ut}",
            "jurisdiction_level": "ut",
            "state_name": pretty_ut,
            "pio_title": "Public Information Officer (PIO)",
            "rti_portal_url": "",
            "filing_channel": (
                f"Physical / Speed Post filing to the concerned PIO, Administration of the Union Territory of {pretty_ut}"
            ),
            "fee_rules": (
                "Rs. 10 under the Right to Information Rules, 2012 (applicable to Union Territories; "
                "payable via IPO / DD / Treasury Challan; BPL applicants are exempt under Section 7(5))"
            ),
            "central_portal_warning": _UT_PORTAL_WARNING,
        }

    # Unmapped state: never route to rtionline.gov.in!
    pretty_state = _clean_single_line(region_key.title(), max_len=64, default="Concerned State")
    return {
        "jurisdiction": f"State:{pretty_state}",
        "jurisdiction_level": "state",
        "state_name": pretty_state,
        "pio_title": "State Public Information Officer (SPIO)",
        "rti_portal_url": "",
        "filing_channel": (
            f"Official {pretty_state} State RTI portal (if available) or speed/registered post "
            f"to the concerned SPIO, Government of {pretty_state}"
        ),
        "fee_rules": (
            f"Prescribed State RTI application fee (typically Rs. 10 under {pretty_state} State RTI Rules, "
            "payable via Treasury Challan / Court Fee Stamp / IPO / DD; BPL applicants are exempt under Section 7(5))"
        ),
        "central_portal_warning": _CENTRAL_PORTAL_WARNING,
    }


def _trim_to_word_limit(text: str, max_words: int = MAX_RTI_WORDS) -> str:
    words = text.split()
    if len(words) <= max_words:
        return text
    lines = text.splitlines()
    kept: list[str] = []
    running = 0
    for line in lines:
        line_words = line.split()
        if running + len(line_words) <= max_words:
            kept.append(line)
            running += len(line_words)
        else:
            remaining = max_words - running
            if remaining > 0:
                kept.append(" ".join(line_words[:remaining]))
            break
    result = "\n".join(kept).strip()
    if len(result.split()) > max_words:
        result = " ".join(result.split()[:max_words])
    return result


def _compose_bounded_rti_body(
    header_and_middle: list[str],
    mandatory_footer: list[str],
    max_words: int = MAX_RTI_WORDS,
) -> str:
    """Trim only the dynamic middle body if needed so mandatory statutory notices are never dropped."""
    footer_text = "\n".join(mandatory_footer).strip()
    footer_words = len(footer_text.split())
    middle_budget = max(40, max_words - footer_words)
    middle_text = _trim_to_word_limit("\n".join(header_and_middle).strip(), middle_budget)
    combined = f"{middle_text}\n\n{footer_text}".strip()
    if len(combined.split()) > max_words:
        combined = _trim_to_word_limit(combined, max_words)
    return combined


def generate_rti_draft(
    finding: dict[str, Any] | AuditLeadCandidate,
    public_authority: str | None = None,
) -> dict[str, Any]:
    """Generate a lawful RTI Act, 2005 Sec 6(1) & Sec 2(f) application draft (<= 500 words).

    Resolves Central vs State record-holder jurisdiction so state-authority drafts use the
    appropriate State RTI portal/channel and fee rules — never routing state applicants to
    https://rtionline.gov.in. Preserves strict human-only review and filing.
    """
    data = finding.model_dump() if isinstance(finding, AuditLeadCandidate) else dict(finding)

    cleaned_override = _clean_single_line(public_authority, max_len=160) if public_authority else ""
    if cleaned_override:
        forbidden = scan_forbidden_terms(cleaned_override)
        if forbidden:
            raise ValueError(
                f"public_authority contains disallowed accusatory term(s): {', '.join(forbidden)}"
            )

    cleaned_suggested = _clean_single_line(data.get("suggested_authority"), max_len=160)
    if cleaned_suggested:
        forbidden = scan_forbidden_terms(cleaned_suggested)
        if forbidden:
            raise ValueError(
                f"suggested_authority contains disallowed accusatory term(s): {', '.join(forbidden)}"
            )

    cleaned_entity = _clean_single_line(data.get("entity_name"), max_len=160)
    if cleaned_entity:
        forbidden = scan_forbidden_terms(cleaned_entity)
        if forbidden:
            raise ValueError(
                f"entity_name contains disallowed accusatory term(s): {', '.join(forbidden)}"
            )

    authority = cleaned_override or cleaned_suggested or cleaned_entity or "Concerned Public Authority"
    resolved = resolve_rti_jurisdiction(data, public_authority=cleaned_override or None)
    jurisdiction = _clean_single_line(resolved["jurisdiction"], max_len=100, default="Union of India")
    jurisdiction_level = resolved["jurisdiction_level"]
    pio_title = resolved["pio_title"]
    portal_url = resolved["rti_portal_url"]
    filing_channel = _clean_single_line(resolved["filing_channel"], max_len=240)
    fee_rules = _clean_single_line(resolved["fee_rules"], max_len=300)
    central_warning = resolved["central_portal_warning"]

    fiscal_year = _clean_single_line(data.get("fiscal_year"), max_len=48, default="Relevant Fiscal Year")
    entity_name = cleaned_entity or authority
    method_code = _clean_single_line(data.get("methodology_code"), max_len=16, default="M1").upper()
    raw_exposure = data.get("monetary_exposure_inr")
    try:
        exposure_inr = float(raw_exposure or 0.0) if not isinstance(raw_exposure, bool) else 0.0
    except (TypeError, ValueError):
        exposure_inr = 0.0
    if not math.isfinite(exposure_inr) or exposure_inr < 0:
        exposure_inr = 0.0
    cpio_designation = _clean_single_line(f"{pio_title}, {authority}", max_len=220)

    requested_records = list(_METHODOLOGY_RECORDS.get(method_code, _DEFAULT_RECORDS))
    ref_ids = _extract_reference_ids(data)
    exposure_str = _format_inr(exposure_inr)

    raw_subject = (
        f"RTI Application u/s 6(1) for certified public records regarding {entity_name} "
        f"({fiscal_year}, Ref: {ref_ids})"
    )
    subject, _ = scrub_pii(raw_subject)
    if len(subject.split()) > 35:
        subject = " ".join(subject.split()[:35])

    numbered_records = "\n".join(
        f"{idx}. {rec}" for idx, rec in enumerate(requested_records, start=1)
    )

    portal_line = (
        f"Online Filing Portal: {portal_url}"
        if jurisdiction_level == "central" and portal_url
        else f"Filing Channel: {filing_channel}"
    )
    authority_level_label = {
        "central": "Central Public Authority",
        "state": "State Public Authority",
        "ut": "Union Territory Public Authority",
        "unresolved": "Unresolved Jurisdiction — verify authority level before filing",
    }.get(jurisdiction_level, f"{jurisdiction_level.title()} Public Authority")

    body_middle = [
        "To,",
        f"The {cpio_designation}",
        f"Jurisdiction: {jurisdiction} ({authority_level_label})",
        portal_line,
        "",
        f"Subject: {subject}",
        "",
        "Sir/Madam,",
        "",
        (
            f"Under Section 6(1) read with Section 2(f) and Section 4(1)(b) of the Right to "
            f"Information Act, 2005, I respectfully request certified copies (electronic PDF or "
            f"photocopy) of the following existing public records held by {authority} pertaining "
            f"to {entity_name} for {fiscal_year} (Reference IDs: {ref_ids}; noted record figure "
            f"approx. {exposure_str}):"
        ),
        "",
        numbered_records,
        "",
        (
            "Where any sought record is already proactively published under Section 4(1)(b), "
            "kindly provide the exact official URL and document reference."
        ),
    ]

    mandatory_footer = [
        (
            f"Fee & Timeline Note: Prescribed fee: {fee_rules}. "
            "Kindly furnish the requested information within the statutory period of 30 days under "
            "Section 7(1), or transfer under Section 6(3) within 5 days if held by another public "
            "authority. Details of the First Appellate Authority under Section 19(1) may also be "
            "indicated in the reply."
        ),
    ]
    if central_warning:
        mandatory_footer.extend(["", f"Jurisdiction Notice: {central_warning}"])

    mandatory_footer.extend(
        [
            "",
            "Human Filing Note: Draft for citizen review and manual submission only (never auto-filed).",
            "Applicant Name: [Citizen Name]",
            "Address / Email: [Citizen Address / Email]",
            "Date: [DD/MM/YYYY]",
        ]
    )

    scrubbed_middle = [scrub_pii(line)[0] for line in body_middle]
    scrubbed_footer = [scrub_pii(line)[0] for line in mandatory_footer]
    final_body = _compose_bounded_rti_body(scrubbed_middle, scrubbed_footer, MAX_RTI_WORDS)
    forbidden_body = scan_forbidden_terms(final_body)
    if forbidden_body:
        raise ValueError(
            f"Generated RTI draft body_text contains disallowed accusatory term(s): {', '.join(forbidden_body)}"
        )
    word_count = len(final_body.split())

    return {
        "public_authority": authority,
        "cpio_designation": cpio_designation,
        "jurisdiction": jurisdiction,
        "jurisdiction_level": jurisdiction_level,
        "state_name": resolved["state_name"],
        "rti_portal_url": portal_url,
        "filing_channel": filing_channel,
        "fee_rules": fee_rules,
        "central_portal_warning": central_warning,
        "human_filing_required": True,
        "statutory_sections": [
            "Section 6(1)",
            "Section 2(f)",
            "Section 4(1)(b)",
            "Section 7(1)",
            "Section 7(5)",
        ],
        "subject": subject,
        "body_text": final_body,
        "word_count": word_count,
        "requested_records": requested_records,
    }
