"""Indian legal-safety guardrails: DPDP Act 2023 PII scrubbing, BNS Sec 356 neutrality linting, URL & CSV safety, SHA-256/HMAC."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import math
import os
import re
import sys
import unicodedata
from bisect import bisect_left, bisect_right
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from aiwatchdogs.core.models import LegalLintResult

logger = logging.getLogger(__name__)
_UNSALTED_IP_HASH_WARNED = False

# Verhoeff dihedral group D5 multiplication table, permutation table, and inverses
# Used by UIDAI to validate 12-digit Indian Aadhaar numbers.
_VERHOEFF_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV: tuple[int, ...] = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

# Separators commonly found in Indian PDF/CSV exports (ASCII space, hyphen, Unicode dashes).
_DASH_SEP_RE = re.compile(r"[\s\-\u2010-\u2015]")
_AADHAAR_STRIP_SEP_RE = re.compile(r"[\s\-\u2010-\u2015./_,]")
_SEP = r"[\s\-\u2010-\u2015]"

# Candidate 12-digit Aadhaar (UIDAI numbers always begin with digits 2-9).
# Supports:
# - Contiguous 12-digit, 4-4-4, 8-4, 4-8 with spaces/newlines/dashes (handles NUL/soft-hyphen stripping)
# - Symmetric alternate 4-4-4 (dot/slash/underscore/comma), 3-3-3-3, 6-6, and Indian comma-grouped formats
# Matching runs on normalized views where non-ASCII decimal digits and fullwidth forms are mapped to ASCII
# and invisible Cf/Mn characters are dropped.
_AADHAAR_SPACE_DASH_SEP = r"(?:[^\S\n]{1,4}|\n|[^\S\n]{0,2}[\-\u2010-\u2015][^\S\n]{0,2})"
_AADHAAR_ALT_SEP = r"(?:[^\S\n]{0,2}[./_][^\S\n]{0,2})"
_AADHAAR_3333_SEP = r"(?:[^\S\n]{1,4}|\n|[^\S\n]{0,2}[\-\u2010-\u2015./_][^\S\n]{0,2})"
_AADHAAR_66_SEP = r"(?:[^\S\n]{1,4}|\n|[^\S\n]{0,2}[\-\u2010-\u2015./_][^\S\n]{0,2})"
_AADHAAR_CANDIDATE_RE = re.compile(
    rf"(?<![0-9])("
    rf"[2-9][0-9]{{3}}{_AADHAAR_SPACE_DASH_SEP}?[0-9]{{4}}{_AADHAAR_SPACE_DASH_SEP}?[0-9]{{4}}"
    rf"|[2-9][0-9]{{3}}{_AADHAAR_ALT_SEP}[0-9]{{4}}{_AADHAAR_ALT_SEP}[0-9]{{4}}"
    rf"|[2-9][0-9]{{2}}{_AADHAAR_3333_SEP}[0-9]{{3}}{_AADHAAR_3333_SEP}[0-9]{{3}}{_AADHAAR_3333_SEP}[0-9]{{3}}"
    rf"|[2-9][0-9]{{5}}{_AADHAAR_66_SEP}[0-9]{{6}}"
    rf"|(?<!,)(?:[2-9][0-9]{{3}},[0-9]{{4}},[0-9]{{4}}"
    rf"|[2-9][0-9]{{2}},[0-9]{{3}},[0-9]{{3}},[0-9]{{3}}"
    rf"|[2-9],[0-9]{{2}},[0-9]{{2}},[0-9]{{2}},[0-9]{{2}},[0-9]{{3}})(?!,\d)"
    rf")(?![0-9])"
)
_AADHAAR_NONSPACE_SEPS = "-\u2010\u2011\u2012\u2013\u2014\u2015./_,"
_AADHAAR_NONSPACE_SEP_RE = re.compile(r"[-\u2010-\u2015./_,]")
_WHITESPACE_RE = re.compile(r"\s")

# Dates and timestamps excluded from statistical-table number counts so e.g.
# "01/04/2024 98765 43210" cannot falsely trigger the tabular exemption.
_DATE_OR_TIME_RE = re.compile(
    r"(?<![0-9])(?:"
    r"(?:19|20)\d{2}[-/.](?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])"
    r"(?:[T\s](?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?"
    r"|(?:0?[1-9]|[12]\d|3[01])[-/.](?:0?[1-9]|1[0-2])[-/.](?:(?:19|20)\d{2}|\d{2})"
    r"|(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?"
    r")(?![0-9])"
)

# Whole cryptographic hex digests (MD5 32, SHA-1 40, SHA-224 56, SHA-256 64, SHA-384 96, SHA-512 128)
# containing at least one hex letter A-F, so embedded 12-digit runs inside hashes are never misclassified.
_HEX_DIGEST_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,128}(?![0-9A-Fa-f])")
_HEX_DIGEST_LENGTHS = frozenset({32, 40, 56, 64, 96, 128})
_HAS_HEX_ALPHA_RE = re.compile(r"[A-Fa-f]")

# Standalone 10-character Indian PAN: strictly uppercase with valid 4th-char holder code
# (or textbook dummy ABCDE prefix) so mixed-case project codes like "Works2024A", "Phase2023C",
# "Order2025B" are never corrupted; case-insensitive matching is allowed only after an explicit PAN cue.
_PAN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:[A-Z]{3}[ABCFGHLJPT][A-Z]|ABCDE)[0-9]{4}[A-Z](?![A-Za-z0-9])"
)
_PAN_CONTEXT_RE = re.compile(
    r"(?i)(\b(?:pan|पैन)(?:\s*(?:no\.?|number|card|#))?\s*[:#=\-\u2010-\u2015]?\s*)([A-Za-z]{5}[0-9]{4}[A-Za-z])(?![A-Za-z0-9])"
)
_PAN_STRICT_KEY_RE = re.compile(r"^[A-Za-z]{5}[0-9]{4}[A-Za-z]$")

# Indian Financial System Code (IFSC): strictly uppercase [A-Z]{4}0[A-Z0-9]{6} when bare so
# mixed-case strings like "Work0012345" are never corrupted; case-insensitive after an explicit IFSC cue.
_IFSC_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])")
_IFSC_CONTEXT_RE = re.compile(
    r"(?i)(\b(?:ifsc|आईएफएससी)(?:\s*(?:code|no\.?|number|#))?\s*[:#=\-\u2010-\u2015]?\s*)([A-Za-z]{4}0[A-Za-z0-9]{6})(?![A-Za-z0-9])"
)

# Bank account numbers (9-18 digits, optionally dash/space grouped) in explicit banking context.
_BANK_ACCT_CONTEXT_RE = re.compile(
    rf"(?i)(\b(?:bank\s*(?:account|acct|a/c)(?:\s*(?:no\.?|number|#))?|account\s*(?:no\.?|number|#)?|a/c\s*(?:no\.?|number|#)?|acct\s*(?:no\.?|number|#)?|sb\s*a/c|ca\s*no\.?|beneficiary\s*(?:account|a/c)|ifsc\s*[:\-\u2010-\u2015]?\s*\[?REDACTED_IFSC\]?)\s*[:#\-\u2010-\u2015]?\s*)(\d(?:{_SEP}?\d){{8,17}})(?!\d)"
)

# Digits immediately following an IFSC token within 60 chars (including across newlines).
_POST_IFSC_ACCT_RE = re.compile(
    rf"(\[REDACTED_IFSC\][\s\S]{{0,60}}?)(\b\d(?:{_SEP}?\d){{8,17}}\b)"
)
_FISCAL_YEAR_PREFIX_RE = re.compile(r"^(?:19|20)\d{2}[\-\u2010-\u2015](?:\d{2}|\d{4})(?:\s|$)")
_CURRENCY_UNIT_SUFFIX_RE = re.compile(
    r"^\s*(?:crore|cr\.?|lakh|lakhs|thousand|inr|rs\.?|rupees|usd|%|percent)\b",
    re.IGNORECASE,
)
_FINANCIAL_PREFIX_RE = re.compile(
    r"(?:₹|inr|rs\.?|rupees|usd|\$|amount|value|budget|spend|crore|lakh|cost|"
    r"allocated|allocation|sanctioned|outlay|expenditure|revenue|estimate|disbursed|"
    r"released|grant|worth|total|sum|payable|paid|fund(?:s|ed|ing)?)"
    r"(?:\s*(?:of|is|was|=|:|\-|₹|rs\.?|inr))*\s*$",
    re.IGNORECASE,
)

# Payment cards (Luhn-validated 13-19 digits): formatted 4-4-4-4 / 4-6-5 with standard IINs,
# or 13-19 digits following an explicit card/payment cue.
_CARD_FORMATTED_RE = re.compile(
    r"(?<![0-9A-Za-z])("
    r"(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|5\d{2}|0[6-8]\d)|8[12]\d{2}|35\d{2}|3[068]\d{2})(?:[\s\-]\d{4}){3}"
    r"|3[47]\d{2}[\s\-]\d{6}[\s\-]\d{5}"
    r")(?![0-9A-Za-z])"
)
_CARD_CONTEXT_RE = re.compile(
    rf"(?i)(\b(?:credit\s*card|debit\s*card|payment\s*card|card\s*(?:no\.?|number|#)|rupay|visa|mastercard|amex)"
    rf"\s*[:#=\-\u2010-\u2015]?\s*)(\d(?:{_SEP}?\d){{12,18}})(?!\d)"
)
_CARD_CONTEXT_CUE_RE = re.compile(
    r"\b(?:credit\s*card|debit\s*card|payment\s*card|card\s*(?:no\.?|number|#)|rupay|visa|mastercard|amex)\b",
    re.IGNORECASE,
)

# Indian Passport (with context cue to avoid matching tender/reference IDs).
_PASSPORT_CONTEXT_RE = re.compile(
    r"(?i)(\bpassport(?:\s*(?:no\.?|number|id|#))?\s*(?:is\s+)?[:#=\-\u2010-\u2015]?\s*)"
    r"([A-PR-WYa-pr-wy][1-9]\d\s?\d{4}[1-9])(?![A-Za-z0-9])"
)

# Indian Voter EPIC ID (with context cue).
_VOTER_EPIC_CONTEXT_RE = re.compile(
    r"(?i)(\b(?:epic|voter(?:\s*id)?|elector(?:al)?\s*(?:photo\s*)?(?:id|card))(?:\s*(?:no\.?|number|#))?"
    r"\s*(?:is\s+)?[:#=\-\u2010-\u2015]?\s*)([A-Za-z]{3}\d{7})(?![A-Za-z0-9])"
)

# Indian Driving Licence (Sarathi format: 2-letter state code + 2-digit RTO + optional space/dash + year + 7 digits).
_DRIVING_LICENCE_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Z]{2}\d{2}[\s\-]?(?:19|20)\d{2}\d{7})(?![A-Za-z0-9])"
)
_DRIVING_LICENCE_CONTEXT_RE = re.compile(
    r"(?i)(\b(?:driving\s*licen[cs]e|dl(?:\s*(?:no\.?|number|#)))\s*[:#=\-\u2010-\u2015]?\s*)"
    r"([A-Za-z]{2}\d{2}[\s\-]?(?:19|20)\d{2}\d{7})(?![A-Za-z0-9])"
)

# UPI Virtual Payment Addresses (known PSP handles without trailing dot, or any handle after UPI/VPA cue).
_UPI_PSP_HANDLES = (
    "upi|ybl|ibl|axl|paytm|okhdfcbank|okicici|okaxis|oksbi|apl|yapl|rapl|"
    "icici|sbi|hdfcbank|axisbank|kotak|indus|federal|barodampay|pnb|cnrb|"
    "unionbank|boi|idbi|aubank|fbl|jio|airtel|postbank|idfcbank|rbl|yesbank|"
    "hsbc|citi|waaxis|wahdfcbank|waicici|wasbi|freecharge|mobikwik|amazonpay|"
    "gpay|phonepe|bharatpe|cred|slice|jupiteraxis|naviaxis|pingpay|kmbl|kbl|"
    "sib|tjsb|kvb|cub|bandhan|equitas|ujjivan|esaf|mahb|uboi|indianbank|iob|"
    "centralbank|cbin|ucobank|psb|jkbank|karb|dcb|csb|dbs|nsdl|finobank|"
    "imobile|myicici|abfspay|timecosmos|superyes|fam|ptyes|ptaxis|pthdfc|ptsbi"
)
_UPI_RE = re.compile(
    rf"(?<![A-Za-z0-9._-])([A-Za-z0-9._-]{{2,64}})@(?:{_UPI_PSP_HANDLES})(?![A-Za-z0-9.-])",
    re.IGNORECASE,
)
_UPI_CONTEXT_RE = re.compile(
    r"(?i)(\b(?:upi|vpa)(?:\s*(?:id|handle|address))?\s*[:#=\-\u2010-\u2015]?\s*)"
    r"([A-Za-z0-9._-]{2,64}@[A-Za-z0-9]{2,32})(?![A-Za-z0-9.-])"
)

# Indian mobile & STD landline numbers:
_PHONE_DOT_SEP = r"[\s\-\u2010-\u2015.]"
# 1) Explicit +91 / (+91) / 91 prefix or leading 0 with spacing/hyphen/Unicode dash/dot.
_PHONE_PREFIXED_RE = re.compile(
    rf"(?<![\w])(?:\(\+?91\){_PHONE_DOT_SEP}?|\+?91{_PHONE_DOT_SEP}?|0)"
    rf"([6-9]\d{{4}}{_PHONE_DOT_SEP}?\d{{5}}|[6-9]\d{{2}}{_PHONE_DOT_SEP}\d{{3}}{_PHONE_DOT_SEP}\d{{4}}"
    rf"|[6-9]\d{{3}}{_PHONE_DOT_SEP}\d{{3}}{_PHONE_DOT_SEP}\d{{3}})(?![\w])"
)
# 2) Indian STD landlines: e.g. 011-23456789, (011) 23456789, +91-11-23456789, (+91) 022-2654-3210, 0361-2234567.
_PHONE_STD_LANDLINE_RE = re.compile(
    rf"(?<![\w])("
    rf"(?:\(\+?91\)|\+91){_PHONE_DOT_SEP}?\(?0?[1-8]\d{{1,3}}\)?{_PHONE_DOT_SEP}\d{{3,4}}(?:{_PHONE_DOT_SEP}?\d{{3,4}})?"
    rf"|\(0[1-8]\d{{1,3}}\)[\s\-\u2010-\u2015.]*\d{{3,4}}(?:[\s\-\u2010-\u2015.]?\d{{3,4}})?"
    rf"|0[1-8]\d{{1,3}}[\-\u2010-\u2015]\d{{3,4}}(?:[\-\u2010-\u2015]?\d{{3,4}})?"
    rf"|0[1-8]\d{{1,3}}[ \t]\d{{6,8}}"
    rf")(?![\w])"
)
# 3) Bare 10-digit mobile numbers starting with 6-9 (filtered to avoid fiscal rupee amounts,
# decimal fractions, and tender/order/reference IDs, while catching Mob.9876543210 / Ph.9811223344).
_PHONE_BARE_RE = re.compile(r"(?<![\w₹])(?<!\d\.)([6-9]\d{9})(?![\w])")
_PHONE_BARE_SPLIT_RE = re.compile(
    rf"(?<![\w])("
    rf"[6-9]\d{{4}}{_SEP}\d{{5}}"
    rf"|[6-9]\d{{2}}{_SEP}\d{{3}}{_SEP}\d{{4}}"
    rf"|[6-9]\d{{3}}{_SEP}\d{{3}}{_SEP}\d{{3}}"
    rf"|[6-9]\d{{2}}\.\d{{3}}\.\d{{4}}"
    rf"|[6-9]\d{{3}}\.\d{{3}}\.\d{{3}}"
    rf"|[6-9]\d{{4}}\.\d{{5}}"
    rf")(?![\w])"
)
# 4) Phone numbers with an explicit contact/phone label glued directly onto the digits
# (e.g. Mob9876543210, Phone9876543210, contact_9876543210, tel__9876543210) while keeping
# unrelated alphanumeric IDs, hex digests, and round fiscal figures untouched.
_PHONE_GLUED_LABEL_RE = re.compile(
    rf"(?i)(\b(?:phone|mobile|mob|tel|telephone|ph|cell|contact|call|helpline|whatsapp)"
    rf"(?:_*no\.?|_*num(?:ber)?)?_*)"
    rf"((?:\(\+?91\){_PHONE_DOT_SEP}?|\+?91{_PHONE_DOT_SEP}?|0)?"
    rf"(?:[6-9]\d{{4}}{_PHONE_DOT_SEP}?\d{{5}}|[6-9]\d{{2}}{_PHONE_DOT_SEP}\d{{3}}{_PHONE_DOT_SEP}\d{{4}}"
    rf"|[6-9]\d{{3}}{_PHONE_DOT_SEP}\d{{3}}{_PHONE_DOT_SEP}\d{{3}}))(?![\w])"
)
_PHONE_CONTEXT_CUE_RE = re.compile(
    r"\b(?:phone|mobile|mob|tel|telephone|fax|contact|call|helpline|whatsapp)\b",
    re.IGNORECASE,
)
_PHONE_PREFIX_CUE_RE = re.compile(
    r"\b(?:phone|mobile|mob|tel|telephone|cell|contact|call|helpline|whatsapp)"
    r"(?:\s*(?:no\.?|number|#))?\s*[:=\-\u2010-\u2015]?\s*$",
    re.IGNORECASE,
)
_BARE_PHONE_NON_PHONE_PREFIX_RE = re.compile(
    r"(?:"
    r"(?:₹|inr|rs\.?|rupees|usd|\$|amount|value|budget|spend|crore|lakh|cost|"
    r"allocated|allocation|sanctioned|outlay|expenditure|revenue|estimate|disbursed|"
    r"released|grant|worth|total|sum|payable|paid|fund(?:s|ed|ing)?)"
    r"(?:\s*(?:of|is|was|=|:|\-|₹|rs\.?|inr))*"
    r"|\b(?:tender|order|ref(?:erence)?|contract|work|case|voucher|challan|bill|invoice|"
    r"receipt|file|memo|docket|nit|ifb|po|wo|boq|gem|ocid|sanction|notification|gazette|"
    r"advt|advertisement|scheme|project|grant|document|record|row|para|paragraph|item|lot|"
    r"serial|sr\.?|sl\.?|batch|transaction|txn|utr|rrn|arn|crn|cin|din|tan|tin|grn)"
    r"(?:\s*(?:id|no\.?|number|code|ref\.?|#))?"
    r")\s*[:=#\-\u2010-\u2015]?\s*$",
    re.IGNORECASE,
)
_AADHAAR_CONTEXT_CUE_RE = re.compile(r"\b(?:aadhaar|aadhar|uidai)\b|आधार", re.IGNORECASE)


def _is_statistical_table_digits(
    text: str,
    start: int,
    end: int,
    matched: str,
    cue_re: re.Pattern[str],
) -> bool:
    """Recognize numeric table rows, excluding the candidate match itself and date/time tokens."""
    if not any(ch.isspace() for ch in matched) or any(
        ch in _AADHAAR_NONSPACE_SEPS for ch in matched
    ):
        return False
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    end_idx = len(text) if line_end == -1 else line_end
    line = text[line_start:end_idx]
    if cue_re.search(line):
        return False
    before_on_line = text[line_start:start]
    after_on_line = text[end:end_idx]
    # A printed police budget total can have just four cells: its major head
    # followed by three amounts. Keep this exception specific to that layout.
    if cue_re is _PHONE_CONTEXT_CUE_RE and re.fullmatch(
        r"[ \t]*(?:(?:Grand[ \t]+)?Total[ \t]+(?:2055|4055)|(?:2055|4055)[ \t]+Police)"
        r"(?:[ \t]+\d[\d,.]*){3}[ \t]*", line, re.IGNORECASE
    ):
        return True
    # Exclude dates/timestamps and the candidate match span itself when counting surrounding columns.
    before_masked = _DATE_OR_TIME_RE.sub(" <DT> ", before_on_line)
    after_masked = _DATE_OR_TIME_RE.sub(" <DT> ", after_on_line)
    number_before = bool(re.search(r"(?<![A-Za-z0-9/<])\d+\s+$", before_masked))
    number_after = bool(re.match(r"^\s+\d+(?![A-Za-z0-9/>])", after_masked))
    if not (number_before or number_after):
        return False
    surrounding_numbers = len(_NUMBER_TOKEN_RE.findall(before_masked)) + len(_NUMBER_TOKEN_RE.findall(after_masked))
    # A 3-group candidate (e.g. "601 131 8265") flanked on BOTH sides in a >=6-column stats row
    # has >= 3 surrounding numbers; a 2-group or one-sided candidate requires >= 4 surrounding numbers.
    if number_before and number_after and len(matched.split()) >= 3:
        return surrounding_numbers >= 3
    return surrounding_numbers >= 4

# Email addresses — linear-time anchored pattern (prevents O(N^2) backtracking ReDoS while
# still matching sentence-ending emails such as "Contact rahul.sharma@gmail.com.").
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?![A-Za-z0-9-]|(?:\.[A-Za-z0-9-]))"
)

# Sensitive structured-record keys whose bare digit/string values are scrubbed even without inline labels.
_SENSITIVE_BANK_ACCT_KEYS = frozenset(
    {
        "bank_account",
        "bank_account_no",
        "bank_account_number",
        "account_no",
        "account_number",
        "acct_no",
        "acct_number",
        "beneficiary_account",
        "beneficiary_account_no",
        "beneficiary_account_number",
    }
)
_SENSITIVE_PHONE_KEYS = frozenset(
    {
        "phone",
        "phone_no",
        "phone_number",
        "mobile",
        "mobile_no",
        "mobile_number",
        "contact_phone",
        "personal_phone",
    }
)
_SENSITIVE_AADHAAR_KEYS = frozenset({"aadhaar", "aadhar", "aadhaar_no", "aadhaar_number", "uidai"})
_SENSITIVE_PAN_KEYS = frozenset({"pan", "pan_no", "pan_number", "personal_pan"})
_SENSITIVE_PASSPORT_KEYS = frozenset({"passport", "passport_no", "passport_number"})
_SENSITIVE_VOTER_KEYS = frozenset({"epic", "epic_no", "voter_id", "voter_id_no", "voter_id_number"})
_SENSITIVE_DL_KEYS = frozenset({"driving_licence", "driving_license", "dl_no", "dl_number"})
_SENSITIVE_CARD_KEYS = frozenset({"card_no", "card_number", "credit_card", "debit_card", "payment_card"})
_SENSITIVE_UPI_KEYS = frozenset({"upi", "upi_id", "vpa"})
_ALL_SENSITIVE_FIELD_KEYS = (
    _SENSITIVE_BANK_ACCT_KEYS
    | _SENSITIVE_PHONE_KEYS
    | _SENSITIVE_AADHAAR_KEYS
    | _SENSITIVE_PAN_KEYS
    | _SENSITIVE_PASSPORT_KEYS
    | _SENSITIVE_VOTER_KEYS
    | _SENSITIVE_DL_KEYS
    | _SENSITIVE_CARD_KEYS
    | _SENSITIVE_UPI_KEYS
)

# Clearly non-PII numeric/financial/statistical keys whose integer values are never misclassified as phone/Aadhaar.
_NON_PII_NUMERIC_KEYS = frozenset(
    {
        "amount",
        "value",
        "budget",
        "spend",
        "cost",
        "outlay",
        "allocation",
        "expenditure",
        "revenue",
        "estimate",
        "actual",
        "be",
        "re",
        "total",
        "subtotal",
        "sum",
        "count",
        "size",
        "length",
        "bytes",
        "timestamp",
        "epoch",
        "numerator",
        "denominator",
        "population",
        "enrolment",
        "enrollment",
        "candidates",
        "voters",
        "schools",
        "teachers",
        "students",
        "beds",
        "seats",
        "rows",
        "pages",
        "page",
        "offset",
        "limit",
        "id",
        "task_id",
        "finding_id",
        "mission_id",
        "agent_id",
        "run_id",
        "lease_id",
        "event_id",
        "github_user_id",
        "tender_id",
        "award_id",
        "contract_id",
        "work_id",
        "scheme_id",
        "record_id",
        "row_id",
        "doc_id",
        "document_id",
        "project_id",
        "sponsor_id",
        "pid",
        "port",
        "status_code",
        "http_status",
        "retry_count",
        "duration_ms",
        "year",
        "days",
        "months",
        "quantity",
        "qty",
    }
)
# Explicit currency / rate / duration / size suffixes that identify financial or statistical
# measurements even when the key mentions a domain term like "mobile" or "aadhaar"
# (e.g. mobile_tower_budget_inr, aadhaar_seeding_pct).
_EXPLICIT_MEASURE_NUMERIC_SUFFIXES = (
    "_inr",
    "_rupees",
    "_rs",
    "_crore",
    "_cr",
    "_lakh",
    "_lakhs",
    "_usd",
    "_amt",
    "_amount",
    "_cost",
    "_price",
    "_budget",
    "_spend",
    "_outlay",
    "_exposure",
    "_pct",
    "_percent",
    "_ratio",
    "_rate",
    "_share",
    "_days",
    "_months",
    "_years",
    "_year",
    "_ms",
    "_sec",
    "_seconds",
    "_bytes",
)
# Generic/ambiguous structural suffixes that must NOT exempt keys carrying sensitive PII stems
# (e.g. aadhaar_index, mobile_index, ph_count, uid_index, cell_id).
_AMBIGUOUS_NUMERIC_SUFFIXES = (
    "_value",
    "_total",
    "_sum",
    "_count",
    "_cnt",
    "_qty",
    "_score",
    "_rank",
    "_index",
    "_ts",
    "_timestamp",
    "_size",
    "_len",
    "_length",
    "_rows",
    "_pages",
)
_NON_PII_NUMERIC_SUFFIXES = _EXPLICIT_MEASURE_NUMERIC_SUFFIXES + _AMBIGUOUS_NUMERIC_SUFFIXES

# Official generic public-office mailboxes on .gov.in / .nic.in that are public statutory contacts.
_OFFICIAL_ROLE_LOCAL_PARTS = frozenset(
    {
        "cpio",
        "pio",
        "rti",
        "rticell",
        "rti-cell",
        "vigilance",
        "nodal",
        "info",
        "helpdesk",
        "support",
        "office",
    }
)

# Official statutory acts and public anti-corruption / vigilance agency names exempted
# from BNS Sec 356 accusatory-term linting so lawful citations never falsely trigger.
_NEUTRAL_STATUTORY_EXEMPTIONS_RE = re.compile(
    r"\b(?:"
    r"prevention\s+of\s+corruption(?:\s+\(amendment\))?\s+act(?:,?\s*\d{4})?"
    r"|serious\s+fraud\s+investigation\s+office"
    r"|anti[\s\-]+corruption\s+(?:bureau|branch|wing|unit|cell|commission|department|directorate|vigilance|ombudsman)"
    r"|central\s+vigilance\s+commission"
    r"|economic\s+offences?\s+wing"
    r"|vigilance\s+and\s+anti[\s\-]+corruption(?:\s+(?:bureau|directorate))?"
    r"|directorate\s+of\s+vigilance\s+and\s+anti[\s\-]+corruption"
    r"|special\s+court\s+for\s+(?:prevention\s+of\s+)?corruption"
    r"|state\s+anti[\s\-]+corruption\s+bureau"
    r"|fraud\s+risk\s+management"
    r"|anti[\s\-]+fraud\s+(?:cell|unit|wing|policy|guidelines|framework|mechanism)"
    r"|anti[\s\-]+theft"
    r")\b",
    re.IGNORECASE,
)

# UTS#39 skeleton subset mapping Cyrillic, Greek, and Latin confusable homoglyphs to ASCII.
_CONFUSABLE_HOMOGLYPH_TABLE = str.maketrans(
    {
        # Cyrillic lowercase & uppercase
        "\u0430": "a", "\u0410": "A",  # а / А
        "\u0432": "b", "\u0412": "B",  # в / В
        "\u0441": "c", "\u0421": "C",  # с / С
        "\u0501": "d", "\u0500": "D",  # ԁ / Ԁ
        "\u0435": "e", "\u0415": "E",  # е / Е
        "\u0451": "e", "\u0401": "E",  # ё / Ё
        "\u04bb": "h", "\u04ba": "H",  # һ / Һ
        "\u043d": "h", "\u041d": "H",  # н / Н
        "\u0456": "i", "\u0406": "I",  # і / І
        "\u0457": "i", "\u0407": "I",  # ї / Ї
        "\u0458": "j", "\u0408": "J",  # ј / Ј
        "\u043a": "k", "\u041a": "K",  # к / К
        "\u04cf": "l", "\u04c0": "I",  # ӏ / Ӏ
        "\u043c": "m", "\u041c": "M",  # м / М
        "\u043e": "o", "\u041e": "O",  # о / О
        "\u0440": "p", "\u0420": "P",  # р / Р
        "\u0455": "s", "\u0405": "S",  # ѕ / Ѕ
        "\u0442": "t", "\u0422": "T",  # т / Т
        "\u0443": "y", "\u0423": "Y",  # у / У
        "\u0445": "x", "\u0425": "X",  # х / Х
        "\u0475": "v", "\u0474": "V",  # ѵ / Ѵ
        "\u051d": "w", "\u051c": "W",  # ԝ / Ԝ
        # Greek lowercase & uppercase
        "\u03b1": "a", "\u0391": "A",  # α / Α
        "\u03b2": "b", "\u0392": "B",  # β / Β
        "\u03b5": "e", "\u0395": "E",  # ε / Ε
        "\u03b6": "z", "\u0396": "Z",  # ζ / Ζ
        "\u03b7": "n", "\u0397": "H",  # η / Η
        "\u03b9": "i", "\u0399": "I",  # ι / Ι
        "\u03ba": "k", "\u039a": "K",  # κ / Κ
        "\u03bc": "m", "\u039c": "M",  # μ / Μ
        "\u03bd": "n", "\u039d": "N",  # ν / Ν
        "\u03bf": "o", "\u039f": "O",  # ο / Ο
        "\u03c1": "p", "\u03a1": "P",  # ρ / Ρ
        "\u03c2": "s", "\u03f2": "c", "\u03f9": "C",  # ς / ϲ / Ϲ
        "\u03c4": "t", "\u03a4": "T",  # τ / Τ
        "\u03c5": "u", "\u03a5": "Y",  # υ / Υ
        "\u03c7": "x", "\u03a7": "X",  # χ / Χ
        # Latin confusables not decomposed by NFKD
        "\u0131": "i",  # dotless ı
        "\u017f": "s",  # long ſ
        "\u00f8": "o", "\u00d8": "O",
        "\u0111": "d", "\u0110": "D",
        "\u0142": "l", "\u0141": "L",
        "\u0261": "g",
    }
)
_INTRAWORD_PUNCT_SPLIT_RE = re.compile(r"(?<=[A-Za-z])[.\-_*·•]+(?=[A-Za-z])")

# Defamatory / accusatory patterns prohibited under BNS Sec 356 journalistic neutrality rules.
# Uses letter-only lookarounds (?<![a-z])/(?![a-z]) so digit/underscore compounds (e.g. fraud2025, mega_scam)
# cannot evade matching after NFKD normalization, Mn/Cf stripping, homoglyph mapping, and split collapsing.
_FORBIDDEN_TERM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("scam", re.compile(r"(?<![a-z])scam(?:s|med|ming|mer|mers)?(?![a-z])", re.IGNORECASE)),
    ("corrupt", re.compile(r"(?<![a-z])corrupt(?:s|ed|ing|ly|ive)?(?![a-z])", re.IGNORECASE)),
    ("corruption", re.compile(r"(?<![a-z])corruption(?![a-z])", re.IGNORECASE)),
    ("bribe", re.compile(r"(?<![a-z])brib(?:e|es|ed|ing|er|ers|ery)(?![a-z])", re.IGNORECASE)),
    ("fraud", re.compile(r"(?<![a-z])fraud(?:s|ulent|ulently|ster|sters)?(?![a-z])", re.IGNORECASE)),
    ("kickback", re.compile(r"(?<![a-z])kickback(?:s)?(?![a-z])", re.IGNORECASE)),
    ("guilty", re.compile(r"(?<![a-z])guilty(?![a-z])", re.IGNORECASE)),
    ("stolen", re.compile(r"(?<![a-z])(?:stol(?:e|en)|steal(?:s|ing)?|theft(?:s)?)(?![a-z])", re.IGNORECASE)),
    ("rigged", re.compile(r"(?<![a-z])rigg(?:ed|ing)(?![a-z])", re.IGNORECASE)),
    ("crook", re.compile(r"(?<![a-z])crook(?:s|ed|edly)?(?![a-z])", re.IGNORECASE)),
    ("loot", re.compile(r"(?<![a-z])loot(?:s|ed|ing|er|ers)?(?![a-z])", re.IGNORECASE)),
    ("embezzl", re.compile(r"(?<![a-z])embezzl(?:e|es|ed|ing|er|ers|ement|ements)(?![a-z])", re.IGNORECASE)),
    ("siphon", re.compile(r"(?<![a-z])siphon(?:ed|ing)(?![a-z])", re.IGNORECASE)),
    ("collusion", re.compile(r"(?<![a-z])(?:collud(?:e|es|ed|ing)|collusi(?:on|ve|vely))(?![a-z])", re.IGNORECASE)),
)

# Blocked hostnames & suffixes for SSRF / safe public URL validation.
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
        "100.100.100.200",
        "0.0.0.0",
    }
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_NAT64_WELL_KNOWN_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NON_CANONICAL_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def is_public_ip_address(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only when an IP address is strictly globally routable."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _NAT64_WELL_KNOWN_PREFIX:
        embedded_v4 = ipaddress.IPv4Address(ip_obj.packed[-4:])
        return is_public_ip_address(embedded_v4)
    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def validate_safe_http_url(
    url: Any,
    *,
    require_https: bool = True,
    allow_private: bool = False,
    max_length: int = 2048,
) -> str:
    """Validate and return a clean HTTP(S) URL rejecting dangerous schemes, credentials, and private hosts."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string.")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("URL must not be empty.")
    if len(cleaned) > max_length:
        raise ValueError(f"URL exceeds maximum length of {max_length} characters.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("URL must not contain whitespace or control characters.")

    parsed = urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    allowed_schemes = {"https"} if require_https else {"https", "http"}
    if scheme not in allowed_schemes:
        expected = "https://" if require_https else "http:// or https://"
        raise ValueError(f"URL must use {expected} (got {scheme or 'missing scheme'}).")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("URL must not embed username/password credentials.")

    raw_host = parsed.hostname or ""
    if "%" in raw_host or ("[" in parsed.netloc and "%" in parsed.netloc.split("]", 1)[0]):
        raise ValueError("URL must not contain an IPv6 zone identifier.")

    host = raw_host.strip().lower().rstrip(".")
    if not host:
        raise ValueError("URL must include a valid hostname.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"URL has an invalid port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("URL port is out of range.")

    if not allow_private:
        if host in _BLOCKED_HOSTNAMES or host.endswith((".localhost", ".local", ".internal", ".arpa")):
            raise ValueError(f"Blocked internal/private hostname: {host!r}")
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            # Reject non-canonical IPv4 literals (decimal 2130706433, hex 0x7f000001, shorthand 127.1, octal).
            if _NON_CANONICAL_IPV4_RE.match(host):
                raise ValueError(f"Non-canonical numeric host rejected: {host!r}")
            labels = host.split(".")
            if len(labels) < 2 or not all(_DNS_LABEL_RE.match(lbl) for lbl in labels):
                raise ValueError(f"Invalid public hostname: {host!r}")
            if labels[-1].isdigit():
                raise ValueError(f"Numeric TLD hostname rejected: {host!r}")
        else:
            if not is_public_ip_address(ip_obj):
                raise ValueError(f"Blocked non-public IP address: {host!r}")

    return cleaned


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula triggers (=, +, -, @, tab, CR/LF) in exported CSV cells."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return "0"
        return str(value)
    text = str(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    stripped = text.lstrip(" \t\r\n\x00\x0b\x0c")
    if stripped and stripped[0] in _CSV_FORMULA_PREFIXES:
        return f"'{text}"
    if text and text[0] in ("\t", "\r", "\n"):
        return f"'{text}"
    return text


def escape_like(value: str) -> str:
    """Escape SQL LIKE wildcard characters (\\, %, _) for use with ESCAPE '\\\\'."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def parse_finite_float(
    value: Any,
    *,
    field: str = "value",
    min_value: float | None = 0.0,
    max_value: float | None = 1e14,
    default: float | None = None,
) -> float:
    """Strictly parse a finite bounded float, rejecting bool, NaN, Infinity, and out-of-range values."""
    if value is None or value == "":
        if default is not None:
            return default
        raise ValueError(f"{field} is required.")
    if isinstance(value, bool):
        raise ValueError(f"{field} must be a finite number, not a boolean.")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a valid finite number.") from exc
    if not math.isfinite(parsed):
        raise ValueError(f"{field} must be finite (NaN/Infinity not allowed).")
    if min_value is not None and parsed < min_value:
        raise ValueError(f"{field} must be >= {min_value}.")
    if max_value is not None and parsed > max_value:
        raise ValueError(f"{field} must be <= {max_value}.")
    return parsed


def parse_bounded_int(
    value: Any,
    *,
    field: str = "value",
    min_value: int = 0,
    max_value: int = 10_000_000,
    default: int | None = None,
) -> int:
    """Strictly parse a bounded integer, rejecting bool, NaN/Infinity, and overflow values."""
    if value is None or value == "":
        if default is not None:
            return default
        raise ValueError(f"{field} is required.")
    if isinstance(value, bool):
        raise ValueError(f"{field} must be an integer, not a boolean.")
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise ValueError(f"{field} must be a finite integer.")
        parsed = int(value)
    elif isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            if default is not None:
                return default
            raise ValueError(f"{field} is required.")
        try:
            parsed = int(cleaned)
        except ValueError:
            try:
                flt = float(cleaned)
            except ValueError as exc:
                raise ValueError(f"{field} must be an integer.") from exc
            if not math.isfinite(flt) or not flt.is_integer():
                raise ValueError(f"{field} must be a finite integer.")
            parsed = int(flt)
    else:
        raise ValueError(f"{field} must be an integer.")
    if parsed < min_value or parsed > max_value:
        raise ValueError(f"{field} must be between {min_value} and {max_value}.")
    return parsed


def _normalize_for_lint(text: str) -> str:
    """Apply NFKD normalization, strip Mn/Cf/Cc characters, map homoglyphs, and exempt official statutory names."""
    normalized = unicodedata.normalize("NFKD", text or "")
    stripped = "".join(
        ch
        for ch in normalized
        if unicodedata.category(ch) not in {"Mn", "Cf", "Cc"} or ch in ("\n", "\t", " ")
    )
    mapped = stripped.translate(_CONFUSABLE_HOMOGLYPH_TABLE)
    return _NEUTRAL_STATUTORY_EXEMPTIONS_RE.sub(" ", mapped)


def _to_ascii_digits(text: str, *, sep_re: re.Pattern[str] = _DASH_SEP_RE) -> str | None:
    """Translate Unicode Nd decimal digits to ASCII, strip separators, and reject non-ASCII digits (e.g. No ², ₄)."""
    if not isinstance(text, str) or not text:
        return None
    if not text.isascii():
        digit_table, _ = _unicode_digit_tables()
        text = text.translate(digit_table)
    digits = sep_re.sub("", text)
    if not digits or not (digits.isascii() and digits.isdigit()):
        return None
    return digits


def verhoeff_validate(number: str) -> bool:
    """Return True if a decimal digit string passes the Verhoeff checksum algorithm."""
    digits = _to_ascii_digits(number)
    if digits is None:
        return False
    checksum = 0
    for idx, ch in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][int(ch)]]
    return checksum == 0


def verhoeff_generate_check_digit(partial_digits: str) -> str:
    """Compute the Verhoeff check digit for a partial numeric string."""
    digits = _to_ascii_digits(partial_digits)
    if digits is None:
        raise ValueError("partial_digits must contain only numeric digits")
    checksum = 0
    for idx, ch in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[checksum])


def luhn_validate(number: str) -> bool:
    """Return True if a 13-19 digit ASCII payment-card number passes the Luhn mod-10 checksum."""
    digits = _to_ascii_digits(number)
    if digits is None or not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_valid_aadhaar(candidate: str) -> bool:
    digits = _to_ascii_digits(candidate, sep_re=_AADHAAR_STRIP_SEP_RE)
    if digits is None or len(digits) != 12:
        return False
    if digits[0] in ("0", "1"):
        return False
    # Reject trivial repeated digits like 222222222222 (cannot pass Verhoeff anyway, belt & suspenders).
    if len(set(digits)) == 1:
        return False
    return verhoeff_validate(digits)


def _record_redaction(redactions: list[str], tag: str) -> None:
    if tag not in redactions:
        redactions.append(tag)


_DIGIT_TRANSLATION: dict[int, str] | None = None
_FORMAT_CHAR_RE: re.Pattern[str] | None = None
_NUMBER_TOKEN_RE = re.compile(r"\b\d+\b")
_DASH_CHARS = "-\u2010\u2011\u2012\u2013\u2014\u2015"


def _unicode_digit_tables() -> tuple[dict[int, str], re.Pattern[str]]:
    """Non-ASCII Nd digits + fullwidth ASCII -> ASCII table, and Cf/Mn invisible-char regex (built once)."""
    global _DIGIT_TRANSLATION, _FORMAT_CHAR_RE
    if _DIGIT_TRANSLATION is None or _FORMAT_CHAR_RE is None:
        digits: dict[int, str] = {}
        drop_points: list[int] = []
        # Fullwidth ASCII forms (U+FF01..U+FF5E: ＠, ．, ＋, －, ＿, Ａ-Ｚ, ａ-ｚ, ０-９) map 1-to-1 to ASCII.
        for code_point in range(0xFF01, 0xFF5F):
            digits[code_point] = chr(code_point - 0xFEE0)
        for code_point in range(0x80, sys.maxunicode + 1):
            ch = chr(code_point)
            category = unicodedata.category(ch)
            if category == "Nd":
                digits[code_point] = str(unicodedata.decimal(ch))
            elif category in {"Cf", "Mn"}:
                drop_points.append(code_point)
        # Compress contiguous code-point runs into character ranges for compact, fast regex compilation.
        ranges: list[str] = []
        if drop_points:
            run_start = run_end = drop_points[0]
            for cp in drop_points[1:]:
                if cp == run_end + 1:
                    run_end = cp
                else:
                    ranges.append(
                        re.escape(chr(run_start))
                        if run_start == run_end
                        else f"{re.escape(chr(run_start))}-{re.escape(chr(run_end))}"
                    )
                    run_start = run_end = cp
            ranges.append(
                re.escape(chr(run_start))
                if run_start == run_end
                else f"{re.escape(chr(run_start))}-{re.escape(chr(run_end))}"
            )
        _FORMAT_CHAR_RE = re.compile("[" + "".join(ranges) + "]")
        _DIGIT_TRANSLATION = digits
    return _DIGIT_TRANSLATION, _FORMAT_CHAR_RE


def _build_normalized_views(text: str) -> tuple[str, tuple[str, list[int], list[int]] | None]:
    """Return ``(nd_translated, dropped_cf_view)`` for Unicode Nd digit & Cf invisible-char matching."""
    if text.isascii():
        return text, None
    digit_table, format_re = _unicode_digit_tables()
    keep = text.translate(digit_table)  # one ASCII digit per non-ASCII digit: positions are unchanged
    dropped: tuple[str, list[int], list[int]] | None = None
    if format_re.search(keep):
        parts: list[str] = []
        view_starts: list[int] = []
        orig_starts: list[int] = []
        pos = view_len = 0
        for m in format_re.finditer(keep):
            if m.start() > pos:
                parts.append(keep[pos : m.start()])
                view_starts.append(view_len)
                orig_starts.append(pos)
                view_len += m.start() - pos
            pos = m.end()
        if pos < len(keep):
            parts.append(keep[pos:])
            view_starts.append(view_len)
            orig_starts.append(pos)
        dropped = ("".join(parts), view_starts, orig_starts)
    return keep, dropped


def _map_dropped_span(
    a: int,
    b: int,
    view_starts: list[int],
    orig_starts: list[int],
) -> tuple[int, int]:
    if a >= b or not view_starts:
        return (0, 0)

    def _one(i: int) -> int:
        seg = bisect_right(view_starts, i) - 1
        return orig_starts[seg] + (i - view_starts[seg])

    return _one(a), _one(b - 1) + 1


def _replace_spans_with_views(
    text: str,
    pattern: re.Pattern[str],
    replacement: str,
    *,
    group: int = 0,
    predicate: Callable[[re.Match[str], str], bool] | None = None,
) -> tuple[str, bool]:
    """Match ``pattern`` on Nd-translated and Cf-stripped views, replacing matched spans in ``text``."""
    keep, dropped = _build_normalized_views(text)
    spans: set[tuple[int, int]] = set()
    for m in pattern.finditer(keep):
        if predicate is not None and not predicate(m, keep):
            continue
        s, e = m.span(group)
        if s < e:
            spans.add((s, e))
    if dropped is not None:
        d_view, v_starts, o_starts = dropped
        for m in pattern.finditer(d_view):
            if predicate is not None and not predicate(m, d_view):
                continue
            s, e = m.span(group)
            if s < e:
                spans.add(_map_dropped_span(s, e, v_starts, o_starts))
    if not spans:
        return text, False
    pieces: list[str] = []
    last = 0
    for start, end in sorted(spans):
        if start < last:
            last = max(last, end)
            continue
        pieces.append(text[last:start])
        pieces.append(replacement)
        last = end
    pieces.append(text[last:])
    return "".join(pieces), True


def _normalize_pii_scalar(val: Any) -> str:
    """Normalize structured field values by stripping NUL/Cf characters and translating Unicode Nd digits."""
    if isinstance(val, float) and math.isfinite(val) and val.is_integer():
        raw = str(int(val))
    else:
        raw = str(val)
    raw = raw.replace("\x00", "").strip()
    if not raw or raw.isascii():
        return raw
    digit_table, format_re = _unicode_digit_tables()
    return format_re.sub("", raw.translate(digit_table)).strip()


_SENSITIVE_NUMERIC_KEY_TOKENS = frozenset(
    {
        "aadhaar",
        "aadhar",
        "uidai",
        "uid",
        "phone",
        "mobile",
        "mob",
        "ph",
        "cell",
        "tel",
        "telephone",
        "whatsapp",
        "contact",
        "helpline",
    }
)


def _is_non_pii_numeric_key(key: str) -> bool:
    norm = re.sub(r"[^a-z0-9]+", "_", key.replace("\x00", "").strip().lower()).strip("_")
    if not norm:
        return False
    # Explicit currency/unit/percentage/duration keys (e.g. mobile_tower_budget_inr) are never personal PII.
    if norm.endswith(_EXPLICIT_MEASURE_NUMERIC_SUFFIXES):
        return True
    if set(norm.split("_")) & _SENSITIVE_NUMERIC_KEY_TOKENS:
        return False
    if norm in _NON_PII_NUMERIC_KEYS:
        return True
    return norm.endswith(_AMBIGUOUS_NUMERIC_SUFFIXES)


def _scrub_pii_int(val: int, redactions: list[str]) -> tuple[bool, Any]:
    if 200_000_000_000 <= val <= 999_999_999_999:
        if _is_valid_aadhaar(str(val)):
            _record_redaction(redactions, "aadhaar")
            return True, "[REDACTED_AADHAAR]"
    if 6_000_000_000 <= val <= 9_999_999_999:
        if not str(val).endswith("00000"):
            _record_redaction(redactions, "phone")
            return True, "[REDACTED_PHONE]"
    if 916_000_000_000 <= val <= 919_999_999_999:
        if not str(val).endswith("00000"):
            _record_redaction(redactions, "phone")
            return True, "[REDACTED_PHONE]"
    return False, val


def _aadhaar_spans(text: str, skip_spans: list[tuple[int, int]]) -> tuple[list[tuple[int, int]], bool]:
    """Spans of ``text`` holding valid Aadhaar numbers to redact, and whether any was kept as a table column.

    Matching runs on two views of the text with the same positions as ``text`` where possible: one with
    non-ASCII digits/fullwidth forms read as ASCII (invisible format/combining characters still separate
    numbers, as before), and one that also drops Cf/Mn characters. The numeric-table exemption excludes
    tokens inside Aadhaar candidates and date/time spans so the result is order-independent and immune to
    self-counting bypasses.
    """
    keep, dropped = _build_normalized_views(text)

    if dropped is None and _AADHAAR_CANDIDATE_RE.search(keep) is None:
        return [], False  # nearly every string: no 12-digit candidate at all

    cue_present = bool(_AADHAAR_CONTEXT_CUE_RE.search(keep)) or (
        dropped is not None and bool(_AADHAAR_CONTEXT_CUE_RE.search(dropped[0]))
    )

    found: set[tuple[int, int]] = set()

    def _collect(view: str, to_orig: Any) -> None:
        for m in _AADHAAR_CANDIDATE_RE.finditer(view):
            matched_str = m.group(1)
            # URL percent-escapes like "%20" immediately before digits (e.g. "LDCE,%202022_311224.pdf")
            # contribute hex escape digits rather than leading Aadhaar digits.
            if m.start(1) > 0 and view[m.start(1) - 1] == "%":
                continue
            if not _is_valid_aadhaar(matched_str):
                continue
            if not cue_present:
                # Single-dot 6.6 looks like a decimal number unless an Aadhaar cue is present.
                if matched_str.count(".") == 1 and re.fullmatch(r"\d{6}\.\d{6}", matched_str):
                    continue
                # Preserve valid IPv4 literals (4 dot-separated octets 0-255) when no Aadhaar cue is present.
                if matched_str.count(".") == 3:
                    parts = matched_str.split(".")
                    if len(parts) == 4 and all(p.isascii() and p.isdigit() and 0 <= int(p) <= 255 for p in parts):
                        continue
                # Preserve comma-grouped currency / financial figures when no Aadhaar cue is present.
                if "," in matched_str:
                    prefix = view[max(0, m.start(1) - 36) : m.start(1)]
                    suffix = view[m.end(1) : m.end(1) + 24]
                    if _FINANCIAL_PREFIX_RE.search(prefix) or _CURRENCY_UNIT_SUFFIX_RE.search(suffix):
                        continue
            start, end = to_orig(*m.span(1))
            if any(s0 <= start and end <= s1 for s0, s1 in skip_spans):
                continue
            found.add((start, end))

    _collect(keep, lambda a, b: (a, b))
    if dropped is not None:
        view, view_starts, orig_starts = dropped
        _collect(view, lambda a, b: _map_dropped_span(a, b, view_starts, orig_starts))
    if not found:
        return [], False
    candidates = sorted(found)
    if cue_present:  # an Aadhaar label anywhere (e.g. a column header) means no row is a plain statistics row
        return candidates, False

    tokens = [(m.start(), m.end()) for m in _NUMBER_TOKEN_RE.finditer(keep)]
    token_starts = [t[0] for t in tokens]
    excluded = [False] * len(tokens)
    for start, end in candidates:
        for i in range(bisect_left(token_starts, start), bisect_left(token_starts, end)):
            excluded[i] = True
    for dm in _DATE_OR_TIME_RE.finditer(keep):
        d_start, d_end = dm.span()
        for i in range(bisect_left(token_starts, d_start), bisect_left(token_starts, d_end)):
            excluded[i] = True
    plain_prefix = [0]
    for is_excluded in excluded:
        plain_prefix.append(plain_prefix[-1] + (0 if is_excluded else 1))
    newlines = [m.start() for m in re.finditer("\n", keep)]

    redact: list[tuple[int, int]] = []
    kept_any = False
    for start, end in candidates:
        span_text = keep[start:end]
        if _WHITESPACE_RE.search(span_text) is None or _AADHAAR_NONSPACE_SEP_RE.search(span_text) is not None:
            redact.append((start, end))
            continue
        nl = bisect_left(newlines, start)
        line_start = newlines[nl - 1] + 1 if nl > 0 else 0
        nl_end = bisect_left(newlines, end)
        line_end = newlines[nl_end] if nl_end < len(newlines) else len(keep)
        first = bisect_left(token_starts, line_start)
        last = bisect_left(token_starts, line_end)
        own_first = bisect_left(token_starts, start)
        own_last = bisect_left(token_starts, end)
        # Count ONLY surrounding non-candidate, non-date numeric tokens on the line.
        surrounding_numbers = plain_prefix[last] - plain_prefix[first]
        before = own_first - 1
        after = own_last
        number_before = (
            before >= first
            and not excluded[before]
            and keep[tokens[before][1] : start].isspace()
        )
        number_after = (
            after < last
            and not excluded[after]
            and keep[end : tokens[after][0]].isspace()
        )
        if (number_before and number_after and surrounding_numbers >= 4) or (
            (number_before or number_after) and surrounding_numbers >= 5
        ):
            kept_any = True
            continue
        redact.append((start, end))
    return redact, kept_any


def scrub_pii(text: str) -> tuple[str, list[str]]:
    """Scrub personal Indian PII from text per DPDP Act 2023 & Aadhaar Act 2016.

    Redacts:
    - Luhn-validated 13-19 digit payment card numbers
    - 12-digit Aadhaar numbers validated by the Verhoeff checksum (standard & alternate groupings)
    - Standalone 10-character Indian PAN numbers (preserving 15-char GSTINs, 21-char CINs, and mixed-case words)
    - Indian bank IFSC codes and associated bank account numbers
    - Personal email addresses including fullwidth '＠' (preserving generic .gov.in/.nic.in CPIO/RTI role mailboxes)
    - UPI Virtual Payment Addresses (VPAs)
    - Indian Passports, Voter EPIC IDs (contextual), and Driving Licences
    - Indian mobile numbers and STD landlines (preserving financial amounts and reference IDs)

    Returns ``(redacted_text, redaction_categories)``.
    """
    if not text:
        return text, []

    if "\x00" in text:
        text = text.replace("\x00", "")
        if not text:
            return text, []

    cleaned, redactions, kept_table_numbers = _scrub_pii_once(text)
    if not kept_table_numbers or cleaned == text:
        return cleaned, redactions
    # A number kept as a table column can be exposed once its neighbour is redacted (e.g. a phone number
    # beside an Aadhaar number), so repeat until nothing changes: scrubbing twice must equal scrubbing once.
    # Aadhaar decisions are order-independent within a pass, so this rarely needs more than one extra pass;
    # the bound keeps a crafted input from forcing many passes.
    for _ in range(16):
        if not kept_table_numbers:
            break
        again, more, kept_table_numbers = _scrub_pii_once(cleaned)
        for tag in more:
            _record_redaction(redactions, tag)
        if again == cleaned:
            break
        cleaned = again
    return cleaned, redactions


def _is_plausible_bank_account(match: re.Match[str], view: str) -> bool:
    candidate = match.group(2)
    if _FISCAL_YEAR_PREFIX_RE.match(candidate):
        return False
    if _DATE_OR_TIME_RE.search(candidate):
        return False
    if any(ch.isspace() for ch in candidate):
        suffix = view[match.end(2) : match.end(2) + 24]
        if _CURRENCY_UNIT_SUFFIX_RE.search(suffix):
            return False
    return True


_OFFICIAL_SWITCHBOARD_INSTITUTION_RE = re.compile(
    r"\b(?:supreme\s+court\s+of\s+india|high\s+court|legal\s+services\s+authority|"
    r"auditor\s+general\s+of\s+india|ministry\s+of\s+|government\s+of\s+india|"
    r"www\.[a-z0-9.-]+\.(?:gov|nic)\.in)\b",
    re.IGNORECASE,
)


def _scrub_pii_once(text: str) -> tuple[str, list[str], bool]:
    """One redaction pass; the flag says whether any number was kept only because it looked like a table column."""
    redactions: list[str] = []
    cleaned = text
    kept_table_numbers = False

    def _compute_hex_digest_spans(src: str) -> list[tuple[int, int]]:
        return [
            (m.start(), m.end())
            for m in _HEX_DIGEST_RE.finditer(src)
            if len(m.group(0)) in _HEX_DIGEST_LENGTHS and _HAS_HEX_ALPHA_RE.search(m.group(0))
        ]

    hex_digest_spans = _compute_hex_digest_spans(cleaned)

    # 0. Luhn-validated payment card numbers (before Aadhaar so 16-digit cards are not split as 12-digit Aadhaar)
    def _is_valid_formatted_card(match: re.Match[str], view: str) -> bool:
        nonlocal kept_table_numbers
        s, e = match.span(1)
        if any(s0 <= s and e <= s1 for s0, s1 in hex_digest_spans):
            return False
        raw_card = match.group(1)
        if not luhn_validate(raw_card):
            return False
        prefix = view[max(0, s - 36) : s]
        suffix = view[e : e + 24]
        if _FINANCIAL_PREFIX_RE.search(prefix) or _CURRENCY_UNIT_SUFFIX_RE.search(suffix):
            return False
        if _is_statistical_table_digits(view, s, e, raw_card, _CARD_CONTEXT_CUE_RE):
            kept_table_numbers = True
            return False
        return True

    def _is_valid_context_card(match: re.Match[str], _view: str = "") -> bool:
        return luhn_validate(match.group(2))

    card_hit = False
    if cleaned.isascii():
        def _replace_ctx_card(match: re.Match[str]) -> str:
            nonlocal card_hit
            if not _is_valid_context_card(match, cleaned):
                return match.group(0)
            card_hit = True
            return f"{match.group(1)}[REDACTED_CARD]"

        def _replace_fmt_card(match: re.Match[str]) -> str:
            nonlocal card_hit
            if not _is_valid_formatted_card(match, cleaned):
                return match.group(0)
            card_hit = True
            return "[REDACTED_CARD]"

        cleaned = _CARD_CONTEXT_RE.sub(_replace_ctx_card, cleaned)
        cleaned = _CARD_FORMATTED_RE.sub(_replace_fmt_card, cleaned)
    else:
        cleaned, c_hit_1 = _replace_spans_with_views(
            cleaned, _CARD_CONTEXT_RE, "[REDACTED_CARD]", group=2, predicate=_is_valid_context_card
        )
        cleaned, c_hit_2 = _replace_spans_with_views(
            cleaned, _CARD_FORMATTED_RE, "[REDACTED_CARD]", group=1, predicate=_is_valid_formatted_card
        )
        card_hit = c_hit_1 or c_hit_2
    if card_hit:
        _record_redaction(redactions, "payment_card")
        hex_digest_spans = _compute_hex_digest_spans(cleaned)

    # 1. Aadhaar (12-digit Verhoeff-validated), skipping substrings inside whole hex digests
    if cleaned.isascii() and _AADHAAR_CANDIDATE_RE.search(cleaned) is None:
        aadhaar_spans: list[tuple[int, int]] = []  # fast path: plain ASCII text with no 12-digit candidate
    else:
        aadhaar_spans, kept_table_numbers = _aadhaar_spans(cleaned, hex_digest_spans)
    if aadhaar_spans:
        _record_redaction(redactions, "aadhaar")
        pieces: list[str] = []
        last = 0
        for start, end in aadhaar_spans:
            if start < last:  # overlapping matches from the two views: extend the redaction
                last = max(last, end)
                continue
            pieces.append(cleaned[last:start])
            pieces.append("[REDACTED_AADHAAR]")
            last = end
        pieces.append(cleaned[last:])
        cleaned = "".join(pieces)

    # 2. Standalone PAN (strict uppercase when bare; case-insensitive after explicit PAN cue)
    if cleaned.isascii():
        def _replace_pan_ctx(match: re.Match[str]) -> str:
            _record_redaction(redactions, "pan")
            return f"{match.group(1)}[REDACTED_PAN]"

        def _replace_pan(match: re.Match[str]) -> str:
            _record_redaction(redactions, "pan")
            return "[REDACTED_PAN]"

        cleaned = _PAN_CONTEXT_RE.sub(_replace_pan_ctx, cleaned)
        cleaned = _PAN_RE.sub(_replace_pan, cleaned)
    else:
        cleaned, pan_hit_ctx = _replace_spans_with_views(cleaned, _PAN_CONTEXT_RE, "[REDACTED_PAN]", group=2)
        cleaned, pan_hit = _replace_spans_with_views(cleaned, _PAN_RE, "[REDACTED_PAN]")
        if pan_hit_ctx or pan_hit:
            _record_redaction(redactions, "pan")

    # 3. Bank IFSC codes (strict uppercase when bare; case-insensitive after explicit IFSC cue)
    if cleaned.isascii():
        def _replace_ifsc_ctx(match: re.Match[str]) -> str:
            _record_redaction(redactions, "ifsc")
            return f"{match.group(1)}[REDACTED_IFSC]"

        def _replace_ifsc(match: re.Match[str]) -> str:
            _record_redaction(redactions, "ifsc")
            return "[REDACTED_IFSC]"

        cleaned = _IFSC_CONTEXT_RE.sub(_replace_ifsc_ctx, cleaned)
        cleaned = _IFSC_RE.sub(_replace_ifsc, cleaned)
    else:
        cleaned, ifsc_hit_ctx = _replace_spans_with_views(cleaned, _IFSC_CONTEXT_RE, "[REDACTED_IFSC]", group=2)
        cleaned, ifsc_hit = _replace_spans_with_views(cleaned, _IFSC_RE, "[REDACTED_IFSC]")
        if ifsc_hit_ctx or ifsc_hit:
            _record_redaction(redactions, "ifsc")

    # 4. Bank account numbers (in explicit banking context or adjacent to IFSC; never fiscal-year/currency strings)
    if cleaned.isascii():
        def _replace_bank_acct(match: re.Match[str]) -> str:
            if not _is_plausible_bank_account(match, cleaned):
                return match.group(0)
            _record_redaction(redactions, "bank_account")
            return f"{match.group(1)}[REDACTED_BANK_ACCOUNT]"

        cleaned = _BANK_ACCT_CONTEXT_RE.sub(_replace_bank_acct, cleaned)
        cleaned = _POST_IFSC_ACCT_RE.sub(_replace_bank_acct, cleaned)
    else:
        cleaned, acct_hit_1 = _replace_spans_with_views(
            cleaned, _BANK_ACCT_CONTEXT_RE, "[REDACTED_BANK_ACCOUNT]", group=2, predicate=_is_plausible_bank_account
        )
        cleaned, acct_hit_2 = _replace_spans_with_views(
            cleaned, _POST_IFSC_ACCT_RE, "[REDACTED_BANK_ACCOUNT]", group=2, predicate=_is_plausible_bank_account
        )
        if acct_hit_1 or acct_hit_2:
            _record_redaction(redactions, "bank_account")

    # 5. Personal email addresses & UPI VPAs (short-circuit if neither '@' nor fullwidth '＠' present)
    if "@" in cleaned or "\uff20" in cleaned:
        def _is_personal_email(match: re.Match[str], _view: str = "") -> bool:
            local = match.group(1).lower()
            domain = match.group(2).lower()
            return not (
                (domain in {"gov.in", "nic.in"} or domain.endswith((".gov.in", ".nic.in")))
                and local in _OFFICIAL_ROLE_LOCAL_PARTS
            )

        if cleaned.isascii():
            def _replace_email(match: re.Match[str]) -> str:
                if not _is_personal_email(match):
                    return match.group(0)
                _record_redaction(redactions, "email")
                return "[REDACTED_EMAIL]"

            cleaned = _EMAIL_RE.sub(_replace_email, cleaned)
        else:
            cleaned, email_hit = _replace_spans_with_views(
                cleaned, _EMAIL_RE, "[REDACTED_EMAIL]", predicate=_is_personal_email
            )
            if email_hit:
                _record_redaction(redactions, "email")

        # 5b. UPI VPAs (after emails so dotted domains stay emails; before phones so 9876543210@ybl -> [REDACTED_UPI])
        if "@" in cleaned or "\uff20" in cleaned:
            if cleaned.isascii():
                def _replace_upi_ctx(match: re.Match[str]) -> str:
                    _record_redaction(redactions, "upi")
                    return f"{match.group(1)}[REDACTED_UPI]"

                def _replace_upi(match: re.Match[str]) -> str:
                    _record_redaction(redactions, "upi")
                    return "[REDACTED_UPI]"

                cleaned = _UPI_CONTEXT_RE.sub(_replace_upi_ctx, cleaned)
                cleaned = _UPI_RE.sub(_replace_upi, cleaned)
            else:
                cleaned, upi_hit_1 = _replace_spans_with_views(cleaned, _UPI_CONTEXT_RE, "[REDACTED_UPI]", group=2)
                cleaned, upi_hit_2 = _replace_spans_with_views(cleaned, _UPI_RE, "[REDACTED_UPI]")
                if upi_hit_1 or upi_hit_2:
                    _record_redaction(redactions, "upi")

    # 6. Indian Passport (contextual), Voter EPIC (contextual), and Driving Licence
    if cleaned.isascii():
        def _replace_passport(match: re.Match[str]) -> str:
            _record_redaction(redactions, "passport")
            return f"{match.group(1)}[REDACTED_PASSPORT]"

        def _replace_voter(match: re.Match[str]) -> str:
            _record_redaction(redactions, "voter_id")
            return f"{match.group(1)}[REDACTED_VOTER_ID]"

        def _replace_dl_ctx(match: re.Match[str]) -> str:
            _record_redaction(redactions, "driving_licence")
            return f"{match.group(1)}[REDACTED_DRIVING_LICENCE]"

        def _replace_dl(match: re.Match[str]) -> str:
            _record_redaction(redactions, "driving_licence")
            return "[REDACTED_DRIVING_LICENCE]"

        cleaned = _PASSPORT_CONTEXT_RE.sub(_replace_passport, cleaned)
        cleaned = _VOTER_EPIC_CONTEXT_RE.sub(_replace_voter, cleaned)
        cleaned = _DRIVING_LICENCE_CONTEXT_RE.sub(_replace_dl_ctx, cleaned)
        cleaned = _DRIVING_LICENCE_RE.sub(_replace_dl, cleaned)
    else:
        cleaned, pp_hit = _replace_spans_with_views(cleaned, _PASSPORT_CONTEXT_RE, "[REDACTED_PASSPORT]", group=2)
        if pp_hit:
            _record_redaction(redactions, "passport")
        cleaned, epic_hit = _replace_spans_with_views(cleaned, _VOTER_EPIC_CONTEXT_RE, "[REDACTED_VOTER_ID]", group=2)
        if epic_hit:
            _record_redaction(redactions, "voter_id")
        cleaned, dl_hit_1 = _replace_spans_with_views(
            cleaned, _DRIVING_LICENCE_CONTEXT_RE, "[REDACTED_DRIVING_LICENCE]", group=2
        )
        cleaned, dl_hit_2 = _replace_spans_with_views(cleaned, _DRIVING_LICENCE_RE, "[REDACTED_DRIVING_LICENCE]")
        if dl_hit_1 or dl_hit_2:
            _record_redaction(redactions, "driving_licence")

    # 7. Indian mobile numbers & STD landlines
    def _is_std_landline(match: re.Match[str], view: str) -> bool:
        raw = match.group(1)
        digits = re.sub(r"\D+", "", raw)
        if raw.startswith(("(+91", "+91")):
            digits = digits[2:]
            if digits.startswith("0"):
                digits = digits[1:]
        elif digits.startswith("0"):
            digits = digits[1:]
        if len(digits) != 10:
            return False
        start = match.start(1)
        line_start = view.rfind("\n", 0, start) + 1
        line_end = view.find("\n", match.end(1))
        line = view[line_start : len(view) if line_end == -1 else line_end]
        # Preserve official statutory/judicial office switchboard numbers published alongside (Fax)
        # in public government headers (analogous to official .gov.in/.nic.in role mailboxes).
        if "(fax)" in line.lower() and _OFFICIAL_SWITCHBOARD_INSTITUTION_RE.search(line):
            return False
        prefix_window = view[max(0, start - 36) : start]
        has_phone_cue = bool(_PHONE_PREFIX_CUE_RE.search(prefix_window))
        # Space-only STD numbers without parens/+91 require a phone cue on the line so numeric tables stay intact.
        if not raw.startswith(("(", "+")) and "-" not in raw and not any(ch in _DASH_CHARS for ch in raw):
            if not _PHONE_CONTEXT_CUE_RE.search(line):
                return False
        if not has_phone_cue and _BARE_PHONE_NON_PHONE_PREFIX_RE.search(prefix_window):
            return False
        return True

    def _is_bare_split_phone(match: re.Match[str], view: str) -> bool:
        nonlocal kept_table_numbers
        raw = match.group(1)
        start = match.start(1)
        prefix_window = view[max(0, start - 36) : start]
        has_phone_cue = bool(_PHONE_PREFIX_CUE_RE.search(prefix_window))
        if raw.count(".") == 1 and not has_phone_cue:
            suffix = view[match.end(1) : match.end(1) + 24]
            if _BARE_PHONE_NON_PHONE_PREFIX_RE.search(prefix_window) or _CURRENCY_UNIT_SUFFIX_RE.search(suffix):
                return False
        if _is_statistical_table_digits(view, match.start(), match.end(), match.group(0), _PHONE_CONTEXT_CUE_RE):
            kept_table_numbers = True
            return False
        return True

    def _is_bare_phone(match: re.Match[str], view: str) -> bool:
        digits = match.group(1)
        start = match.start()
        prefix_window = view[max(0, start - 36) : start]
        has_phone_cue = bool(_PHONE_PREFIX_CUE_RE.search(prefix_window))
        if has_phone_cue:
            return True
        # Avoid false-positive redaction of large round fiscal amounts, currency figures, and tender/order IDs.
        if digits.endswith("00000"):
            return False
        if _BARE_PHONE_NON_PHONE_PREFIX_RE.search(prefix_window):
            return False
        suffix = view[match.end() : match.end() + 24]
        if _CURRENCY_UNIT_SUFFIX_RE.search(suffix):
            return False
        return True

    def _is_glued_phone(match: re.Match[str], _view: str = "") -> bool:
        raw_num = match.group(2)
        digits = re.sub(r"\D+", "", raw_num)
        # Skip round fiscal-style 10-digit numbers ending in 00000 when glued to unprefixed labels (e.g. Ph7500000000).
        if len(digits) == 10 and digits.endswith("00000"):
            return False
        return True

    if cleaned.isascii():
        def _replace_glued_phone(match: re.Match[str]) -> str:
            if not _is_glued_phone(match, cleaned):
                return match.group(0)
            _record_redaction(redactions, "phone")
            return f"{match.group(1)}[REDACTED_PHONE]"

        def _replace_prefixed_phone(match: re.Match[str]) -> str:
            _record_redaction(redactions, "phone")
            return "[REDACTED_PHONE]"

        def _replace_std_phone(match: re.Match[str]) -> str:
            if not _is_std_landline(match, cleaned):
                return match.group(0)
            _record_redaction(redactions, "phone")
            return "[REDACTED_PHONE]"

        def _replace_bare_split_phone(match: re.Match[str]) -> str:
            if not _is_bare_split_phone(match, cleaned):
                return match.group(0)
            _record_redaction(redactions, "phone")
            return "[REDACTED_PHONE]"

        def _replace_bare_phone(match: re.Match[str]) -> str:
            if not _is_bare_phone(match, cleaned):
                return match.group(0)
            _record_redaction(redactions, "phone")
            return "[REDACTED_PHONE]"

        cleaned = _PHONE_GLUED_LABEL_RE.sub(_replace_glued_phone, cleaned)
        cleaned = _PHONE_PREFIXED_RE.sub(_replace_prefixed_phone, cleaned)
        cleaned = _PHONE_STD_LANDLINE_RE.sub(_replace_std_phone, cleaned)
        cleaned = _PHONE_BARE_SPLIT_RE.sub(_replace_bare_split_phone, cleaned)
        cleaned = _PHONE_BARE_RE.sub(_replace_bare_phone, cleaned)
    else:
        cleaned, phone_hit_0 = _replace_spans_with_views(
            cleaned, _PHONE_GLUED_LABEL_RE, "[REDACTED_PHONE]", group=2, predicate=_is_glued_phone
        )
        cleaned, phone_hit_1 = _replace_spans_with_views(cleaned, _PHONE_PREFIXED_RE, "[REDACTED_PHONE]")
        cleaned, phone_hit_std = _replace_spans_with_views(
            cleaned, _PHONE_STD_LANDLINE_RE, "[REDACTED_PHONE]", group=1, predicate=_is_std_landline
        )
        cleaned, phone_hit_2 = _replace_spans_with_views(
            cleaned, _PHONE_BARE_SPLIT_RE, "[REDACTED_PHONE]", predicate=_is_bare_split_phone
        )
        cleaned, phone_hit_3 = _replace_spans_with_views(
            cleaned, _PHONE_BARE_RE, "[REDACTED_PHONE]", predicate=_is_bare_phone
        )
        if phone_hit_0 or phone_hit_1 or phone_hit_std or phone_hit_2 or phone_hit_3:
            _record_redaction(redactions, "phone")

    return cleaned, redactions, kept_table_numbers


def _normalize_sensitive_key(key: str) -> str:
    clean_key = _normalize_pii_scalar(key)
    return re.sub(r"[^a-z0-9]+", "_", clean_key.lower()).strip("_")


def scrub_sensitive_field_value(key: str, val: Any, redactions: list[str]) -> tuple[bool, Any]:
    """Key-aware redaction for structured CSV/JSON/XLSX records whose labels are dictionary keys."""
    if not isinstance(key, str) or val is None or isinstance(val, bool):
        return False, val
    norm_key = _normalize_sensitive_key(key)
    if norm_key not in _ALL_SENSITIVE_FIELD_KEYS:
        return False, val
    if isinstance(val, (list, tuple, set)):
        return False, val
    if norm_key in _SENSITIVE_BANK_ACCT_KEYS:
        raw = _normalize_pii_scalar(val)
        digits = _to_ascii_digits(raw)
        if digits is not None and 9 <= len(digits) <= 18:
            _record_redaction(redactions, "bank_account")
            return True, "[REDACTED_BANK_ACCOUNT]"
    if norm_key in _SENSITIVE_PHONE_KEYS:
        raw = _normalize_pii_scalar(val)
        digits = _to_ascii_digits(re.sub(r"[()+.]", "", raw))
        if digits is not None and (
            len(digits) == 10
            or (len(digits) == 11 and digits.startswith("0"))
            or (len(digits) == 12 and digits.startswith("91"))
        ):
            _record_redaction(redactions, "phone")
            return True, "[REDACTED_PHONE]"
    if norm_key in _SENSITIVE_AADHAAR_KEYS:
        raw = _normalize_pii_scalar(val)
        if _is_valid_aadhaar(raw):
            _record_redaction(redactions, "aadhaar")
            return True, "[REDACTED_AADHAAR]"
    if norm_key in _SENSITIVE_PAN_KEYS:
        raw = _normalize_pii_scalar(val)
        if _PAN_STRICT_KEY_RE.fullmatch(raw):
            _record_redaction(redactions, "pan")
            return True, "[REDACTED_PAN]"
    if norm_key in _SENSITIVE_PASSPORT_KEYS:
        raw = _normalize_pii_scalar(val)
        if re.fullmatch(r"[A-PR-WYa-pr-wy][1-9]\d\s?\d{4}[1-9]", raw):
            _record_redaction(redactions, "passport")
            return True, "[REDACTED_PASSPORT]"
    if norm_key in _SENSITIVE_VOTER_KEYS:
        raw = _normalize_pii_scalar(val)
        if re.fullmatch(r"[A-Za-z]{3}\d{7}", raw):
            _record_redaction(redactions, "voter_id")
            return True, "[REDACTED_VOTER_ID]"
    if norm_key in _SENSITIVE_DL_KEYS:
        raw = _normalize_pii_scalar(val)
        if re.fullmatch(r"[A-Za-z]{2}\d{2}[\s\-]?(?:19|20)\d{2}\d{7}", raw):
            _record_redaction(redactions, "driving_licence")
            return True, "[REDACTED_DRIVING_LICENCE]"
    if norm_key in _SENSITIVE_CARD_KEYS:
        raw = _normalize_pii_scalar(val)
        if luhn_validate(raw):
            _record_redaction(redactions, "payment_card")
            return True, "[REDACTED_CARD]"
    if norm_key in _SENSITIVE_UPI_KEYS:
        raw = _normalize_pii_scalar(val)
        if re.fullmatch(r"[A-Za-z0-9._-]{2,64}@[A-Za-z0-9]{2,32}", raw):
            _record_redaction(redactions, "upi")
            return True, "[REDACTED_UPI]"
    return False, val


def scrub_pii_in_obj(value: Any, *, max_depth: int = 32) -> tuple[Any, list[str]]:
    """Recursively scrub PII from strings, integers, and integer-valued floats inside nested containers.

    Both string values and string dictionary keys containing personal PII are redacted,
    and key-aware banking/identity fields (including list/tuple/set values under sensitive keys)
    are scrubbed even without inline text prefixes.
    Bounded by ``max_depth`` to prevent runaway recursion on untrusted payloads.
    """
    redactions: list[str] = []

    def _walk(item: Any, depth: int, *, allow_raw_int: bool = False, sensitive_key: str | None = None) -> Any:
        if depth > max_depth:
            return "[TRUNCATED_DEPTH]"
        if sensitive_key is not None and not isinstance(item, (dict, list, tuple, set)):
            matched, redacted_v = scrub_sensitive_field_value(sensitive_key, item, redactions)
            if matched:
                return redacted_v
        if isinstance(item, str):
            cleaned, tags = scrub_pii(item)
            for tag in tags:
                _record_redaction(redactions, tag)
            return cleaned
        if isinstance(item, int) and not isinstance(item, bool):
            if not allow_raw_int:
                matched, redacted_int = _scrub_pii_int(item, redactions)
                if matched:
                    return redacted_int
            return item
        if isinstance(item, float) and math.isfinite(item) and item.is_integer():
            if not allow_raw_int:
                matched, redacted_num = _scrub_pii_int(int(item), redactions)
                if matched:
                    return redacted_num
            return item
        if isinstance(item, list):
            return [
                _walk(v, depth + 1, allow_raw_int=allow_raw_int, sensitive_key=sensitive_key)
                for v in item
            ]
        if isinstance(item, tuple):
            return tuple(
                _walk(v, depth + 1, allow_raw_int=allow_raw_int, sensitive_key=sensitive_key)
                for v in item
            )
        if isinstance(item, set):
            return {
                _walk(v, depth + 1, allow_raw_int=allow_raw_int, sensitive_key=sensitive_key)
                for v in item
            }
        if isinstance(item, dict):
            out: dict[Any, Any] = {}
            for k, v in item.items():
                clean_k = k
                child_allow_int = False
                child_sensitive_key: str | None = None
                if isinstance(k, str):
                    candidate_k, k_tags = scrub_pii(k)
                    if k_tags:
                        for tag in k_tags:
                            _record_redaction(redactions, tag)
                    if candidate_k != k:
                        clean_k = candidate_k
                    if _normalize_sensitive_key(clean_k) in _ALL_SENSITIVE_FIELD_KEYS:
                        child_sensitive_key = clean_k
                    matched, redacted_v = scrub_sensitive_field_value(clean_k, v, redactions)
                    if matched:
                        out[clean_k] = redacted_v
                        continue
                    child_allow_int = _is_non_pii_numeric_key(clean_k)
                out[clean_k] = _walk(
                    v, depth + 1, allow_raw_int=child_allow_int, sensitive_key=child_sensitive_key
                )
            return out
        return item

    return _walk(value, 0), redactions


redact_pii_recursive = scrub_pii_in_obj


def contains_pii(value: Any, *, max_depth: int = 32) -> tuple[bool, list[str]]:
    """Return ``(has_pii, redaction_categories)`` after recursively inspecting ``value``."""
    _, tags = scrub_pii_in_obj(value, max_depth=max_depth)
    return bool(tags), tags


def scan_forbidden_terms(text: str) -> list[str]:
    """Return forbidden accusatory term labels found after NFKD, Mn/Cf strip, homoglyph map, and split collapse."""
    normalized = _normalize_for_lint(text)
    base_view = normalized.replace("_", " ")
    collapsed_view = _INTRAWORD_PUNCT_SPLIT_RE.sub("", normalized)
    return [
        label
        for label, pattern in _FORBIDDEN_TERM_PATTERNS
        if pattern.search(base_view) or pattern.search(collapsed_view)
    ]


def lint_neutrality(
    title: str,
    summary: str,
    benign_explanations: list[str],
    extra_fields: dict[str, str] | None = None,
) -> LegalLintResult:
    """Validate that a lead uses neutral, non-defamatory civic-audit framing.

    Enforces BNS Sec 356 public-interest fair reporting standards:
    - Non-empty title and summary
    - Zero accusatory or defamatory terms (resistant to Unicode/zero-width obfuscation)
    - At least one non-empty plausible lawful / benign explanation
    """
    violations: list[str] = []

    if not isinstance(title, str) or not title.strip():
        violations.append("Title must be a non-empty string.")
    if not isinstance(summary, str) or not summary.strip():
        violations.append("Summary must be a non-empty string.")

    valid_benign = [
        item.strip()
        for item in (benign_explanations or [])
        if isinstance(item, str) and item.strip()
    ]
    if not valid_benign:
        violations.append(
            "At least one non-empty benign_explanations entry is required for fair public-interest framing."
        )

    fields_to_scan: list[tuple[str, str]] = [
        ("title", title or ""),
        ("summary", summary or ""),
        ("benign_explanations", " ".join(valid_benign)),
    ]
    if extra_fields:
        for k, v in extra_fields.items():
            if isinstance(v, str) and v.strip():
                fields_to_scan.append((k, v))

    for field_name, content in fields_to_scan:
        for label in scan_forbidden_terms(content):
            violations.append(
                f"Accusatory or defamatory term '{label}' is disallowed in {field_name}; "
                "use neutral factual framing such as 'public record anomaly' or 'statistical divergence'."
            )

    return LegalLintResult(passed=len(violations) == 0, violations=violations)


MIN_CRYPTO_SECRET_LENGTH = 16
_REDACTION_TOKEN_RE = re.compile(r"\[REDACTED_[A-Z_]+\]")


def _env_flag_truthy(name: str) -> bool:
    val = os.environ.get(name, "").strip().lower()
    return bool(val and val not in {"0", "false", "no", "off"})


def _is_production_env() -> bool:
    env_name = os.environ.get("AIWATCHDOGS_ENV", "").strip().lower()
    return _env_flag_truthy("VERCEL") or env_name in {"prod", "production"}


def _is_strict_prod_crypto_runtime() -> bool:
    """Return True when runtime calls must fail closed on missing/short cryptographic secrets."""
    env_name = os.environ.get("AIWATCHDOGS_ENV", "").strip().lower()
    vercel_env = os.environ.get("VERCEL_ENV", "").strip().lower()
    return (
        env_name in {"prod", "production"}
        or (_env_flag_truthy("VERCEL") and vercel_env == "production")
        or _env_flag_truthy("AIWATCHDOGS_REQUIRE_CRYPTO_SECRETS")
    )


def _derive_domain_key(master_secret: str, domain: str) -> bytes:
    """Derive a 32-byte domain-separated subkey via HMAC-SHA256 (HKDF-Expand style)."""
    return hmac.new(
        master_secret.encode("utf-8"),
        f"aiwatchdogs-kdf-v1:{domain}\x01".encode("utf-8"),
        hashlib.sha256,
    ).digest()


def validate_production_crypto_secrets(*, strict: bool = False) -> None:
    """Fail closed in production if AIWATCHDOGS_TOKEN_PEPPER or AIWATCHDOGS_IP_HASH_SECRET is missing or < 16 chars."""
    if not strict and not _is_production_env():
        return
    problems: list[str] = []
    for var_name in ("AIWATCHDOGS_TOKEN_PEPPER", "AIWATCHDOGS_IP_HASH_SECRET"):
        val = os.environ.get(var_name, "").strip()
        if not val:
            problems.append(f"{var_name} is missing")
        elif len(val) < MIN_CRYPTO_SECRET_LENGTH:
            problems.append(f"{var_name} must be at least {MIN_CRYPTO_SECRET_LENGTH} characters")
    if problems:
        raise RuntimeError(
            "Production cryptographic secret validation failed: " + "; ".join(problems) + "."
        )


def compute_sha256(content: bytes | str) -> str:
    """Compute a lowercase hexadecimal SHA-256 digest for bytes or UTF-8 text."""
    data = content.encode("utf-8") if isinstance(content, str) else content
    return hashlib.sha256(data).hexdigest()


def compute_token_digest(token: str, *, pepper: str | None = None) -> str:
    """Compute a keyed HMAC-SHA256 digest when a server pepper is configured, else SHA-256."""
    secret = pepper if pepper is not None else os.environ.get("AIWATCHDOGS_TOKEN_PEPPER", "").strip()
    if pepper is None and _is_strict_prod_crypto_runtime() and len(secret) < MIN_CRYPTO_SECRET_LENGTH:
        raise RuntimeError(
            f"AIWATCHDOGS_TOKEN_PEPPER must be configured (>= {MIN_CRYPTO_SECRET_LENGTH} characters) in production."
        )
    raw = token.encode("utf-8")
    if secret:
        return "hmac:" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return hashlib.sha256(raw).hexdigest()


def verify_token_digest(
    token: str,
    stored_hash: str,
    *,
    pepper: str | None = None,
    reject_unsalted: bool | None = None,
) -> bool:
    """Constant-time token digest verification supporting both HMAC-SHA256 and optional legacy SHA-256."""
    if not token or not stored_hash:
        return False
    secret = pepper if pepper is not None else os.environ.get("AIWATCHDOGS_TOKEN_PEPPER", "").strip()
    if stored_hash.startswith("hmac:"):
        if not secret:
            return False
        expected = "hmac:" + hmac.new(secret.encode("utf-8"), token.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, stored_hash)
    should_reject_unsalted = (
        reject_unsalted
        if reject_unsalted is not None
        else _env_flag_truthy("AIWATCHDOGS_REJECT_UNSALTED_TOKENS")
    )
    if should_reject_unsalted:
        return False
    return hmac.compare_digest(compute_sha256(token), stored_hash)


_DISALLOWED_HTML_CHARS = frozenset("<>")


def truncate_preserving_redaction_tokens(text: str, max_length: int) -> str:
    """Truncate ``text`` to ``max_length`` without bisecting any ``[REDACTED_...]`` token."""
    cleaned = text.strip()
    if max_length <= 0:
        return ""
    if len(cleaned) <= max_length:
        return cleaned
    cut = max_length
    for m in _REDACTION_TOKEN_RE.finditer(cleaned):
        if m.start() < cut < m.end():
            cut = m.start()
            break
    return cleaned[:cut].rstrip()


def validate_safe_single_line_text(
    value: Any,
    *,
    field: str = "display_name",
    max_length: int = 120,
    disallow_html: bool = True,
) -> str:
    """Validate and clean a single-line public profile text field.

    Rejects CR/LF newlines, ASCII/Unicode control or invisible format characters (Cc/Cf),
    and (by default) raw HTML angle brackets ``<`` / ``>`` so probe payloads such as
    ``<img src=x onerror=...>`` or YAML frontmatter newline injections fail closed with HTTP 422.
    Scrubs PII BEFORE truncating to ``max_length`` and never bisects a ``[REDACTED_...]`` token.
    """
    raw = str("" if value is None else value)
    if "\r" in raw or "\n" in raw:
        raise ValueError(f"{field} must be a single line (newlines are not allowed).")
    for ch in raw:
        cat = unicodedata.category(ch)
        if cat in {"Cc", "Cf"}:
            raise ValueError(f"{field} must not contain control or invisible formatting characters.")
        if disallow_html and ch in _DISALLOWED_HTML_CHARS:
            raise ValueError(f"{field} must not contain HTML angle brackets ('<' or '>').")
    collapsed = " ".join(raw.split()).strip()
    scrubbed, _ = scrub_pii(collapsed)
    return truncate_preserving_redaction_tokens(scrubbed, max_length)


def sanitize_markdown_inline(value: Any, *, max_len: int = 160) -> str:
    """Defense-in-depth inline Markdown sanitizer for untrusted/legacy DB strings.

    Strips newlines and control/invisible characters, collapses whitespace, and escapes
    raw HTML angle brackets so rendered `.md` pages can never break line structure or
    embed raw HTML tags even if legacy rows exist in the database.
    """
    raw = str("" if value is None else value)
    cleaned_chars = [
        " " if ch in ("\r", "\n", "\t") else ch
        for ch in raw
        if ch in ("\r", "\n", "\t") or unicodedata.category(ch) not in {"Cc", "Cf"}
    ]
    text = " ".join("".join(cleaned_chars).split())
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text


_NON_SYBIL_CLIENT_IPS = frozenset({"", "unknown", "testclient", "localhost", "127.0.0.1", "::1"})


def compute_client_ip_hash(client_ip: str | None) -> str:
    """Compute a privacy-preserving salted hash for a real routable client IP (or '' for local/test).

    Normalizes IPv4-mapped IPv6 addresses to IPv4 and collapses IPv6 addresses to their /64
    prefix so privacy-address rotation on the same network maps consistently without ever
    persisting raw IP addresses in the database. Uses HMAC domain-separated subkeys so IP
    hashing never reuses the raw token pepper key directly.
    """
    raw = str(client_ip or "").strip().lower()
    if not raw or raw in _NON_SYBIL_CLIENT_IPS:
        return ""
    if raw.startswith("[") and "]" in raw:
        raw = raw[1 : raw.index("]")]
    elif raw.count(":") == 1 and "." in raw:
        # Strip trailing :port from IPv4:port
        raw = raw.split(":", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(raw)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if ip_obj.is_loopback or ip_obj.is_unspecified:
            return ""
        if isinstance(ip_obj, ipaddress.IPv6Address):
            canonical = str(ipaddress.IPv6Network((ip_obj, 64), strict=False).network_address) + "/64"
        else:
            canonical = str(ip_obj)
    except ValueError:
        canonical = raw[:64]

    ip_secret = os.environ.get("AIWATCHDOGS_IP_HASH_SECRET", "").strip()
    token_pepper = os.environ.get("AIWATCHDOGS_TOKEN_PEPPER", "").strip()
    if _is_strict_prod_crypto_runtime() and len(ip_secret) < MIN_CRYPTO_SECRET_LENGTH:
        raise RuntimeError(
            f"AIWATCHDOGS_IP_HASH_SECRET must be configured (>= {MIN_CRYPTO_SECRET_LENGTH} characters) in production."
        )
    msg = f"awd-ip-v1:{canonical}".encode("utf-8")
    if ip_secret:
        key = _derive_domain_key(ip_secret, "client-ip-hash")
        return hmac.new(key, msg, hashlib.sha256).hexdigest()[:32]
    if token_pepper:
        key = _derive_domain_key(token_pepper, "client-ip-hash-from-token-pepper")
        return hmac.new(key, msg, hashlib.sha256).hexdigest()[:32]
    global _UNSALTED_IP_HASH_WARNED
    if not _UNSALTED_IP_HASH_WARNED:
        _UNSALTED_IP_HASH_WARNED = True
        logger.warning(
            "Neither AIWATCHDOGS_IP_HASH_SECRET nor AIWATCHDOGS_TOKEN_PEPPER is configured; "
            "falling back to unsalted SHA-256 for client IP hashes."
        )
    return hashlib.sha256(msg).hexdigest()[:32]
