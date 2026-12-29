//! Indian legal-safety guardrails: DPDP Act 2023 PII scrubbing, BNS Sec 356
//! journalistic neutrality linting, SSRF-safe URL validation, CSV/Markdown
//! sanitization, and fail-closed production cryptography (HMAC-SHA256, HKDF, AES-256-GCM).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::OnceLock;

use crowdsourcecompute::crypto::CryptoPolicy;
use regex::{Captures, Regex};
use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;

use crate::models::NeutralityResult;

/// Minimum length in characters for production cryptographic secrets.
pub const MIN_CRYPTO_SECRET_LENGTH: usize = crowdsourcecompute::crypto::MIN_CRYPTO_SECRET_LENGTH;

/// AI Watchdogs India cryptographic policy wired onto the shared `crowdsourcecompute::crypto` OS engine.
/// Preserves 100% byte-for-byte compatibility with existing production Neon token/IP/seal digests.
pub const AWD_CRYPTO: CryptoPolicy =
    CryptoPolicy::custom("AIWATCHDOGS", "awd", "aiwatchdogs-finding-votes-v1")
        .with_kdf_domain_prefix("aiwatchdogs");

// ============================================================================
// Verhoeff (Aadhaar) and Luhn (Payment Card) checksums
// ============================================================================

const VERHOEFF_D: [[usize; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P: [[usize; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const VERHOEFF_INV: [usize; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

/// All 75 non-ASCII Unicode `Nd` (Decimal_Number) zero codepoints (Unicode 16).
/// Every `Nd` script occupies a contiguous 10-codepoint block `[z..z+10]`.
/// Crucially excludes `No` (Other_Number) superscripts/subscripts like `²`, `₄`, `¹`.
const UNICODE_ND_ZEROS: &[u32] = &[
    0x0660, 0x06f0, 0x07c0, 0x0966, 0x09e6, 0x0a66, 0x0ae6, 0x0b66, 0x0be6, 0x0c66, 0x0ce6, 0x0d66,
    0x0de6, 0x0e50, 0x0ed0, 0x0f20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90,
    0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10,
    0x104a0, 0x10d30, 0x10d40, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0,
    0x11650, 0x116c0, 0x116d0, 0x116da, 0x11730, 0x118e0, 0x11950, 0x11bf0, 0x11c50, 0x11d50,
    0x11da0, 0x11f50, 0x16130, 0x16a60, 0x16ac0, 0x16b50, 0x16d70, 0x1ccf0, 0x1d7ce, 0x1d7d8,
    0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e4f0, 0x1e5f1, 0x1e950, 0x1fbf0,
];

/// Map any Unicode `Nd` decimal digit (ASCII, Devanagari `०-९`, fullwidth, ...) to its ASCII
/// `'0'..='9'` digit; `None` for every other character.
#[inline]
pub fn unicode_nd_digit(ch: char) -> Option<char> {
    let cp = ch as u32;
    if cp < 0x80 {
        return ch.is_ascii_digit().then_some(ch);
    }
    let idx = match UNICODE_ND_ZEROS.binary_search(&cp) {
        Ok(i) => i,
        Err(0) => return None,
        Err(i) => i - 1,
    };
    let base = UNICODE_ND_ZEROS[idx];
    if cp >= base && cp - base < 10 {
        Some((b'0' + (cp - base) as u8) as char)
    } else {
        None
    }
}

/// Map fullwidth ASCII (`U+FF01..=U+FF5E`), Unicode `Nd` decimal digits,
/// Mathematical Alphanumeric ASCII letters (`U+1D400..=U+1D7FF`), selected Letterlike ASCII
/// symbols (`U+2100..=U+214F`), and Small Form Variants (`U+FE50..=U+FE6B`) to ASCII.
///
/// Explicitly preserves Unicode `No` superscripts/subscripts (`²`, `₄`, `¹`) unmapped so
/// Verhoeff/Luhn validation continues rejecting non-`Nd` superscript digits.
#[inline]
fn translate_unicode_char(ch: char) -> char {
    let cp = ch as u32;
    if (0xFF01..=0xFF5E).contains(&cp) {
        // Safe: 0xFF01 - 0xFEE0 = 0x21 ('!'), 0xFF5E - 0xFEE0 = 0x7E ('~')
        return char::from_u32(cp - 0xFEE0).unwrap_or(ch);
    }
    if cp >= 0x80 {
        if let Some(d) = unicode_nd_digit(ch) {
            return d;
        }
        if (0x1D400..=0x1D7FF).contains(&cp)
            || (0xFE50..=0xFE6B).contains(&cp)
            || (0x2100..=0x214F).contains(&cp)
        {
            let mut buf = [0u8; 4];
            let mut nfkc = ch.encode_utf8(&mut buf).nfkc();
            if let (Some(a), None) = (nfkc.next(), nfkc.next()) {
                if (0x2100..=0x214F).contains(&cp) {
                    if a.is_ascii_alphabetic() {
                        return a;
                    }
                } else if a.is_ascii() && !a.is_ascii_digit() {
                    return a;
                }
            }
        }
    }
    ch
}

fn format_or_mark_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\p{Cf}\p{Mn}]").expect("valid Unicode Cf/Mn regex"))
}

fn control_or_format_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\p{Cc}\p{Cf}]").expect("valid Unicode Cc/Cf regex"))
}

fn is_cf_or_mn(ch: char) -> bool {
    if ch.is_ascii() {
        return false;
    }
    let mut buf = [0u8; 4];
    format_or_mark_re().is_match(ch.encode_utf8(&mut buf))
}

#[inline]
fn is_devanagari_mn(ch: char) -> bool {
    (0x0900..=0x097F).contains(&(ch as u32)) && is_cf_or_mn(ch)
}

#[inline]
fn is_dropped_invisible_char(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_control() && !matches!(ch, '\n' | '\r' | '\t');
    }
    is_cf_or_mn(ch)
}

fn is_cc_or_cf(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_control();
    }
    let mut buf = [0u8; 4];
    control_or_format_re().is_match(ch.encode_utf8(&mut buf))
}

fn is_dash_or_space_sep(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '-' | '\u{2010}'..='\u{2015}')
}

fn is_aadhaar_strip_sep(ch: char) -> bool {
    is_dash_or_space_sep(ch) || matches!(ch, '.' | '/' | '_' | ',')
}

fn to_ascii_digits(text: &str, strip_aadhaar_seps: bool) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let mapped = translate_unicode_char(ch);
        let skip = if strip_aadhaar_seps {
            is_aadhaar_strip_sep(mapped)
        } else {
            is_dash_or_space_sep(mapped)
        };
        if skip {
            continue;
        }
        if !mapped.is_ascii_digit() {
            return None;
        }
        out.push(mapped);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Return `true` if a decimal digit string passes the Verhoeff checksum algorithm.
///
/// Translates Unicode `Nd` decimal digits (e.g. Devanagari `०-९`) to ASCII and
/// cleanly returns `false` on non-decimal `No` superscripts/subscripts (`²`, `₄`).
pub fn verhoeff_validate(digits: &str) -> bool {
    let Some(clean) = to_ascii_digits(digits, false) else {
        return false;
    };
    let mut checksum = 0usize;
    for (idx, b) in clean.bytes().rev().enumerate() {
        let d = (b - b'0') as usize;
        checksum = VERHOEFF_D[checksum][VERHOEFF_P[idx % 8][d]];
    }
    checksum == 0
}

/// Compute the Verhoeff check digit for a partial numeric string.
/// Returns `None` if `prefix` is empty or contains non-decimal characters (such as `²`, `₄`).
pub fn verhoeff_generate(prefix: &str) -> Option<char> {
    let clean = to_ascii_digits(prefix, false)?;
    let mut checksum = 0usize;
    for (idx, b) in clean.bytes().rev().enumerate() {
        let d = (b - b'0') as usize;
        checksum = VERHOEFF_D[checksum][VERHOEFF_P[(idx + 1) % 8][d]];
    }
    Some((b'0' + VERHOEFF_INV[checksum] as u8) as char)
}

/// Alias matching Python's `verhoeff_generate_check_digit`, returning `Err` on invalid digits.
pub fn verhoeff_generate_check_digit(partial_digits: &str) -> Result<char, String> {
    verhoeff_generate(partial_digits)
        .ok_or_else(|| "partial_digits must contain only numeric digits".to_string())
}

/// Return `true` if a 13-19 digit ASCII payment-card number passes the Luhn mod-10 checksum.
pub fn luhn_validate(digits: &str) -> bool {
    let Some(clean) = to_ascii_digits(digits, false) else {
        return false;
    };
    if !(13..=19).contains(&clean.len()) {
        return false;
    }
    let bytes = clean.as_bytes();
    if bytes.iter().all(|&b| b == bytes[0]) {
        return false;
    }
    let mut total: u32 = 0;
    for (idx, &b) in bytes.iter().rev().enumerate() {
        let mut d = (b - b'0') as u32;
        if idx % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        total += d;
    }
    total.is_multiple_of(10)
}

fn is_valid_aadhaar(candidate: &str) -> bool {
    let Some(digits) = to_ascii_digits(candidate, true) else {
        return false;
    };
    if digits.len() != 12 {
        return false;
    }
    let bytes = digits.as_bytes();
    if bytes[0] == b'0' || bytes[0] == b'1' {
        return false;
    }
    if bytes.iter().all(|&b| b == bytes[0]) {
        return false;
    }
    verhoeff_validate(&digits)
}

// ============================================================================
// Compiled Regexes (all via std::sync::OnceLock; zero lookarounds, guaranteed linear-time)
// ============================================================================

const AADHAAR_NONSPACE_SEPS: &[char] = &[
    '-', '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '.', '/', '_', ',',
];

const DASH_CHARS: &[char] = &[
    '-', '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}',
];

fn aadhaar_candidate_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let space_dash = r"(?:[^\S\r\n]{1,4}|[^\S\r\n]{0,2}\r?\n[^\S\r\n]{0,2}|[^\S\r\n]{0,2}[\-\u2010-\u2015][^\S\r\n]{0,2})";
        let alt_sep = r"(?:[^\S\r\n]{0,2}[./_][^\S\r\n]{0,2})";
        let sep_3333 = r"(?:[^\S\r\n]{1,4}|[^\S\r\n]{0,2}\r?\n[^\S\r\n]{0,2}|[^\S\r\n]{0,2}[\-\u2010-\u2015./_][^\S\r\n]{0,2})";
        let sep_66 = r"(?:[^\S\r\n]{1,4}|[^\S\r\n]{0,2}\r?\n[^\S\r\n]{0,2}|[^\S\r\n]{0,2}[\-\u2010-\u2015./_][^\S\r\n]{0,2})";
        let pat = format!(
            concat!(
                "(",
                "[2-9][0-9]{{3}}{sd}?[0-9]{{4}}{sd}?[0-9]{{4}}",
                "|[2-9][0-9]{{3}}{alt}[0-9]{{4}}{alt}[0-9]{{4}}",
                "|[2-9][0-9]{{2}}{s3}[0-9]{{3}}{s3}[0-9]{{3}}{s3}[0-9]{{3}}",
                "|[2-9][0-9]{{5}}{s6}[0-9]{{6}}",
                "|[2-9][0-9]{{3}},[0-9]{{4}},[0-9]{{4}}",
                "|[2-9][0-9]{{2}},[0-9]{{3}},[0-9]{{3}},[0-9]{{3}}",
                "|[2-9],[0-9]{{2}},[0-9]{{2}},[0-9]{{2}},[0-9]{{2}},[0-9]{{3}}",
                ")"
            ),
            sd = space_dash,
            alt = alt_sep,
            s3 = sep_3333,
            s6 = sep_66,
        );
        Regex::new(&pat).expect("valid aadhaar_candidate_re")
    })
}

fn date_or_time_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:(?:19|20)\d{2}[-/.](?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])(?:[T\s](?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?|(?:0?[1-9]|[12]\d|3[01])[-/.](?:0?[1-9]|1[0-2])[-/.](?:(?:19|20)\d{2}|\d{2})|(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?)",
        )
        .expect("valid date_or_time_re")
    })
}

fn hex_digest_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[0-9A-Fa-f]{32,128}").expect("valid hex_digest_re"))
}

fn pan_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:[A-Z]{3}[ABCFGHLJPT][A-Z]|ABCDE)[0-9]{4}[A-Z]").expect("valid pan_re")
    })
}

fn pan_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(\b(?:pan|पैन)(?:\s*(?:no\.?|number|card|#))?\s*(?::\s*[\-\u2010-\u2015]|[:#=\-\u2010-\u2015])?\s*)([A-Za-z]{5}[0-9]{4}[A-Za-z])")
            .expect("valid pan_context_re")
    })
}

fn pan_strict_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\A[A-Za-z]{5}[0-9]{4}[A-Za-z]\z").expect("valid pan_strict_key_re")
    })
}

fn ifsc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Z]{4}0[A-Z0-9]{6}").expect("valid ifsc_re"))
}

fn ifsc_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(\b(?:ifsc|आईएफएससी)(?:\s*(?:code|no\.?|number|#))?\s*(?::\s*[\-\u2010-\u2015]|[:#=\-\u2010-\u2015])?\s*)([A-Za-z]{4}0[A-Za-z0-9]{6})")
            .expect("valid ifsc_context_re")
    })
}

fn bank_acct_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\b(?:bank\s*(?:account|acct|a/c)(?:\s*(?:no\.?|number|#))?|account\s*(?:no\.?|number|#)?|a/c\s*(?:no\.?|number|#)?|acct\s*(?:no\.?|number|#)?|sb\s*a/c|ca\s*no\.?|beneficiary\s*(?:account|a/c)|ifsc\s*(?::\s*[\-\u2010-\u2015]|[:#=\-\u2010-\u2015])?\s*\[?REDACTED_IFSC\]?)\s*(?::\s*[\-\u2010-\u2015]|[:#=\-\u2010-\u2015])?\s*)(\d(?:[\s\-\u2010-\u2015]?\d){8,17})",
        )
        .expect("valid bank_acct_context_re")
    })
}

fn post_ifsc_acct_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(\[REDACTED_IFSC\][\s\S]{0,60}?)(\b\d(?:[\s\-\u2010-\u2015]?\d){8,17}\b)")
            .expect("valid post_ifsc_acct_re")
    })
}

fn pre_ifsc_acct_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(\b\d(?:[\s\-\u2010-\u2015]?\d){8,17}\b)([\s\S]{0,60}?\[REDACTED_IFSC\])")
            .expect("valid pre_ifsc_acct_re")
    })
}

fn fiscal_year_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\A(?:19|20)\d{2}[\-\u2010-\u2015](?:\d{2}|\d{4})(?:\s|\z)")
            .expect("valid fiscal_year_prefix_re")
    })
}

fn currency_unit_suffix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\A\s*(?:(?:crore|cr\.?|lakh|lakhs|thousand|inr|rs\.?|rupees|usd|percent)\b|%)",
        )
        .expect("valid currency_unit_suffix_re")
    })
}

fn financial_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:₹|inr|rs\.?|rupees|usd|\$|amount|value|budget|spend|crore|lakh|cost|allocated|allocation|sanctioned|outlay|expenditure|revenue|estimate|disbursed|released|grant|worth|total|sum|payable|paid|fund(?:s|ed|ing)?)(?:\s*(?:of|is|was|=|:|\-|₹|rs\.?|inr))*\s*\z",
        )
        .expect("valid financial_prefix_re")
    })
}

fn card_formatted_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"((?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|5\d{2}|0[6-8]\d)|8[12]\d{2}|35\d{2}|3[068]\d{2})(?:[\s\-\u2010-\u2015]?\d{4}){3}|3[47]\d{2}[\s\-\u2010-\u2015]?\d{6}[\s\-\u2010-\u2015]?\d{5})",
        )
        .expect("valid card_formatted_re")
    })
}

fn card_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\b(?:credit\s*card|debit\s*card|payment\s*card|card\s*(?:no\.?|number|#)|rupay|visa|mastercard|amex)\s*(?::\s*[\-\u2010-\u2015]|[:#=\-\u2010-\u2015])?\s*)(\d(?:[\s\-\u2010-\u2015]?\d){12,18})",
        )
        .expect("valid card_context_re")
    })
}

fn card_context_cue_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:credit\s*card|debit\s*card|payment\s*card|card\s*(?:no\.?|number|#)|rupay|visa|mastercard|amex)\b")
            .expect("valid card_context_cue_re")
    })
}

fn passport_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\bpassport(?:\s*(?:no\.?|number|id|#))?\s*(?:is\s+)?(?::\s*[\-\u2010-\u2015]|[:#=\-\u2010-\u2015])?\s*)([A-PR-WYa-pr-wy][1-9]\d\s?\d{4}[1-9])",
        )
        .expect("valid passport_context_re")
    })
}

fn voter_epic_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\b(?:epic|voter(?:\s*id)?|elector(?:al)?\s*(?:photo\s*)?(?:id|card))(?:\s*(?:no\.?|number|#))?\s*(?:is\s+)?(?::\s*[\-\u2010-\u2015]|[:#=\-\u2010-\u2015])?\s*)([A-Za-z]{3}\d{7})",
        )
        .expect("valid voter_epic_context_re")
    })
}

fn voter_epic_bare_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([A-Z]{3}\d{7})").expect("valid voter_epic_bare_re"))
}

const NON_EPIC_PREFIXES: &[&str] = &[
    "ARN", "BID", "CID", "CIN", "DOC", "DIN", "EID", "GEM", "GID", "GOV", "GST", "IND", "INR",
    "INV", "NIC", "ORD", "PAN", "PID", "PIN", "PSU", "PWD", "REF", "REQ", "TAN", "TIN", "TND",
    "UID", "UTR",
];

fn driving_licence_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"([A-Z]{2}\d{2}[\s\-]?(?:19|20)\d{2}\d{7})").expect("valid driving_licence_re")
    })
}

fn driving_licence_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\b(?:driving\s*licen[cs]e|dl(?:\s*(?:no\.?|number|#)))\s*(?::\s*[\-\u2010-\u2015]|[:#=\-\u2010-\u2015])?\s*)([A-Za-z]{2}\d{2}[\s\-]?(?:19|20)\d{2}\d{7})",
        )
        .expect("valid driving_licence_context_re")
    })
}

fn upi_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let handles = concat!(
            "upi|ybl|ibl|axl|paytm|okhdfcbank|okicici|okaxis|oksbi|apl|yapl|rapl|",
            "icici|sbi|hdfcbank|axisbank|kotak|indus|federal|barodampay|pnb|cnrb|",
            "unionbank|boi|idbi|aubank|fbl|jio|airtel|postbank|idfcbank|rbl|yesbank|",
            "hsbc|citi|waaxis|wahdfcbank|waicici|wasbi|freecharge|mobikwik|amazonpay|",
            "gpay|phonepe|bharatpe|cred|slice|jupiteraxis|naviaxis|pingpay|kmbl|kbl|",
            "sib|tjsb|kvb|cub|bandhan|equitas|ujjivan|esaf|mahb|uboi|indianbank|iob|",
            "centralbank|cbin|ucobank|psb|jkbank|karb|dcb|csb|dbs|nsdl|finobank|",
            "imobile|myicici|abfspay|timecosmos|superyes|fam|ptyes|ptaxis|pthdfc|ptsbi"
        );
        let pat = format!(r"(?i)([A-Za-z0-9._-]{{2,64}})@(?:{handles})");
        Regex::new(&pat).expect("valid upi_re")
    })
}

fn upi_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\b(?:upi|vpa)(?:\s*(?:id|handle|address))?\s*(?::\s*[\-\u2010-\u2015]|[:#=\-\u2010-\u2015])?\s*)([A-Za-z0-9._-]{2,64}@[A-Za-z0-9]{2,32})",
        )
        .expect("valid upi_context_re")
    })
}

fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
            .expect("valid email_re")
    })
}

fn phone_prefixed_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let sep = r"[\s\-\u2010-\u2015.]";
        let pat = format!(
            r"(?:\(\+?91\){sep}?|\+?91{sep}?|0)([6-9]\d{{4}}{sep}?\d{{5}}|[6-9]\d{{2}}{sep}\d{{3}}{sep}\d{{4}}|[6-9]\d{{3}}{sep}\d{{3}}{sep}\d{{3}})"
        );
        Regex::new(&pat).expect("valid phone_prefixed_re")
    })
}

fn phone_std_landline_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let sep = r"[\s\-\u2010-\u2015.]";
        let pat = format!(
            concat!(
                "(",
                r"(?:\(\+?91\)|\+91){sep}?\(?0?[1-8]\d{{1,3}}\)?{sep}\d{{3,4}}(?:{sep}?\d{{3,4}})?",
                r"|\(0[1-8]\d{{1,3}}\)[\s\-\u2010-\u2015.]*\d{{3,4}}(?:[\s\-\u2010-\u2015.]?\d{{3,4}})?",
                r"|0[1-8]\d{{1,3}}[\-\u2010-\u2015]\d{{3,4}}(?:[\-\u2010-\u2015]?\d{{3,4}})?",
                r"|0[1-8]\d{{1,3}}[ \t]\d{{6,8}}",
                ")"
            ),
            sep = sep
        );
        Regex::new(&pat).expect("valid phone_std_landline_re")
    })
}

fn phone_bare_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([6-9]\d{9})").expect("valid phone_bare_re"))
}

fn phone_bare_split_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let sep = r"(?:\r\n|[\s\-\u2010-\u2015])";
        let pat = format!(
            r"([6-9]\d{{4}}{sep}\d{{5}}|[6-9]\d{{2}}{sep}\d{{3}}{sep}\d{{4}}|[6-9]\d{{3}}{sep}\d{{3}}{sep}\d{{3}}|[6-9]\d{{2}}\.\d{{3}}\.\d{{4}}|[6-9]\d{{3}}\.\d{{3}}\.\d{{3}}|[6-9]\d{{4}}\.\d{{5}})"
        );
        Regex::new(&pat).expect("valid phone_bare_split_re")
    })
}

fn phone_glued_label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let sep = r"[\s\-\u2010-\u2015.]";
        let pat = format!(
            concat!(
                r"(?i)(\b(?:phone|mobile|mob|tel|telephone|ph|cell|contact|call|helpline|whatsapp)",
                r"(?:_*no\.?|_*num(?:ber)?)?_*)",
                r"((?:\(\+?91\){sep}?|\+?91{sep}?|0)?",
                r"(?:[6-9]\d{{4}}{sep}?\d{{5}}|[6-9]\d{{2}}{sep}\d{{3}}{sep}\d{{4}}|[6-9]\d{{3}}{sep}\d{{3}}{sep}\d{{3}}))"
            ),
            sep = sep
        );
        Regex::new(&pat).expect("valid phone_glued_label_re")
    })
}

fn phone_context_cue_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:phone|mobile|mob|tel|telephone|fax|contact|call|helpline|whatsapp)\b")
            .expect("valid phone_context_cue_re")
    })
}

fn phone_prefix_cue_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:phone|mobile|mob|tel|telephone|cell|contact|call|helpline|whatsapp)(?:\s*(?:no\.?|number|#))?\s*(?::\s*[\-\u2010-\u2015]|[:#=\-\u2010-\u2015])?\s*\z")
            .expect("valid phone_prefix_cue_re")
    })
}

fn bare_phone_non_phone_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:(?:₹|inr|rs\.?|rupees|usd|\$|amount|value|budget|spend|crore|lakh|cost|allocated|allocation|sanctioned|outlay|expenditure|revenue|estimate|disbursed|released|grant|worth|total|sum|payable|paid|fund(?:s|ed|ing)?)(?:\s*(?:of|is|was|=|:|\-|₹|rs\.?|inr))*|\b(?:tender|order|ref(?:erence)?|contract|work|case|voucher|challan|bill|invoice|receipt|file|memo|docket|nit|ifb|po|wo|boq|gem|ocid|sanction|notification|gazette|advt|advertisement|scheme|project|grant|document|record|row|para|paragraph|item|lot|serial|sr\.?|sl\.?|batch|transaction|txn|utr|rrn|arn|crn|cin|din|tan|tin|grn)(?:\s*(?:id|no\.?|number|code|ref\.?|#))?)\s*(?::\s*[\-\u2010-\u2015]|[:=#\-\u2010-\u2015])?\s*\z",
        )
        .expect("valid bare_phone_non_phone_prefix_re")
    })
}

fn aadhaar_context_cue_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:aadhaar|aadhar|uidai)\b|आधार").expect("valid aadhaar_context_cue_re")
    })
}

fn official_switchboard_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:supreme\s+court\s+of\s+india|high\s+court|legal\s+services\s+authority|auditor\s+general\s+of\s+india|ministry\s+of\s+|government\s+of\s+india|www\.[a-z0-9.-]+\.(?:gov|nic)\.in)\b",
        )
        .expect("valid official_switchboard_re")
    })
}

fn police_budget_total_row_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\A[ \t]*(?:(?:Grand[ \t]+)?Total[ \t]+(?:2055|4055)|(?:2055|4055)[ \t]+Police)(?:[ \t]+\d[\d,.]*){3}[ \t]*\z")
            .expect("valid police_budget_total_row_re")
    })
}

fn number_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d+\b").expect("valid number_token_re"))
}

fn parentage_residential_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Person-context-anchored parentage (`S/o`, `D/o`, `W/o`) followed by a capitalized
        // name and an optional trailing `R/o` or residential address clause. Never matches
        // standalone `Village`, `Ward No.`, `Tehsil`, `Mohalla`, `R/o`, or `P.S.`.
        let cue = r"\b(?:[SsDdWw]/[Oo])";
        let sep = r"(?:\s*\.\s*|\s+)";
        let name_word = r"[A-Z][A-Za-z.]*";
        let name_lazy = format!(r"{name_word}(?:\s+{name_word}){{0,5}}?");
        let name = format!(r"{name_word}(?:\s+{name_word}){{0,5}}");
        let age_bridge = r"(?:\s*\((?i:late)\)|,\s*(?i:male\s+|female\s+)?(?i:aged)(?:\s+(?i:about))?\s+\d{1,3}(?:\s+(?i:years?))?)?";
        let addr_kw = r"(?i:R/[Oo]|Village|Vill\.?|Mohalla|Ward(?:\s*No\.?)?|Tehsil|Taluk(?:a)?|P\.?S\.?|Police\s+Station|District|Distt?\.?|Street|Gali|House\s*No\.?|H\.?\s*No\.?|Post(?:\s+Office)?|P\.?O\.?)";
        let cap_or_num = r"(?:[A-Z][A-Za-z0-9.\-/']*|\d+[A-Za-z0-9.\-/']*)";
        let addr_part = format!(
            r"{cap_or_num}(?:(?:\s+(?:and|of|in|at|near|No\.?))?\s+{cap_or_num}){{0,8}}"
        );
        let trailing_ro_required = format!(
            r"{age_bridge}(?:,?\s*(?i:R/[Oo])(?:\s*\.\s*|\s+){addr_part}(?:,\s*{addr_part}){{0,8}}|,?\s*(?:(?i:of)\s+{addr_part},\s*|\s*(?i:of)\s+)?(?:{addr_kw})\b(?:\s*\.\s*|\s+){addr_part}(?:,\s*{addr_part}){{0,8}})"
        );
        let pat = format!(r"({cue}{sep}(?:{name_lazy}{trailing_ro_required}|{name}))");
        Regex::new(&pat).expect("valid parentage_residential_re")
    })
}

fn parentage_stop_boundary_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\s+(?:vs\.?|versus|v\.|thru|through)\b")
            .expect("valid parentage_stop_boundary_re")
    })
}

// ============================================================================
// Lookaround-free boundary matching & UTF-8-safe normalized views
// ============================================================================

#[inline]
fn prev_char(s: &str, byte_idx: usize) -> Option<char> {
    s.get(..byte_idx)?.chars().next_back()
}

#[inline]
fn next_char(s: &str, byte_idx: usize) -> Option<char> {
    s.get(byte_idx..)?.chars().next()
}

#[inline]
fn next_char_boundary(s: &str, byte_idx: usize) -> usize {
    match s.get(byte_idx..).and_then(|rest| rest.chars().next()) {
        Some(ch) => byte_idx + ch.len_utf8(),
        None => s.len(),
    }
}

#[inline]
fn is_ascii_email_local_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '%' | '+' | '-')
}

/// Safe UTF-8 window slicing before a byte index (at most `max_chars` chars before `byte_idx`).
fn slice_before_chars(s: &str, byte_idx: usize, max_chars: usize) -> &str {
    let prefix = s.get(..byte_idx).unwrap_or("");
    let mut start = byte_idx;
    for (count, (idx, _)) in prefix.char_indices().rev().enumerate() {
        start = idx;
        if count + 1 >= max_chars {
            break;
        }
    }
    s.get(start..byte_idx).unwrap_or("")
}

/// Safe UTF-8 window slicing after a byte index (at most `max_chars` chars after `byte_idx`).
fn slice_after_chars(s: &str, byte_idx: usize, max_chars: usize) -> &str {
    let rest = s.get(byte_idx..).unwrap_or("");
    let mut end = 0usize;
    for (count, (idx, ch)) in rest.char_indices().enumerate() {
        if count >= max_chars {
            break;
        }
        end = idx + ch.len_utf8();
    }
    rest.get(..end).unwrap_or("")
}

/// UTF-8-safe view mapping transformed view byte spans back to original text byte spans.
struct MappedView {
    text: String,
    /// Byte offset in `self.text` where each character starts, plus final sentinel `self.text.len()`.
    view_starts: Vec<usize>,
    /// Start byte offset in original string for each character in `self.text`.
    orig_starts: Vec<usize>,
    /// Exclusive end byte offset in original string for each character in `self.text`.
    orig_ends: Vec<usize>,
}

impl MappedView {
    fn map_span(&self, vs: usize, ve: usize) -> Option<(usize, usize)> {
        if vs >= ve || self.orig_starts.is_empty() {
            return None;
        }
        let idx_s = self.view_starts.binary_search(&vs).ok()?;
        let idx_e = self.view_starts.binary_search(&ve).ok()?;
        if idx_s >= self.orig_starts.len() || idx_e == 0 || idx_e > self.orig_ends.len() {
            return None;
        }
        Some((self.orig_starts[idx_s], self.orig_ends[idx_e - 1]))
    }
}

struct NormalizedViews {
    keep: MappedView,
    dropped: Option<MappedView>,
}

fn build_normalized_views(text: &str) -> NormalizedViews {
    let char_cap = text.len();
    let mut keep_text = String::with_capacity(char_cap);
    let mut keep_vstarts = Vec::with_capacity(char_cap + 1);
    let mut keep_ostarts = Vec::with_capacity(char_cap);
    let mut keep_oends = Vec::with_capacity(char_cap);

    let mut has_dropped = false;
    for (orig_start, ch) in text.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        let mapped = translate_unicode_char(ch);
        if is_dropped_invisible_char(mapped) {
            has_dropped = true;
        }
        keep_vstarts.push(keep_text.len());
        keep_ostarts.push(orig_start);
        keep_oends.push(orig_end);
        keep_text.push(mapped);
    }
    keep_vstarts.push(keep_text.len());

    let dropped = if has_dropped {
        let mut d_text = String::with_capacity(keep_text.len());
        let mut d_vstarts = Vec::with_capacity(keep_ostarts.len() + 1);
        let mut d_ostarts = Vec::with_capacity(keep_ostarts.len());
        let mut d_oends = Vec::with_capacity(keep_oends.len());
        let mut actually_dropped = false;
        let mut prev_non_ascii = false;

        for (i, ch) in keep_text.chars().enumerate() {
            let keep_script_mark = prev_non_ascii && is_devanagari_mn(ch);
            if is_dropped_invisible_char(ch) && !keep_script_mark {
                actually_dropped = true;
                continue;
            }
            if !keep_script_mark {
                prev_non_ascii = !ch.is_ascii();
            }
            d_vstarts.push(d_text.len());
            d_ostarts.push(keep_ostarts[i]);
            d_oends.push(keep_oends[i]);
            d_text.push(ch);
        }
        d_vstarts.push(d_text.len());
        actually_dropped.then_some(MappedView {
            text: d_text,
            view_starts: d_vstarts,
            orig_starts: d_ostarts,
            orig_ends: d_oends,
        })
    } else {
        None
    };

    NormalizedViews {
        keep: MappedView {
            text: keep_text,
            view_starts: keep_vstarts,
            orig_starts: keep_ostarts,
            orig_ends: keep_oends,
        },
        dropped,
    }
}

/// Apply non-overlapping sorted byte-span replacements to `text`.
fn apply_span_replacements(
    text: &str,
    spans: &BTreeSet<(usize, usize)>,
    replacement: &str,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for &(start, end) in spans {
        if start < last {
            last = last.max(end);
            continue;
        }
        if let Some(prefix) = text.get(last..start) {
            out.push_str(prefix);
        }
        out.push_str(replacement);
        last = end;
    }
    if let Some(tail) = text.get(last..) {
        out.push_str(tail);
    }
    out
}

/// Find bounded matches in `view`, invoking `predicate` with `(captures, view, full_start, full_end)`.
fn collect_bounded_spans<F>(
    view: &str,
    re: &Regex,
    group: usize,
    mut predicate: F,
) -> Vec<(usize, usize)>
where
    F: FnMut(&Captures<'_>, &str, usize, usize) -> bool,
{
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < view.len() {
        let Some(caps) = re.captures_at(view, pos) else {
            break;
        };
        let Some(m0) = caps.get(0) else {
            break;
        };
        let m0_start = m0.start();
        let m0_end = m0.end();
        if let Some(target) = caps.get(group) {
            if target.start() < target.end() && predicate(&caps, view, m0_start, m0_end) {
                out.push((target.start(), target.end()));
                pos = m0_end.max(next_char_boundary(view, m0_start));
                continue;
            }
        }
        pos = next_char_boundary(view, m0_start);
    }
    out
}

fn needs_unicode_normalization_view(text: &str) -> bool {
    if text.is_ascii() {
        return text
            .bytes()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\n' | b'\r' | b'\t'));
    }
    text.chars()
        .any(|ch| translate_unicode_char(ch) != ch || is_dropped_invisible_char(ch))
}

/// Run a bounded pattern across direct fast path (when no fullwidth/Nd/Cf/Mn chars exist)
/// or normalized + Cf/Mn-dropped views.
fn replace_spans_with_views<F>(
    text: &str,
    re: &Regex,
    replacement: &str,
    group: usize,
    needs_view: bool,
    mut predicate: F,
) -> (String, bool)
where
    F: FnMut(&Captures<'_>, &str, usize, usize) -> bool,
{
    if !needs_view {
        let found = collect_bounded_spans(text, re, group, predicate);
        if found.is_empty() {
            return (text.to_string(), false);
        }
        let spans: BTreeSet<(usize, usize)> = found.into_iter().collect();
        return (apply_span_replacements(text, &spans, replacement), true);
    }

    let views = build_normalized_views(text);
    let mut spans = BTreeSet::new();
    for (s, e) in collect_bounded_spans(&views.keep.text, re, group, &mut predicate) {
        if let Some(mapped) = views.keep.map_span(s, e) {
            spans.insert(mapped);
        }
    }
    if let Some(dropped) = &views.dropped {
        for (s, e) in collect_bounded_spans(&dropped.text, re, group, &mut predicate) {
            if let Some(mapped) = dropped.map_span(s, e) {
                spans.insert(mapped);
            }
        }
    }
    if spans.is_empty() {
        return (text.to_string(), false);
    }
    (apply_span_replacements(text, &spans, replacement), true)
}

fn find_date_time_spans(text: &str) -> Vec<(usize, usize)> {
    collect_bounded_spans(text, date_or_time_re(), 0, |_caps, v, s, e| {
        !prev_char(v, s).is_some_and(|c| c.is_ascii_digit())
            && !next_char(v, e).is_some_and(|c| c.is_ascii_digit())
    })
}

fn mask_date_times(text: &str) -> String {
    let spans: BTreeSet<(usize, usize)> = find_date_time_spans(text).into_iter().collect();
    if spans.is_empty() {
        text.to_string()
    } else {
        apply_span_replacements(text, &spans, " <DT> ")
    }
}

fn compute_hex_digest_spans(src: &str) -> Vec<(usize, usize)> {
    collect_bounded_spans(src, hex_digest_re(), 0, |caps, v, s, e| {
        if prev_char(v, s).is_some_and(|c| c.is_ascii_hexdigit())
            || next_char(v, e).is_some_and(|c| c.is_ascii_hexdigit())
        {
            return false;
        }
        let tok = caps.get(0).map(|m| m.as_str()).unwrap_or("");
        matches!(tok.len(), 32 | 40 | 56 | 64 | 96 | 128)
            && tok.bytes().any(|b| b.is_ascii_alphabetic())
    })
}

fn is_inside_any_span(start: usize, end: usize, spans: &[(usize, usize)]) -> bool {
    spans.iter().any(|&(s0, s1)| s0 <= start && end <= s1)
}

fn has_number_before(masked: &str) -> bool {
    let trimmed = masked.trim_end();
    if trimmed.len() == masked.len() {
        return false; // must end with at least one whitespace
    }
    let bytes = trimmed.as_bytes();
    let mut i = bytes.len();
    while i > 0 && bytes[i - 1].is_ascii_digit() {
        i -= 1;
    }
    if i == bytes.len() {
        return false;
    }
    !prev_char(trimmed, i).is_some_and(|c| c.is_ascii_alphanumeric() || c == '/' || c == '<')
}

fn has_number_after(masked: &str) -> bool {
    let trimmed = masked.trim_start();
    if trimmed.len() == masked.len() {
        return false; // must start with at least one whitespace
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return false;
    }
    !next_char(trimmed, i).is_some_and(|c| c.is_ascii_alphanumeric() || c == '/' || c == '>')
}

fn is_statistical_table_digits(
    text: &str,
    start: usize,
    end: usize,
    matched: &str,
    cue_re: &Regex,
    is_phone_cue: bool,
) -> bool {
    if !matched.chars().any(char::is_whitespace)
        || matched.contains([
            '\n', '\r', '\u{000b}', '\u{000c}', '\u{0085}', '\u{2028}', '\u{2029}',
        ])
        || matched.chars().any(|c| AADHAAR_NONSPACE_SEPS.contains(&c))
    {
        return false;
    }
    let line_start = text
        .get(..start)
        .and_then(|s| s.rfind('\n'))
        .map(|i| i + 1)
        .unwrap_or(0);
    let line_end = text
        .get(end..)
        .and_then(|s| s.find('\n'))
        .map(|i| end + i)
        .unwrap_or(text.len());
    let line = text.get(line_start..line_end).unwrap_or("");
    if cue_re.is_match(line) {
        return false;
    }
    if is_phone_cue && police_budget_total_row_re().is_match(line) {
        return true;
    }
    let before_on_line = text.get(line_start..start).unwrap_or("");
    let after_on_line = text.get(end..line_end).unwrap_or("");
    let before_masked = mask_date_times(before_on_line);
    let after_masked = mask_date_times(after_on_line);
    let number_before = has_number_before(&before_masked);
    let number_after = has_number_after(&after_masked);
    if !(number_before || number_after) {
        return false;
    }
    let surrounding_numbers = number_token_re().find_iter(&before_masked).count()
        + number_token_re().find_iter(&after_masked).count();
    if number_before && number_after && matched.split_whitespace().count() >= 3 {
        return surrounding_numbers >= 3;
    }
    surrounding_numbers >= 4
}

fn has_local_aadhaar_cue(view_str: &str, start: usize, end: usize) -> bool {
    let line_start = view_str
        .get(..start)
        .and_then(|s| s.rfind('\n'))
        .map(|i| i + 1)
        .unwrap_or(0);
    let line_end = view_str
        .get(end..)
        .and_then(|s| s.find('\n'))
        .map(|i| end + i)
        .unwrap_or(view_str.len());
    if let Some(line) = view_str.get(line_start..line_end) {
        if aadhaar_context_cue_re().is_match(line) {
            return true;
        }
    }
    let before = slice_before_chars(view_str, start, 120);
    let after = slice_after_chars(view_str, end, 120);
    aadhaar_context_cue_re().is_match(before) || aadhaar_context_cue_re().is_match(after)
}

fn is_fiscal_year_header_sequence(matched: &str) -> bool {
    let bytes = matched.as_bytes();
    let mut groups: [(usize, usize); 3] = [(0, 0); 3];
    let mut count = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if count >= 3 || i - start != 4 {
                return false;
            }
            groups[count] = (start, i);
            count += 1;
        } else {
            i += 1;
        }
    }
    if count != 3 || groups[0].0 != 0 || groups[2].1 != bytes.len() {
        return false;
    }

    let sep1 = &matched[groups[0].1..groups[1].0];
    let sep2 = &matched[groups[1].1..groups[2].0];
    let is_ws_only = |s: &str| !s.is_empty() && s.chars().all(char::is_whitespace);
    let is_dash_or_slash = |s: &str| {
        let mut marks = 0usize;
        for c in s.chars() {
            if DASH_CHARS.contains(&c) || c == '/' {
                marks += 1;
            } else if !c.is_whitespace() {
                return false;
            }
        }
        marks == 1
    };

    let (Ok(y1), Ok(y2), Ok(y3)) = (
        matched[groups[0].0..groups[0].1].parse::<u16>(),
        matched[groups[1].0..groups[1].1].parse::<u16>(),
        matched[groups[2].0..groups[2].1].parse::<u16>(),
    ) else {
        return false;
    };
    if !(1900..=2100).contains(&y1) || !(1900..=2100).contains(&y2) || !(1900..=2100).contains(&y3)
    {
        return false;
    }

    let first_fy = y2 == y1 + 1 && (y3 == y2 || y3 == y1 + 2 || y3 == y1 || y3 + 1 == y1);
    let second_fy = y3 == y2 + 1 && (y1 == y2 || y1 == y3 || y1 + 1 == y2 || y1 == y2 + 2);
    let monotonic_asc = y2 == y1 + 1 && y3 == y2 + 1;
    let monotonic_desc = y1 == y2 + 1 && y2 == y3 + 1;

    match (
        is_dash_or_slash(sep1),
        is_ws_only(sep1),
        is_dash_or_slash(sep2),
        is_ws_only(sep2),
    ) {
        // e.g. "2024 - 2025    2025", "2023-2024  2024", "2025 - 2026  2025", "2026 - 2027  2025"
        (true, false, false, true) => first_fy,
        // e.g. "2025    2025 - 2026", "2026    2025 - 2026", "2024  2025 - 2026"
        (false, true, true, false) => second_fy,
        // e.g. "2023 2024 2025", "2024  2025  2025", "2025 2024 2023"
        (false, true, false, true) => first_fy || second_fy || monotonic_desc,
        // e.g. "2023-2024-2025", "2023/2024/2025"
        (true, false, true, false) => monotonic_asc || monotonic_desc,
        _ => false,
    }
}

fn aadhaar_spans(
    text: &str,
    skip_spans: &[(usize, usize)],
    needs_view: bool,
) -> (Vec<(usize, usize)>, bool) {
    let views = if !needs_view {
        None
    } else {
        Some(build_normalized_views(text))
    };
    let keep_str: &str = match &views {
        Some(v) => &v.keep.text,
        None => text,
    };

    if !needs_view && !aadhaar_candidate_re().is_match(keep_str) {
        return (Vec::new(), false);
    }

    let mut found_orig = BTreeSet::new();
    let mut found_keep = BTreeSet::new();

    let mut collect_from_view = |view_str: &str, mapper: Option<&MappedView>, is_keep: bool| {
        let mut pos = 0usize;
        while pos < view_str.len() {
            let Some(caps) = aadhaar_candidate_re().captures_at(view_str, pos) else {
                break;
            };
            let Some(m1) = caps.get(1) else {
                break;
            };
            let s = m1.start();
            let e = m1.end();
            let matched = m1.as_str();

            let skip_leading_digit_run = |src: &str, start: usize| -> usize {
                let mut jump = start;
                while let Some(c) = next_char(src, jump) {
                    if c.is_ascii_digit() {
                        jump += c.len_utf8();
                    } else {
                        break;
                    }
                }
                jump.max(next_char_boundary(src, start))
            };

            let left_digit = prev_char(view_str, s).is_some_and(|c| c.is_ascii_digit());
            let right_digit = next_char(view_str, e).is_some_and(|c| c.is_ascii_digit());
            if left_digit || right_digit {
                if left_digit {
                    // Skip past the current contiguous digit run to guarantee O(N).
                    pos = skip_leading_digit_run(view_str, s);
                } else {
                    pos = next_char_boundary(view_str, s);
                }
                continue;
            }

            // Comma-separated plot lists: (?<!,) ... (?!,\d)
            if matched.contains(',') {
                let prev_comma = prev_char(view_str, s) == Some(',');
                let next_comma_digit = view_str
                    .get(e..)
                    .and_then(|r| r.strip_prefix(','))
                    .and_then(|r| r.chars().next())
                    .is_some_and(|c| c.is_ascii_digit());
                if prev_comma || next_comma_digit {
                    pos = skip_leading_digit_run(view_str, s);
                    continue;
                }
            }

            // URL percent-escape guard (e.g. "LDCE,%202022_311224.pdf")
            if prev_char(view_str, s) == Some('%') {
                pos = skip_leading_digit_run(view_str, s);
                continue;
            }

            if !is_valid_aadhaar(matched) {
                pos = skip_leading_digit_run(view_str, s);
                continue;
            }

            let local_cue = has_local_aadhaar_cue(view_str, s, e);

            if !local_cue {
                // Single-dot 6.6 looks like a decimal figure unless an Aadhaar cue is present.
                if matched.matches('.').count() == 1 {
                    let mut it = matched.split('.');
                    if let (Some(a), Some(b), None) = (it.next(), it.next(), it.next()) {
                        if a.len() == 6
                            && b.len() == 6
                            && a.bytes().all(|x| x.is_ascii_digit())
                            && b.bytes().all(|x| x.is_ascii_digit())
                        {
                            pos = skip_leading_digit_run(view_str, s);
                            continue;
                        }
                    }
                }
                // Preserve valid IPv4 literals (4 dot-separated octets 0..=255) when no cue.
                if matched.matches('.').count() == 3 {
                    let parts: Vec<&str> = matched.split('.').collect();
                    if parts.len() == 4
                        && parts.iter().all(|p| {
                            !p.is_empty()
                                && p.bytes().all(|x| x.is_ascii_digit())
                                && p.parse::<u16>().is_ok_and(|v| v <= 255)
                        })
                    {
                        pos = skip_leading_digit_run(view_str, s);
                        continue;
                    }
                }
                // Preserve budget/table fiscal-year column headers (e.g. "2024 - 2025    2025",
                // "2023-2024  2024", "2023 2024 2025") whose 12 digits happen to pass Verhoeff.
                if is_fiscal_year_header_sequence(matched) {
                    pos = skip_leading_digit_run(view_str, s);
                    continue;
                }
                // Preserve comma-grouped currency / financial figures when no cue.
                if matched.contains(',') {
                    let prefix = slice_before_chars(view_str, s, 36);
                    let suffix = slice_after_chars(view_str, e, 24);
                    if financial_prefix_re().is_match(prefix)
                        || currency_unit_suffix_re().is_match(suffix)
                    {
                        pos = skip_leading_digit_run(view_str, s);
                        continue;
                    }
                }
            }

            let orig_span = match mapper {
                Some(m) => match m.map_span(s, e) {
                    Some(sp) => sp,
                    None => {
                        pos = next_char_boundary(view_str, s);
                        continue;
                    }
                },
                None => (s, e),
            };

            if is_inside_any_span(orig_span.0, orig_span.1, skip_spans) {
                pos = skip_leading_digit_run(view_str, s);
                continue;
            }

            found_orig.insert(orig_span);
            if is_keep {
                found_keep.insert((s, e, orig_span.0, orig_span.1, local_cue));
            } else if let Some(ref v) = views {
                // Map orig_span back into keep_str indices for tabular-exemption calculation.
                let ks = v
                    .keep
                    .orig_starts
                    .binary_search(&orig_span.0)
                    .ok()
                    .and_then(|i| v.keep.view_starts.get(i).copied());
                let ke = v
                    .keep
                    .orig_ends
                    .binary_search(&orig_span.1)
                    .ok()
                    .and_then(|i| v.keep.view_starts.get(i + 1).copied());
                if let (Some(ks), Some(ke)) = (ks, ke) {
                    let eff_cue = local_cue || has_local_aadhaar_cue(&v.keep.text, ks, ke);
                    found_keep.insert((ks, ke, orig_span.0, orig_span.1, eff_cue));
                } else {
                    found_keep.insert((0, 0, orig_span.0, orig_span.1, local_cue));
                }
            }

            pos = e.max(next_char_boundary(view_str, s));
        }
    };

    if let Some(ref v) = views {
        collect_from_view(&v.keep.text, Some(&v.keep), true);
        if let Some(ref d) = v.dropped {
            collect_from_view(&d.text, Some(d), false);
        }
    } else {
        collect_from_view(keep_str, None, true);
    }

    if found_orig.is_empty() {
        return (Vec::new(), false);
    }

    // Tabular exemption: exclude candidate tokens themselves AND date/time spans from
    // surrounding plain-number counts, while keeping date exclusion distinct so adjacent
    // coincident cells inside a genuine >=8-column numeric row don't mask each other's adjacency.
    let tokens: Vec<(usize, usize)> = number_token_re()
        .find_iter(keep_str)
        .map(|m| (m.start(), m.end()))
        .collect();
    let token_starts: Vec<usize> = tokens.iter().map(|t| t.0).collect();
    let mut excluded = vec![false; tokens.len()];
    let mut date_excluded = vec![false; tokens.len()];

    for &(ks, ke, _, _, _) in &found_keep {
        if ks < ke {
            let lo = token_starts.partition_point(|&t| t < ks);
            let hi = token_starts.partition_point(|&t| t < ke);
            for flag in excluded.iter_mut().take(hi).skip(lo) {
                *flag = true;
            }
        }
    }
    for (ds, de) in find_date_time_spans(keep_str) {
        let lo = token_starts.partition_point(|&t| t < ds);
        let hi = token_starts.partition_point(|&t| t < de);
        for idx in lo..hi {
            excluded[idx] = true;
            date_excluded[idx] = true;
        }
    }

    let mut plain_prefix = Vec::with_capacity(tokens.len() + 1);
    plain_prefix.push(0usize);
    for &ex in &excluded {
        let prev = *plain_prefix.last().unwrap_or(&0);
        plain_prefix.push(prev + usize::from(!ex));
    }

    let newlines: Vec<usize> = keep_str.match_indices('\n').map(|(i, _)| i).collect();

    let mut redact = BTreeSet::new();
    let mut kept_any = false;

    for &(ks, ke, orig_s, orig_e, local_cue) in &found_keep {
        if local_cue {
            redact.insert((orig_s, orig_e));
            continue;
        }
        let span_text = if ks < ke {
            keep_str.get(ks..ke).unwrap_or("")
        } else {
            ""
        };
        let orig_text = text.get(orig_s..orig_e).unwrap_or("");
        if span_text.is_empty()
            || !span_text.chars().any(char::is_whitespace)
            || span_text.contains([
                '\n', '\r', '\u{000b}', '\u{000c}', '\u{0085}', '\u{2028}', '\u{2029}',
            ])
            || orig_text.contains([
                '\n', '\r', '\u{000b}', '\u{000c}', '\u{0085}', '\u{2028}', '\u{2029}',
            ])
            || span_text
                .chars()
                .any(|c| AADHAAR_NONSPACE_SEPS.contains(&c))
        {
            redact.insert((orig_s, orig_e));
            continue;
        }
        let nl = newlines.partition_point(|&i| i < ks);
        let line_start = if nl > 0 { newlines[nl - 1] + 1 } else { 0 };
        let nl_end = newlines.partition_point(|&i| i < ke);
        if nl != nl_end {
            redact.insert((orig_s, orig_e));
            continue;
        }
        let line_end = if nl_end < newlines.len() {
            newlines[nl_end]
        } else {
            keep_str.len()
        };

        let first = token_starts.partition_point(|&t| t < line_start);
        let last = token_starts.partition_point(|&t| t < line_end);
        let own_first = token_starts.partition_point(|&t| t < ks);
        let own_last = token_starts.partition_point(|&t| t < ke);

        let surrounding_numbers = plain_prefix[last].saturating_sub(plain_prefix[first]);
        let number_before = own_first > first
            && !date_excluded[own_first - 1]
            && keep_str
                .get(tokens[own_first - 1].1..ks)
                .is_some_and(|gap| !gap.is_empty() && gap.chars().all(char::is_whitespace));
        let number_after = own_last < last
            && !date_excluded[own_last]
            && keep_str
                .get(ke..tokens[own_last].0)
                .is_some_and(|gap| !gap.is_empty() && gap.chars().all(char::is_whitespace));

        if (number_before && number_after && surrounding_numbers >= 4)
            || ((number_before || number_after) && surrounding_numbers >= 5)
        {
            kept_any = true;
            continue;
        }
        redact.insert((orig_s, orig_e));
    }

    (redact.into_iter().collect(), kept_any)
}

fn record_redaction(redactions: &mut Vec<String>, tag: &str) {
    if !redactions.iter().any(|t| t == tag) {
        redactions.push(tag.to_string());
    }
}

fn is_plausible_bank_account(candidate: &str, view: &str, cand_end: usize) -> bool {
    if fiscal_year_prefix_re().is_match(candidate) {
        return false;
    }
    if !find_date_time_spans(candidate).is_empty() {
        return false;
    }
    if candidate.chars().any(char::is_whitespace) {
        let suffix = slice_after_chars(view, cand_end, 24);
        if currency_unit_suffix_re().is_match(suffix) {
            return false;
        }
    }
    true
}

const OFFICIAL_ROLE_LOCAL_PARTS: &[&str] = &[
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
];

fn is_personal_email(local: &str, domain: &str) -> bool {
    let local_l = local.to_ascii_lowercase();
    let domain_l = domain.to_ascii_lowercase();
    let is_official_domain = domain_l == "gov.in"
        || domain_l == "nic.in"
        || domain_l.ends_with(".gov.in")
        || domain_l.ends_with(".nic.in");
    !(is_official_domain && OFFICIAL_ROLE_LOCAL_PARTS.contains(&local_l.as_str()))
}

fn count_effective_digits(text: &str, needs_view: bool) -> (usize, bool, bool) {
    if !needs_view {
        let mut digits = 0usize;
        let mut has_zero = false;
        let mut has_at = false;
        for &b in text.as_bytes() {
            if b.is_ascii_digit() {
                digits += 1;
                if b == b'0' {
                    has_zero = true;
                }
            } else if b == b'@' {
                has_at = true;
            }
        }
        return (digits, has_zero, has_at);
    }
    let mut digits = 0usize;
    let mut has_zero = false;
    let mut has_at = false;
    for ch in text.chars() {
        let mapped = translate_unicode_char(ch);
        if mapped.is_ascii_digit() {
            digits += 1;
            if mapped == '0' {
                has_zero = true;
            }
        } else if mapped == '@' {
            has_at = true;
        }
    }
    (digits, has_zero, has_at)
}

#[inline]
fn is_whole_hex_digest(text: &str) -> bool {
    matches!(text.len(), 32 | 40 | 56 | 64 | 96 | 128)
        && text.bytes().all(|b| b.is_ascii_hexdigit())
        && text.bytes().any(|b| b.is_ascii_alphabetic())
}

fn scrub_parentage_residential(text: &str, needs_view: bool) -> (String, bool) {
    let collect_in = |view: &str| -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        for m in parentage_residential_re().find_iter(view) {
            let s = m.start();
            let mut e = m.end();
            if prev_char(view, s).is_some_and(|c| c == '/' || c.is_alphanumeric()) {
                continue;
            }
            let before_60 = slice_before_chars(view, s, 60);
            if before_60
                .rsplit(char::is_whitespace)
                .next()
                .is_some_and(|tok| tok.contains("://"))
            {
                continue;
            }
            if let Some(matched) = view.get(s..e) {
                if let Some(stop) = parentage_stop_boundary_re().find(matched) {
                    if stop.start() > 0 {
                        e = s + stop.start();
                    }
                }
            }
            if s < e {
                out.push((s, e));
            }
        }
        out
    };

    if !needs_view {
        let found = collect_in(text);
        if found.is_empty() {
            return (text.to_string(), false);
        }
        let spans: BTreeSet<(usize, usize)> = found.into_iter().collect();
        return (
            apply_span_replacements(text, &spans, "[REDACTED_ADDRESS]"),
            true,
        );
    }

    let views = build_normalized_views(text);
    let mut spans = BTreeSet::new();
    for (s, e) in collect_in(&views.keep.text) {
        if let Some(mapped) = views.keep.map_span(s, e) {
            spans.insert(mapped);
        }
    }
    if let Some(dropped) = &views.dropped {
        for (s, e) in collect_in(&dropped.text) {
            if let Some(mapped) = dropped.map_span(s, e) {
                spans.insert(mapped);
            }
        }
    }
    if spans.is_empty() {
        return (text.to_string(), false);
    }
    (
        apply_span_replacements(text, &spans, "[REDACTED_ADDRESS]"),
        true,
    )
}

fn scrub_pii_once(text: &str) -> (String, Vec<String>, bool) {
    if is_whole_hex_digest(text) {
        return (text.to_string(), Vec::new(), false);
    }
    let needs_view = needs_unicode_normalization_view(text);
    let (mut digit_count, mut has_zero, mut has_at) = count_effective_digits(text, needs_view);
    let has_slash = text.contains('/') || text.contains('\u{ff0f}');
    if digit_count == 0 && !has_at && !has_slash {
        return (text.to_string(), Vec::new(), false);
    }

    let mut redactions = Vec::new();
    let mut cleaned = text.to_string();
    let mut kept_table_numbers = false;

    // 0. Luhn-validated payment card numbers (before Aadhaar so 16-digit cards are not split as 12-digit Aadhaar)
    if digit_count >= 13 {
        let (next, c_hit_1) = replace_spans_with_views(
            &cleaned,
            card_context_re(),
            "[REDACTED_CARD]",
            2,
            needs_view,
            |caps, v, _s, e| {
                if next_char(v, e).is_some_and(|c| c.is_ascii_digit()) {
                    return false;
                }
                caps.get(2).is_some_and(|m| luhn_validate(m.as_str()))
            },
        );
        cleaned = next;

        let mut card_kept = false;
        let (next, c_hit_2) = replace_spans_with_views(
            &cleaned,
            card_formatted_re(),
            "[REDACTED_CARD]",
            1,
            needs_view,
            |caps, v, s, e| {
                if prev_char(v, s).is_some_and(|c| c.is_ascii_alphanumeric())
                    || next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric())
                {
                    return false;
                }
                let raw_card = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                if !luhn_validate(raw_card) {
                    return false;
                }
                let prefix = slice_before_chars(v, s, 36);
                let suffix = slice_after_chars(v, e, 24);
                if financial_prefix_re().is_match(prefix)
                    || currency_unit_suffix_re().is_match(suffix)
                {
                    return false;
                }
                if is_statistical_table_digits(v, s, e, raw_card, card_context_cue_re(), false) {
                    card_kept = true;
                    return false;
                }
                true
            },
        );
        cleaned = next;
        kept_table_numbers |= card_kept;
        if c_hit_1 || c_hit_2 {
            record_redaction(&mut redactions, "payment_card");
            (digit_count, has_zero, has_at) = count_effective_digits(&cleaned, needs_view);
        }
    }

    // 1. Aadhaar (12-digit Verhoeff-validated), skipping substrings inside whole hex digests
    if digit_count >= 12 {
        let hex_digest_spans = if cleaned.len() >= 32 {
            compute_hex_digest_spans(&cleaned)
        } else {
            Vec::new()
        };
        let (a_spans, a_kept) = aadhaar_spans(&cleaned, &hex_digest_spans, needs_view);
        kept_table_numbers |= a_kept;
        if !a_spans.is_empty() {
            record_redaction(&mut redactions, "aadhaar");
            let span_set: BTreeSet<(usize, usize)> = a_spans.into_iter().collect();
            cleaned = apply_span_replacements(&cleaned, &span_set, "[REDACTED_AADHAAR]");
            (digit_count, has_zero, has_at) = count_effective_digits(&cleaned, needs_view);
        }
    }

    // 2. Standalone PAN (strict uppercase when bare; case-insensitive after explicit PAN cue)
    if digit_count >= 4 && cleaned.len() >= 10 {
        let (next, pan_hit_1) = replace_spans_with_views(
            &cleaned,
            pan_context_re(),
            "[REDACTED_PAN]",
            2,
            needs_view,
            |_c, v, _s, e| !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric()),
        );
        cleaned = next;
        let (next, pan_hit_2) = replace_spans_with_views(
            &cleaned,
            pan_re(),
            "[REDACTED_PAN]",
            0,
            needs_view,
            |_c, v, s, e| {
                !prev_char(v, s).is_some_and(|c| c.is_ascii_alphanumeric())
                    && !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric())
            },
        );
        cleaned = next;
        if pan_hit_1 || pan_hit_2 {
            record_redaction(&mut redactions, "pan");
            (digit_count, has_zero, has_at) = count_effective_digits(&cleaned, needs_view);
        }
    }

    // 3. Bank IFSC codes
    if has_zero && cleaned.len() >= 11 {
        let (next, ifsc_hit_1) = replace_spans_with_views(
            &cleaned,
            ifsc_context_re(),
            "[REDACTED_IFSC]",
            2,
            needs_view,
            |_c, v, _s, e| !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric()),
        );
        cleaned = next;
        let (next, ifsc_hit_2) = replace_spans_with_views(
            &cleaned,
            ifsc_re(),
            "[REDACTED_IFSC]",
            0,
            needs_view,
            |_c, v, s, e| {
                !prev_char(v, s).is_some_and(|c| c.is_ascii_alphanumeric())
                    && !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric())
            },
        );
        cleaned = next;
        if ifsc_hit_1 || ifsc_hit_2 {
            record_redaction(&mut redactions, "ifsc");
            (digit_count, has_zero, has_at) = count_effective_digits(&cleaned, needs_view);
        }
    }

    // 4. Bank account numbers (in explicit banking context or adjacent to IFSC)
    if digit_count >= 9 {
        let (next, acct_hit_1) = replace_spans_with_views(
            &cleaned,
            bank_acct_context_re(),
            "[REDACTED_BANK_ACCOUNT]",
            2,
            needs_view,
            |caps, v, _s, e| {
                if next_char(v, e).is_some_and(|c| c.is_ascii_digit()) {
                    return false;
                }
                caps.get(2)
                    .is_some_and(|m| is_plausible_bank_account(m.as_str(), v, m.end()))
            },
        );
        cleaned = next;
        let (acct_hit_2, acct_hit_3) = if cleaned.contains("[REDACTED_IFSC]") {
            let (next, hit_post) = replace_spans_with_views(
                &cleaned,
                post_ifsc_acct_re(),
                "[REDACTED_BANK_ACCOUNT]",
                2,
                needs_view,
                |caps, v, _s, _e| {
                    caps.get(2).is_some_and(|m| {
                        is_plausible_bank_account(m.as_str(), v, m.end())
                            && !financial_prefix_re().is_match(slice_before_chars(v, m.start(), 36))
                            && !currency_unit_suffix_re().is_match(slice_after_chars(
                                v,
                                m.end(),
                                24,
                            ))
                    })
                },
            );
            cleaned = next;
            let (next2, hit_pre) = replace_spans_with_views(
                &cleaned,
                pre_ifsc_acct_re(),
                "[REDACTED_BANK_ACCOUNT]",
                1,
                needs_view,
                |caps, v, _s, _e| {
                    caps.get(1).is_some_and(|m| {
                        !prev_char(v, m.start()).is_some_and(|c| c.is_ascii_digit())
                            && !next_char(v, m.end()).is_some_and(|c| c.is_ascii_digit())
                            && is_plausible_bank_account(m.as_str(), v, m.end())
                            && !financial_prefix_re().is_match(slice_before_chars(v, m.start(), 36))
                            && !currency_unit_suffix_re().is_match(slice_after_chars(
                                v,
                                m.end(),
                                24,
                            ))
                    })
                },
            );
            cleaned = next2;
            (hit_post, hit_pre)
        } else {
            (false, false)
        };
        if acct_hit_1 || acct_hit_2 || acct_hit_3 {
            record_redaction(&mut redactions, "bank_account");
            (digit_count, has_zero, has_at) = count_effective_digits(&cleaned, needs_view);
        }
    }

    // 5. Personal email addresses & UPI VPAs (short-circuit if neither '@' nor fullwidth '＠' present)
    if has_at {
        let (next, email_hit) = replace_spans_with_views(
            &cleaned,
            email_re(),
            "[REDACTED_EMAIL]",
            0,
            needs_view,
            |caps, v, s, e| {
                if prev_char(v, s).is_some_and(is_ascii_email_local_char) {
                    return false;
                }
                if let Some(nc) = next_char(v, e) {
                    if nc.is_ascii_alphanumeric() || nc == '-' {
                        return false;
                    }
                    if nc == '.' {
                        if let Some(after_dot) = v.get(e + 1..).and_then(|r| r.chars().next()) {
                            if after_dot.is_ascii_alphanumeric() || after_dot == '-' {
                                return false;
                            }
                        }
                    }
                }
                let local = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let domain = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                is_personal_email(local, domain)
            },
        );
        cleaned = next;
        if email_hit {
            record_redaction(&mut redactions, "email");
        }

        // 5b. UPI VPAs
        if cleaned.contains(['@', '\u{ff20}', '\u{fe6b}']) {
            let (next, upi_hit_1) = replace_spans_with_views(
                &cleaned,
                upi_context_re(),
                "[REDACTED_UPI]",
                2,
                needs_view,
                |_c, v, _s, e| {
                    !next_char(v, e)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                },
            );
            cleaned = next;
            let (next, upi_hit_2) = replace_spans_with_views(
                &cleaned,
                upi_re(),
                "[REDACTED_UPI]",
                0,
                needs_view,
                |_c, v, s, e| {
                    !prev_char(v, s)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                        && !next_char(v, e)
                            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                },
            );
            cleaned = next;
            if upi_hit_1 || upi_hit_2 {
                record_redaction(&mut redactions, "upi");
            }
        }
        if email_hit || redactions.iter().any(|t| t == "upi") {
            (digit_count, has_zero, _) = count_effective_digits(&cleaned, needs_view);
        }
    }

    // 6. Indian Passport (contextual), Voter EPIC (contextual), and Driving Licence
    if digit_count >= 7 {
        let (next, pp_hit) = replace_spans_with_views(
            &cleaned,
            passport_context_re(),
            "[REDACTED_PASSPORT]",
            2,
            needs_view,
            |_c, v, _s, e| !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric()),
        );
        cleaned = next;
        if pp_hit {
            record_redaction(&mut redactions, "passport");
        }

        let (next, epic_hit_1) = replace_spans_with_views(
            &cleaned,
            voter_epic_context_re(),
            "[REDACTED_VOTER_ID]",
            2,
            needs_view,
            |_c, v, _s, e| !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric()),
        );
        cleaned = next;
        let (next, epic_hit_2) = replace_spans_with_views(
            &cleaned,
            voter_epic_bare_re(),
            "[REDACTED_VOTER_ID]",
            1,
            needs_view,
            |caps, v, s, e| {
                if prev_char(v, s)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '/' || c == '_')
                    || next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return false;
                }
                let tok = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                if tok.len() != 10 {
                    return false;
                }
                let pfx = &tok[..3];
                if NON_EPIC_PREFIXES.contains(&pfx) {
                    return false;
                }
                // Require at least two distinct letters and non-trivial digit sequence
                // to avoid matching generic boilerplate codes like AAA0000001.
                let b = pfx.as_bytes();
                if b[0] == b[1] && b[1] == b[2] {
                    return false;
                }
                // Avoid matching URLs (e.g., https://.../ABC1234567) or tender/case/order IDs
                let before_low = slice_before_chars(v, s, 40).to_ascii_lowercase();
                !(before_low.contains("://")
                    || before_low.contains("tender")
                    || before_low.contains("gem/")
                    || before_low.contains("case")
                    || before_low.contains("order")
                    || before_low.contains("ref")
                    || before_low.contains("notification")
                    || before_low.contains("ifsc"))
            },
        );
        cleaned = next;
        let epic_hit = epic_hit_1 || epic_hit_2;
        if epic_hit {
            record_redaction(&mut redactions, "voter_id");
        }

        let mut dl_hit = false;
        if digit_count >= 13 {
            let (next, dl_hit_1) = replace_spans_with_views(
                &cleaned,
                driving_licence_context_re(),
                "[REDACTED_DRIVING_LICENCE]",
                2,
                needs_view,
                |_c, v, _s, e| !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric()),
            );
            cleaned = next;
            let (next, dl_hit_2) = replace_spans_with_views(
                &cleaned,
                driving_licence_re(),
                "[REDACTED_DRIVING_LICENCE]",
                1,
                needs_view,
                |_c, v, s, e| {
                    !prev_char(v, s).is_some_and(|c| c.is_ascii_alphanumeric())
                        && !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric())
                },
            );
            cleaned = next;
            dl_hit = dl_hit_1 || dl_hit_2;
            if dl_hit {
                record_redaction(&mut redactions, "driving_licence");
            }
        }
        if pp_hit || epic_hit || dl_hit {
            (digit_count, _, _) = count_effective_digits(&cleaned, needs_view);
        }
    }

    let _ = has_zero;

    // 7. Indian mobile numbers & STD landlines
    if digit_count >= 10 {
        let (next, phone_hit_0) = replace_spans_with_views(
            &cleaned,
            phone_glued_label_re(),
            "[REDACTED_PHONE]",
            2,
            needs_view,
            |caps, v, _s, e| {
                if next_char(v, e).is_some_and(char::is_alphanumeric) {
                    return false;
                }
                let raw_num = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let digits: String = raw_num.chars().filter(|c| c.is_ascii_digit()).collect();
                !(digits.len() == 10 && digits.ends_with("00000"))
            },
        );
        cleaned = next;

        let (next, phone_hit_1) = replace_spans_with_views(
            &cleaned,
            phone_prefixed_re(),
            "[REDACTED_PHONE]",
            0,
            needs_view,
            |caps, v, s, e| {
                if prev_char(v, s).is_some_and(char::is_alphanumeric)
                    || next_char(v, e).is_some_and(char::is_alphanumeric)
                {
                    return false;
                }
                let raw = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let has_explicit_prefix = raw.starts_with('+') || raw.starts_with('(');
                if !has_explicit_prefix {
                    // Reject decimal fractions like 123.919876543210 or 123.09876543210
                    if v.get(..s).is_some_and(|p| {
                        p.ends_with('.')
                            && p.len() >= 2
                            && prev_char(p, p.len() - 1).is_some_and(|c| c.is_ascii_digit())
                    }) {
                        return false;
                    }
                    if prev_char(v, s) == Some('₹') {
                        return false;
                    }
                    let prefix_window = slice_before_chars(v, s, 36);
                    let has_phone_cue = phone_prefix_cue_re().is_match(prefix_window);
                    if !has_phone_cue {
                        // Reject bare single-dot `91.<10 digits>` decimal floats (percentages, longitudes, outlays)
                        if raw.starts_with("91.") && raw.matches('.').count() == 1 {
                            return false;
                        }
                        if bare_phone_non_phone_prefix_re().is_match(prefix_window) {
                            return false;
                        }
                        let suffix = slice_after_chars(v, e, 24);
                        if currency_unit_suffix_re().is_match(suffix) {
                            return false;
                        }
                    }
                }
                true
            },
        );
        cleaned = next;

        let (next, phone_hit_std) = replace_spans_with_views(
            &cleaned,
            phone_std_landline_re(),
            "[REDACTED_PHONE]",
            1,
            needs_view,
            |caps, v, s, e| {
                if prev_char(v, s).is_some_and(char::is_alphanumeric)
                    || next_char(v, e).is_some_and(char::is_alphanumeric)
                {
                    return false;
                }
                let raw = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let mut digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
                if raw.starts_with("(+91") || raw.starts_with("(91") || raw.starts_with("+91") {
                    if digits.len() >= 2 {
                        digits = digits[2..].to_string();
                    }
                    if let Some(stripped) = digits.strip_prefix('0') {
                        digits = stripped.to_string();
                    }
                } else if let Some(stripped) = digits.strip_prefix('0') {
                    digits = stripped.to_string();
                }
                if digits.len() != 10 {
                    return false;
                }
                let line_start = v
                    .get(..s)
                    .and_then(|p| p.rfind('\n'))
                    .map(|i| i + 1)
                    .unwrap_or(0);
                let line_end = v
                    .get(e..)
                    .and_then(|p| p.find('\n'))
                    .map(|i| e + i)
                    .unwrap_or(v.len());
                let line = v.get(line_start..line_end).unwrap_or("");
                // Preserve official statutory/judicial office switchboard numbers published alongside (Fax).
                if line.to_ascii_lowercase().contains("(fax)")
                    && official_switchboard_re().is_match(line)
                {
                    return false;
                }
                let prefix_window = slice_before_chars(v, s, 36);
                let has_phone_cue = phone_prefix_cue_re().is_match(prefix_window);
                if !raw.starts_with('(')
                    && !raw.starts_with('+')
                    && !raw.chars().any(|c| DASH_CHARS.contains(&c))
                    && !phone_context_cue_re().is_match(line)
                {
                    return false;
                }
                if !has_phone_cue && bare_phone_non_phone_prefix_re().is_match(prefix_window) {
                    return false;
                }
                true
            },
        );
        cleaned = next;

        let mut split_kept = false;
        let (next, phone_hit_2) = replace_spans_with_views(
            &cleaned,
            phone_bare_split_re(),
            "[REDACTED_PHONE]",
            0,
            needs_view,
            |caps, v, s, e| {
                if prev_char(v, s).is_some_and(char::is_alphanumeric)
                    || next_char(v, e).is_some_and(char::is_alphanumeric)
                {
                    return false;
                }
                let raw = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let prefix_window = slice_before_chars(v, s, 36);
                let has_phone_cue = phone_prefix_cue_re().is_match(prefix_window);
                if raw.matches('.').count() == 1 && !has_phone_cue {
                    let suffix = slice_after_chars(v, e, 24);
                    if bare_phone_non_phone_prefix_re().is_match(prefix_window)
                        || currency_unit_suffix_re().is_match(suffix)
                    {
                        return false;
                    }
                }
                if is_statistical_table_digits(v, s, e, raw, phone_context_cue_re(), true) {
                    split_kept = true;
                    return false;
                }
                true
            },
        );
        cleaned = next;
        kept_table_numbers |= split_kept;

        let (next, phone_hit_3) = replace_spans_with_views(
            &cleaned,
            phone_bare_re(),
            "[REDACTED_PHONE]",
            0,
            needs_view,
            |caps, v, s, e| {
                if prev_char(v, s).is_some_and(|c| c.is_alphanumeric() || c == '₹')
                    || next_char(v, e).is_some_and(char::is_alphanumeric)
                {
                    return false;
                }
                // Reject decimal fractions like 123.9876543210
                if v.get(..s).is_some_and(|p| {
                    p.ends_with('.')
                        && p.len() >= 2
                        && prev_char(p, p.len() - 1).is_some_and(|c| c.is_ascii_digit())
                }) {
                    return false;
                }
                let digits = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let prefix_window = slice_before_chars(v, s, 36);
                if phone_prefix_cue_re().is_match(prefix_window) {
                    return true;
                }
                if digits.ends_with("00000") {
                    return false;
                }
                if bare_phone_non_phone_prefix_re().is_match(prefix_window) {
                    return false;
                }
                let suffix = slice_after_chars(v, e, 24);
                !currency_unit_suffix_re().is_match(suffix)
            },
        );
        cleaned = next;

        if phone_hit_0 || phone_hit_1 || phone_hit_std || phone_hit_2 || phone_hit_3 {
            record_redaction(&mut redactions, "phone");
        }
    }

    // 8. Person-context-anchored residential parentage/address patterns (`S/o`, `D/o`, `W/o` + optional `R/o`)
    if cleaned.contains('/') || cleaned.contains('\u{ff0f}') {
        let (next, addr_hit) = scrub_parentage_residential(&cleaned, needs_view);
        cleaned = next;
        if addr_hit {
            record_redaction(&mut redactions, "residential_address");
        }
    }

    (cleaned, redactions, kept_table_numbers)
}

/// Scrub personal Indian PII from text per DPDP Act 2023 & Aadhaar Act 2016,
/// returning `(redacted_text, redaction_categories)`. Guaranteed idempotent.
pub fn scrub_pii_with_tags(text: &str) -> (String, Vec<String>) {
    if text.is_empty() {
        return (String::new(), Vec::new());
    }
    let initial = if text.contains('\0') {
        let stripped = text.replace('\0', "");
        if stripped.is_empty() {
            return (String::new(), Vec::new());
        }
        stripped
    } else {
        text.to_string()
    };

    let (mut cleaned, mut redactions, _kept_table_numbers) = scrub_pii_once(&initial);
    if cleaned == initial {
        return (cleaned, redactions);
    }

    // Fixed-point loop guarantees idempotency: scrub_pii(&scrub_pii(s)) == scrub_pii(s),
    // catching tokens newly exposed by earlier redactions (e.g., bank account + PAN/IFSC)
    // as well as tabular-number boundary shifts.
    for _ in 0..16 {
        let (again, more, _kept) = scrub_pii_once(&cleaned);
        for tag in more {
            record_redaction(&mut redactions, &tag);
        }
        if again == cleaned {
            break;
        }
        cleaned = again;
    }
    (cleaned, redactions)
}

/// Scrub personal Indian PII from text per DPDP Act 2023 & Aadhaar Act 2016.
pub fn scrub_pii(text: &str) -> String {
    scrub_pii_with_tags(text).0
}

/// Return `true` if `text` contains personal Indian PII.
pub fn contains_pii(text: &str) -> bool {
    !scrub_pii_with_tags(text).1.is_empty()
}

/// Return the list of distinct PII category labels detected in `text`.
pub fn detect_pii_types(text: &str) -> Vec<String> {
    scrub_pii_with_tags(text).1
}

// ============================================================================
// Recursive JSON Value PII scrubbing (strings, integers, floats, sensitive keys)
// ============================================================================

const SENSITIVE_BANK_ACCT_KEYS: &[&str] = &[
    "bank_account",
    "bank_accounts",
    "bank_account_no",
    "bank_account_nos",
    "bank_account_number",
    "bank_account_numbers",
    "account_no",
    "account_nos",
    "account_number",
    "account_numbers",
    "acct_no",
    "acct_nos",
    "acct_number",
    "acct_numbers",
    "beneficiary_account",
    "beneficiary_accounts",
    "beneficiary_account_no",
    "beneficiary_account_nos",
    "beneficiary_account_number",
    "beneficiary_account_numbers",
];

const SENSITIVE_PHONE_KEYS: &[&str] = &[
    "phone",
    "phones",
    "phone_no",
    "phone_nos",
    "phone_number",
    "phone_numbers",
    "mobile",
    "mobiles",
    "mobile_no",
    "mobile_nos",
    "mobile_number",
    "mobile_numbers",
    "contact_phone",
    "contact_phones",
    "personal_phone",
    "personal_phones",
];

const SENSITIVE_AADHAAR_KEYS: &[&str] = &[
    "aadhaar",
    "aadhaars",
    "aadhar",
    "aadhars",
    "aadhaar_no",
    "aadhaar_nos",
    "aadhaar_number",
    "aadhaar_numbers",
    "uidai",
];
const SENSITIVE_PAN_KEYS: &[&str] = &[
    "pan",
    "pans",
    "pan_no",
    "pan_nos",
    "pan_number",
    "pan_numbers",
    "personal_pan",
    "personal_pans",
];
const SENSITIVE_PASSPORT_KEYS: &[&str] = &[
    "passport",
    "passports",
    "passport_no",
    "passport_nos",
    "passport_number",
    "passport_numbers",
];
const SENSITIVE_VOTER_KEYS: &[&str] = &[
    "epic",
    "epics",
    "epic_no",
    "epic_nos",
    "voter_id",
    "voter_ids",
    "voter_id_no",
    "voter_id_nos",
    "voter_id_number",
    "voter_id_numbers",
];
const SENSITIVE_DL_KEYS: &[&str] = &[
    "driving_licence",
    "driving_licences",
    "driving_license",
    "driving_licenses",
    "dl_no",
    "dl_nos",
    "dl_number",
    "dl_numbers",
];
const SENSITIVE_CARD_KEYS: &[&str] = &[
    "card_no",
    "card_nos",
    "card_number",
    "card_numbers",
    "credit_card",
    "credit_cards",
    "debit_card",
    "debit_cards",
    "payment_card",
    "payment_cards",
];
const SENSITIVE_UPI_KEYS: &[&str] = &["upi", "upis", "upi_id", "upi_ids", "vpa", "vpas"];

const NON_PII_NUMERIC_KEYS: &[&str] = &[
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
];

const EXPLICIT_MEASURE_NUMERIC_SUFFIXES: &[&str] = &[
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
];

const AMBIGUOUS_NUMERIC_SUFFIXES: &[&str] = &[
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
];

const SENSITIVE_NUMERIC_KEY_TOKENS: &[&str] = &[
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
    "card",
    "credit",
    "debit",
    "rupay",
    "visa",
    "mastercard",
    "amex",
    "bank",
    "account",
    "acct",
];

/// Maximum JSON recursion depth inspected by `scrub_pii_in_value*` before failing closed.
pub const MAX_VALUE_PII_DEPTH: usize = 32;

/// Redaction tag recorded when `scrub_pii_in_value*` hits `MAX_VALUE_PII_DEPTH`.
pub const DEPTH_EXCEEDED_TAG: &str = "max_depth_exceeded";

fn normalize_pii_scalar_str(raw: &str) -> String {
    let cleaned = raw.replace('\0', "");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.is_ascii()
        && !trimmed
            .bytes()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\n' | b'\r' | b'\t'))
    {
        return trimmed.to_string();
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        let mapped = translate_unicode_char(ch);
        if !is_dropped_invisible_char(mapped) {
            out.push(mapped);
        }
    }
    out.trim().to_string()
}

fn value_to_pii_scalar(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(normalize_pii_scalar_str(s)),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u.to_string())
            } else if let Some(i) = n.as_i64() {
                Some(i.to_string())
            } else if let Some(f) = n.as_f64() {
                if f.is_finite()
                    && f.fract() == 0.0
                    && (-9_007_199_254_740_992.0..=9_007_199_254_740_992.0).contains(&f)
                {
                    Some((f as i64).to_string())
                } else {
                    Some(f.to_string())
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Normalize a JSON key name for DPDP sensitive-field classification: strips `\0` and
/// Unicode invisible/format characters, folds fullwidth/math-alphanumeric characters to ASCII,
/// and splits camelCase transitions into lowercase `snake_case`.
pub fn normalize_sensitive_key(key: &str) -> String {
    let clean = normalize_pii_scalar_str(key);
    let chars: Vec<char> = clean.chars().collect();
    let mut out = String::with_capacity(clean.len() + 4);
    let mut prev_sep = true;
    for (i, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_alphanumeric() {
            if !prev_sep && ch.is_ascii_uppercase() && i > 0 {
                let prev = chars[i - 1];
                let next_lower = chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
                if prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_lower)
                {
                    out.push('_');
                }
            }
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SensitiveKeyKind {
    BankAccount,
    Phone,
    Aadhaar,
    Pan,
    Passport,
    VoterId,
    DrivingLicence,
    Card,
    Upi,
}

fn matches_key_or_suffix(norm_key: &str, keys: &[&str]) -> bool {
    keys.iter().any(|&k| {
        norm_key == k
            || (norm_key.len() > k.len()
                && norm_key.ends_with(k)
                && norm_key.as_bytes()[norm_key.len() - k.len() - 1] == b'_')
    })
}

/// Return `true` when `key` (after Unicode/invisible stripping and camelCase splitting)
/// matches a DPDP-sensitive personal-data field name or suffix (excluding explicit measure suffixes).
pub fn is_classified_sensitive_key(key: &str) -> bool {
    let norm = normalize_sensitive_key(key);
    classify_sensitive_key(&norm).is_some()
}

fn classify_sensitive_key(norm_key: &str) -> Option<SensitiveKeyKind> {
    if norm_key.is_empty()
        || EXPLICIT_MEASURE_NUMERIC_SUFFIXES
            .iter()
            .any(|sfx| norm_key.ends_with(sfx))
    {
        return None;
    }
    if matches_key_or_suffix(norm_key, SENSITIVE_BANK_ACCT_KEYS) {
        Some(SensitiveKeyKind::BankAccount)
    } else if matches_key_or_suffix(norm_key, SENSITIVE_PHONE_KEYS) {
        Some(SensitiveKeyKind::Phone)
    } else if matches_key_or_suffix(norm_key, SENSITIVE_AADHAAR_KEYS) {
        Some(SensitiveKeyKind::Aadhaar)
    } else if matches_key_or_suffix(norm_key, SENSITIVE_PAN_KEYS) {
        Some(SensitiveKeyKind::Pan)
    } else if matches_key_or_suffix(norm_key, SENSITIVE_PASSPORT_KEYS) {
        Some(SensitiveKeyKind::Passport)
    } else if matches_key_or_suffix(norm_key, SENSITIVE_VOTER_KEYS) {
        Some(SensitiveKeyKind::VoterId)
    } else if matches_key_or_suffix(norm_key, SENSITIVE_DL_KEYS) {
        Some(SensitiveKeyKind::DrivingLicence)
    } else if matches_key_or_suffix(norm_key, SENSITIVE_CARD_KEYS) {
        Some(SensitiveKeyKind::Card)
    } else if matches_key_or_suffix(norm_key, SENSITIVE_UPI_KEYS) {
        Some(SensitiveKeyKind::Upi)
    } else {
        None
    }
}

fn is_non_pii_numeric_key_norm(norm: &str) -> bool {
    if norm.is_empty() {
        return false;
    }
    if EXPLICIT_MEASURE_NUMERIC_SUFFIXES
        .iter()
        .any(|sfx| norm.ends_with(sfx))
    {
        return true;
    }
    if norm
        .split('_')
        .any(|tok| SENSITIVE_NUMERIC_KEY_TOKENS.contains(&tok))
    {
        return false;
    }
    if NON_PII_NUMERIC_KEYS.contains(&norm) {
        return true;
    }
    AMBIGUOUS_NUMERIC_SUFFIXES
        .iter()
        .any(|sfx| norm.ends_with(sfx))
}

fn scrub_sensitive_field_value_kind(
    kind: SensitiveKeyKind,
    val: &Value,
    redactions: &mut Vec<String>,
) -> Option<Value> {
    if matches!(
        val,
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_)
    ) {
        return None;
    }
    let raw = value_to_pii_scalar(val)?;

    match kind {
        SensitiveKeyKind::BankAccount => {
            if let Some(digits) = to_ascii_digits(&raw, false) {
                if (9..=18).contains(&digits.len()) {
                    record_redaction(redactions, "bank_account");
                    return Some(Value::String("[REDACTED_BANK_ACCOUNT]".to_string()));
                }
            }
        }
        SensitiveKeyKind::Phone => {
            let stripped: String = raw
                .chars()
                .filter(|c| !matches!(c, '(' | ')' | '+' | '.'))
                .collect();
            if let Some(digits) = to_ascii_digits(&stripped, false) {
                if digits.len() == 10
                    || (digits.len() == 11 && digits.starts_with('0'))
                    || (digits.len() == 12 && digits.starts_with("91"))
                {
                    record_redaction(redactions, "phone");
                    return Some(Value::String("[REDACTED_PHONE]".to_string()));
                }
            }
        }
        SensitiveKeyKind::Aadhaar => {
            if is_valid_aadhaar(&raw) {
                record_redaction(redactions, "aadhaar");
                return Some(Value::String("[REDACTED_AADHAAR]".to_string()));
            }
        }
        SensitiveKeyKind::Pan => {
            if pan_strict_key_re().is_match(&raw) {
                record_redaction(redactions, "pan");
                return Some(Value::String("[REDACTED_PAN]".to_string()));
            }
        }
        SensitiveKeyKind::Passport => {
            static PP_FULL: OnceLock<Regex> = OnceLock::new();
            let re = PP_FULL.get_or_init(|| {
                Regex::new(r"\A[A-PR-WYa-pr-wy][1-9]\d\s?\d{4}[1-9]\z").expect("valid PP_FULL")
            });
            if re.is_match(&raw) {
                record_redaction(redactions, "passport");
                return Some(Value::String("[REDACTED_PASSPORT]".to_string()));
            }
        }
        SensitiveKeyKind::VoterId => {
            static EPIC_FULL: OnceLock<Regex> = OnceLock::new();
            let re = EPIC_FULL
                .get_or_init(|| Regex::new(r"\A[A-Za-z]{3}\d{7}\z").expect("valid EPIC_FULL"));
            if re.is_match(&raw) {
                record_redaction(redactions, "voter_id");
                return Some(Value::String("[REDACTED_VOTER_ID]".to_string()));
            }
        }
        SensitiveKeyKind::DrivingLicence => {
            static DL_FULL: OnceLock<Regex> = OnceLock::new();
            let re = DL_FULL.get_or_init(|| {
                Regex::new(r"\A[A-Za-z]{2}\d{2}[\s\-]?(?:19|20)\d{2}\d{7}\z")
                    .expect("valid DL_FULL")
            });
            if re.is_match(&raw) {
                record_redaction(redactions, "driving_licence");
                return Some(Value::String("[REDACTED_DRIVING_LICENCE]".to_string()));
            }
        }
        SensitiveKeyKind::Card => {
            if luhn_validate(&raw) {
                record_redaction(redactions, "payment_card");
                return Some(Value::String("[REDACTED_CARD]".to_string()));
            }
        }
        SensitiveKeyKind::Upi => {
            static UPI_FULL: OnceLock<Regex> = OnceLock::new();
            let re = UPI_FULL.get_or_init(|| {
                Regex::new(r"\A[A-Za-z0-9._-]{2,64}@[A-Za-z0-9]{2,32}\z").expect("valid UPI_FULL")
            });
            if re.is_match(&raw) {
                record_redaction(redactions, "upi");
                return Some(Value::String("[REDACTED_UPI]".to_string()));
            }
        }
    }
    None
}

fn scrub_sensitive_string_substrings(
    kind: SensitiveKeyKind,
    text: &str,
    redactions: &mut Vec<String>,
) -> String {
    let initial = if text.contains('\0') {
        text.replace('\0', "")
    } else {
        text.to_string()
    };
    if initial.is_empty() {
        return initial;
    }
    let needs_view = needs_unicode_normalization_view(&initial);

    match kind {
        SensitiveKeyKind::BankAccount => {
            static BANK_SUB_RE: OnceLock<Regex> = OnceLock::new();
            let re = BANK_SUB_RE.get_or_init(|| {
                Regex::new(r"(\d(?:[\s\-\u2010-\u2015]?\d){8,17})").expect("valid BANK_SUB_RE")
            });
            let (out, hit) = replace_spans_with_views(
                &initial,
                re,
                "[REDACTED_BANK_ACCOUNT]",
                1,
                needs_view,
                |caps, v, s, e| {
                    if prev_char(v, s).is_some_and(|c| c.is_ascii_alphanumeric())
                        || next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric())
                    {
                        return false;
                    }
                    let raw = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                    to_ascii_digits(raw, false).is_some_and(|d| (9..=18).contains(&d.len()))
                },
            );
            if hit {
                record_redaction(redactions, "bank_account");
            }
            out
        }
        SensitiveKeyKind::Phone => {
            static PHONE_SUB_RE: OnceLock<Regex> = OnceLock::new();
            let re = PHONE_SUB_RE.get_or_init(|| {
                Regex::new(
                    r"((?:\(\+?91\)|\+?91|0)?[\s\-\u2010-\u2015.]?\(?[1-9]\d{1,4}\)?(?:[\s\-\u2010-\u2015.]?\d){5,9})",
                )
                .expect("valid PHONE_SUB_RE")
            });
            let (out, hit) = replace_spans_with_views(
                &initial,
                re,
                "[REDACTED_PHONE]",
                1,
                needs_view,
                |caps, v, s, e| {
                    if prev_char(v, s).is_some_and(char::is_alphanumeric)
                        || next_char(v, e).is_some_and(char::is_alphanumeric)
                    {
                        return false;
                    }
                    let raw = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                    let stripped: String = raw
                        .chars()
                        .filter(|c| !matches!(c, '(' | ')' | '+' | '.'))
                        .collect();
                    to_ascii_digits(&stripped, false).is_some_and(|d| {
                        d.len() == 10
                            || (d.len() == 11 && d.starts_with('0'))
                            || (d.len() == 12 && d.starts_with("91"))
                    })
                },
            );
            if hit {
                record_redaction(redactions, "phone");
            }
            out
        }
        SensitiveKeyKind::Aadhaar => {
            let (out, hit) = replace_spans_with_views(
                &initial,
                aadhaar_candidate_re(),
                "[REDACTED_AADHAAR]",
                1,
                needs_view,
                |caps, v, s, e| {
                    if prev_char(v, s).is_some_and(|c| c.is_ascii_digit())
                        || next_char(v, e).is_some_and(|c| c.is_ascii_digit())
                    {
                        return false;
                    }
                    caps.get(1).is_some_and(|m| is_valid_aadhaar(m.as_str()))
                },
            );
            if hit {
                record_redaction(redactions, "aadhaar");
            }
            out
        }
        SensitiveKeyKind::Pan => {
            static PAN_SUB_RE: OnceLock<Regex> = OnceLock::new();
            let re = PAN_SUB_RE.get_or_init(|| {
                Regex::new(r"([A-Za-z]{5}\d{4}[A-Za-z])").expect("valid PAN_SUB_RE")
            });
            let (out, hit) = replace_spans_with_views(
                &initial,
                re,
                "[REDACTED_PAN]",
                1,
                needs_view,
                |_caps, v, s, e| {
                    !prev_char(v, s).is_some_and(|c| c.is_ascii_alphanumeric())
                        && !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric())
                },
            );
            if hit {
                record_redaction(redactions, "pan");
            }
            out
        }
        SensitiveKeyKind::Passport => {
            static PP_SUB_RE: OnceLock<Regex> = OnceLock::new();
            let re = PP_SUB_RE.get_or_init(|| {
                Regex::new(r"([A-PR-WYa-pr-wy][1-9]\d\s?\d{4}[1-9])").expect("valid PP_SUB_RE")
            });
            let (out, hit) = replace_spans_with_views(
                &initial,
                re,
                "[REDACTED_PASSPORT]",
                1,
                needs_view,
                |_caps, v, s, e| {
                    !prev_char(v, s).is_some_and(|c| c.is_ascii_alphanumeric())
                        && !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric())
                },
            );
            if hit {
                record_redaction(redactions, "passport");
            }
            out
        }
        SensitiveKeyKind::VoterId => {
            static EPIC_SUB_RE: OnceLock<Regex> = OnceLock::new();
            let re = EPIC_SUB_RE
                .get_or_init(|| Regex::new(r"([A-Za-z]{3}\d{7})").expect("valid EPIC_SUB_RE"));
            let (out, hit) = replace_spans_with_views(
                &initial,
                re,
                "[REDACTED_VOTER_ID]",
                1,
                needs_view,
                |_caps, v, s, e| {
                    !prev_char(v, s).is_some_and(|c| c.is_ascii_alphanumeric())
                        && !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric())
                },
            );
            if hit {
                record_redaction(redactions, "voter_id");
            }
            out
        }
        SensitiveKeyKind::DrivingLicence => {
            static DL_SUB_RE: OnceLock<Regex> = OnceLock::new();
            let re = DL_SUB_RE.get_or_init(|| {
                Regex::new(r"([A-Za-z]{2}\d{2}[\s\-]?(?:19|20)\d{2}\d{7})")
                    .expect("valid DL_SUB_RE")
            });
            let (out, hit) = replace_spans_with_views(
                &initial,
                re,
                "[REDACTED_DRIVING_LICENCE]",
                1,
                needs_view,
                |_caps, v, s, e| {
                    !prev_char(v, s).is_some_and(|c| c.is_ascii_alphanumeric())
                        && !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric())
                },
            );
            if hit {
                record_redaction(redactions, "driving_licence");
            }
            out
        }
        SensitiveKeyKind::Card => {
            let (out, hit) = replace_spans_with_views(
                &initial,
                card_formatted_re(),
                "[REDACTED_CARD]",
                1,
                needs_view,
                |caps, v, s, e| {
                    if prev_char(v, s).is_some_and(|c| c.is_ascii_alphanumeric())
                        || next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric())
                    {
                        return false;
                    }
                    caps.get(1).is_some_and(|m| luhn_validate(m.as_str()))
                },
            );
            if hit {
                record_redaction(redactions, "payment_card");
            }
            out
        }
        SensitiveKeyKind::Upi => {
            static UPI_SUB_RE: OnceLock<Regex> = OnceLock::new();
            let re = UPI_SUB_RE.get_or_init(|| {
                Regex::new(r"([A-Za-z0-9._-]{2,64}@[A-Za-z0-9]{2,32})").expect("valid UPI_SUB_RE")
            });
            let (out, hit) = replace_spans_with_views(
                &initial,
                re,
                "[REDACTED_UPI]",
                1,
                needs_view,
                |_caps, v, s, e| {
                    !prev_char(v, s).is_some_and(is_ascii_email_local_char)
                        && !next_char(v, e).is_some_and(|c| c.is_ascii_alphanumeric() || c == '.')
                },
            );
            if hit {
                record_redaction(redactions, "upi");
            }
            out
        }
    }
}

fn scrub_pii_u64(val: u64, redactions: &mut Vec<String>) -> Option<Value> {
    if (100_000_000_000_000..=9_999_999_999_999_999).contains(&val) {
        let s = val.to_string();
        if card_formatted_re().is_match(&s) && luhn_validate(&s) {
            record_redaction(redactions, "payment_card");
            return Some(Value::String("[REDACTED_CARD]".to_string()));
        }
    }
    if (200_000_000_000..=999_999_999_999).contains(&val) {
        let s = val.to_string();
        if is_valid_aadhaar(&s) {
            record_redaction(redactions, "aadhaar");
            return Some(Value::String("[REDACTED_AADHAAR]".to_string()));
        }
    }
    if (6_000_000_000..=9_999_999_999).contains(&val) && !val.is_multiple_of(100_000) {
        record_redaction(redactions, "phone");
        return Some(Value::String("[REDACTED_PHONE]".to_string()));
    }
    if (916_000_000_000..=919_999_999_999).contains(&val) && !val.is_multiple_of(100_000) {
        record_redaction(redactions, "phone");
        return Some(Value::String("[REDACTED_PHONE]".to_string()));
    }
    None
}

fn walk_value_pii(
    item: &Value,
    depth: usize,
    max_depth: usize,
    allow_raw_int: bool,
    sensitive_key: Option<SensitiveKeyKind>,
    redactions: &mut Vec<String>,
) -> Value {
    if depth > max_depth {
        record_redaction(redactions, DEPTH_EXCEEDED_TAG);
        return Value::String("[TRUNCATED_DEPTH]".to_string());
    }
    if let Some(kind) = sensitive_key {
        if !matches!(item, Value::Object(_) | Value::Array(_)) {
            if let Some(redacted) = scrub_sensitive_field_value_kind(kind, item, redactions) {
                return redacted;
            }
        }
    }
    match item {
        Value::String(s) => {
            let pre_scrubbed = if let Some(kind) = sensitive_key {
                scrub_sensitive_string_substrings(kind, s, redactions)
            } else {
                s.clone()
            };
            let (cleaned, tags) = scrub_pii_with_tags(&pre_scrubbed);
            for t in tags {
                record_redaction(redactions, &t);
            }
            Value::String(cleaned)
        }
        Value::Number(n) => {
            if !allow_raw_int {
                let candidate_u64 = if let Some(u) = n.as_u64() {
                    Some(u)
                } else if let Some(i) = n.as_i64() {
                    (i >= 0).then_some(i as u64)
                } else if let Some(f) = n.as_f64() {
                    if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= 9_007_199_254_740_992.0
                    {
                        Some(f as u64)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(u) = candidate_u64 {
                    if let Some(redacted) = scrub_pii_u64(u, redactions) {
                        return redacted;
                    }
                }
            }
            item.clone()
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| {
                    walk_value_pii(
                        v,
                        depth + 1,
                        max_depth,
                        allow_raw_int,
                        sensitive_key,
                        redactions,
                    )
                })
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            // Process clean unmodified keys before NUL-bearing or PII-rewritten keys so
            // a NUL-obfuscated sibling (e.g. `"\0amount"` or `"amount\0"`) can never win
            // over or clobber a clean sibling key `"amount"` regardless of BTreeMap order.
            let mut prepared: Vec<(&String, &Value, String, bool, bool)> =
                Vec::with_capacity(map.len());
            for (k, v) in map {
                let had_nul = k.contains('\0');
                let (candidate_k, k_tags) = scrub_pii_with_tags(k);
                for tag in k_tags {
                    record_redaction(redactions, &tag);
                }
                let key_changed = candidate_k != *k;
                let clean_k = if key_changed { candidate_k } else { k.clone() };
                prepared.push((k, v, clean_k, had_nul, key_changed));
            }
            prepared.sort_by_key(|(_, _, _, had_nul, key_changed)| (*key_changed, *had_nul));

            for (_orig_k, v, clean_k, had_nul, _key_changed) in prepared {
                let norm_k = normalize_sensitive_key(&clean_k);
                let key_kind = classify_sensitive_key(&norm_k);
                let is_explicit_measure = !norm_k.is_empty()
                    && EXPLICIT_MEASURE_NUMERIC_SUFFIXES
                        .iter()
                        .any(|sfx| norm_k.ends_with(sfx));
                // Under an already-sensitive parent key (e.g. `{"aadhaar": {"value": 234567890124}}`,
                // `{"upi": {"id": "alice@custombank"}}`), only explicit measure suffixes
                // (`_inr`, `_rs`, `_amount`, etc.) may clear sensitive inheritance or allow raw ints.
                let child_allow_int = if sensitive_key.is_some() {
                    is_explicit_measure
                } else {
                    is_non_pii_numeric_key_norm(&norm_k)
                };
                let effective_kind =
                    key_kind.or_else(|| (!is_explicit_measure).then_some(sensitive_key).flatten());
                let cleaned_v = if let Some(kind) = effective_kind {
                    if let Some(redacted_v) = scrub_sensitive_field_value_kind(kind, v, redactions)
                    {
                        redacted_v
                    } else {
                        walk_value_pii(
                            v,
                            depth + 1,
                            max_depth,
                            child_allow_int,
                            effective_kind,
                            redactions,
                        )
                    }
                } else {
                    walk_value_pii(
                        v,
                        depth + 1,
                        max_depth,
                        child_allow_int,
                        effective_kind,
                        redactions,
                    )
                };
                if out.contains_key(&clean_k) {
                    record_redaction(
                        redactions,
                        if had_nul {
                            "nul_key_collision"
                        } else {
                            "key_collision"
                        },
                    );
                    continue;
                }
                out.insert(clean_k, cleaned_v);
            }
            Value::Object(out)
        }
        Value::Null | Value::Bool(_) => item.clone(),
    }
}

/// Recursively scrub PII from strings, integers, integer-valued floats, keys, and
/// arrays under sensitive keys inside a `serde_json::Value`.
///
/// Returns `(scrubbed_value, redaction_categories)`. If nesting exceeds `MAX_VALUE_PII_DEPTH`
/// (`32`), records `DEPTH_EXCEEDED_TAG` (`"max_depth_exceeded"`) so callers fail closed.
pub fn scrub_pii_in_value_with_tags(val: &Value) -> (Value, Vec<String>) {
    let mut redactions = Vec::new();
    let scrubbed = walk_value_pii(val, 0, MAX_VALUE_PII_DEPTH, false, None, &mut redactions);
    (scrubbed, redactions)
}

/// Recursively scrub PII inside a `serde_json::Value`, returning `(scrubbed_value, was_redacted)`.
pub fn scrub_pii_in_value(val: &Value) -> (Value, bool) {
    let (scrubbed, tags) = scrub_pii_in_value_with_tags(val);
    (scrubbed, !tags.is_empty())
}

/// Return `true` if a `serde_json::Value` contains any personal Indian PII.
pub fn contains_pii_in_value(val: &Value) -> bool {
    !scrub_pii_in_value_with_tags(val).1.is_empty()
}

// ============================================================================
// BNS Sec 356 Neutrality & Defamation Linter
// ============================================================================

fn neutral_statutory_exemptions_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:prevention\s+of\s+corruption(?:\s+\(amendment\))?\s+act(?:,?\s*\d{4})?|serious\s+fraud\s+investigation\s+office|anti[\s\-\u2010-\u2015]+corruption\s+(?:bureau|branch|wing|unit|cell|commission|department|directorate|vigilance|ombudsman)|central\s+vigilance\s+commission|economic\s+offences?\s+wing|vigilance\s+and\s+anti[\s\-\u2010-\u2015]+corruption(?:\s+(?:bureau|directorate))?|directorate\s+of\s+vigilance\s+and\s+anti[\s\-\u2010-\u2015]+corruption|special\s+court\s+for\s+(?:prevention\s+of\s+)?corruption|state\s+anti[\s\-\u2010-\u2015]+corruption\s+bureau|fraud\s+risk\s+management|anti[\s\-\u2010-\u2015]+fraud\s+(?:cell|unit|wing|policy|guidelines|framework|mechanism)|anti[\s\-\u2010-\u2015]+theft|corrupt(?:ed)?\s+(?:(?:ascii|utf-?8|unicode|embedded|pdf|scanned|hindi|devanagari)\s+)*(?:pdf|pdfs|ocr|file|files|zip|csv|xlsx|xls|json|xml|html|image|images|scan|scans|stream|streams|bytes?|header|headers|archive|archives|download|downloads|text(?:\s+layer)?|font|fonts|glyph|glyphs|encoding|digits?|characters?|chars?))\b",
        )
        .expect("valid neutral_statutory_exemptions_re")
    })
}

#[inline]
fn map_confusable_homoglyph(ch: char) -> char {
    match ch {
        // Cyrillic lowercase & uppercase
        '\u{0430}' => 'a',
        '\u{0410}' => 'A',
        '\u{0432}' => 'b',
        '\u{0412}' => 'B',
        '\u{0441}' => 'c',
        '\u{0421}' => 'C',
        '\u{0501}' => 'd',
        '\u{0500}' => 'D',
        '\u{0435}' | '\u{0451}' => 'e',
        '\u{0415}' | '\u{0401}' => 'E',
        '\u{04bb}' | '\u{043d}' => 'h',
        '\u{04ba}' | '\u{041d}' => 'H',
        '\u{0456}' | '\u{0457}' => 'i',
        '\u{0406}' | '\u{0407}' => 'I',
        '\u{0458}' => 'j',
        '\u{0408}' => 'J',
        '\u{043a}' => 'k',
        '\u{041a}' => 'K',
        '\u{04cf}' => 'l',
        '\u{04c0}' => 'I',
        '\u{043c}' => 'm',
        '\u{041c}' => 'M',
        '\u{043e}' => 'o',
        '\u{041e}' => 'O',
        '\u{0440}' => 'p',
        '\u{0420}' => 'P',
        '\u{0455}' => 's',
        '\u{0405}' => 'S',
        '\u{0442}' => 't',
        '\u{0422}' => 'T',
        '\u{0443}' => 'y',
        '\u{0423}' => 'Y',
        '\u{0445}' => 'x',
        '\u{0425}' => 'X',
        '\u{0475}' => 'v',
        '\u{0474}' => 'V',
        '\u{051d}' => 'w',
        '\u{051c}' => 'W',
        // Greek lowercase & uppercase
        '\u{03b1}' => 'a',
        '\u{0391}' => 'A',
        '\u{03b2}' => 'b',
        '\u{0392}' => 'B',
        '\u{03b5}' => 'e',
        '\u{0395}' => 'E',
        '\u{03b6}' => 'z',
        '\u{0396}' => 'Z',
        '\u{03b7}' => 'n',
        '\u{0397}' => 'H',
        '\u{03b9}' => 'i',
        '\u{0399}' => 'I',
        '\u{03ba}' => 'k',
        '\u{039a}' => 'K',
        '\u{03bc}' => 'm',
        '\u{039c}' => 'M',
        '\u{03bd}' => 'n',
        '\u{039d}' => 'N',
        '\u{03bf}' => 'o',
        '\u{039f}' => 'O',
        '\u{03c1}' => 'p',
        '\u{03a1}' => 'P',
        '\u{03c2}' => 's',
        '\u{03f2}' => 'c',
        '\u{03f9}' => 'C',
        '\u{03c4}' => 't',
        '\u{03a4}' => 'T',
        '\u{03c5}' => 'u',
        '\u{03a5}' => 'Y',
        '\u{03c7}' => 'x',
        '\u{03a7}' => 'X',
        // Latin confusables not decomposed by NFKD
        '\u{0131}' => 'i',
        '\u{017f}' => 's',
        '\u{00f8}' => 'o',
        '\u{00d8}' => 'O',
        '\u{0111}' => 'd',
        '\u{0110}' => 'D',
        '\u{0142}' => 'l',
        '\u{0141}' => 'L',
        '\u{0261}' => 'g',
        // Armenian confusables
        '\u{0555}' => 'O',
        '\u{0570}' => 'h',
        '\u{0578}' => 'n',
        '\u{057c}' => 'n',
        '\u{057d}' => 'u',
        '\u{0581}' => 'g',
        '\u{0585}' => 'o',
        // Latin IPA & small-caps confusables
        '\u{0251}' => 'a',
        '\u{025b}' => 'e',
        '\u{0262}' => 'g',
        '\u{026a}' => 'i',
        '\u{0274}' => 'n',
        '\u{0280}' => 'r',
        '\u{028f}' => 'y',
        '\u{0299}' => 'b',
        '\u{029c}' => 'h',
        '\u{029f}' => 'l',
        '\u{1d00}' => 'a',
        '\u{1d04}' => 'c',
        '\u{1d05}' => 'd',
        '\u{1d07}' => 'e',
        '\u{1d0a}' => 'j',
        '\u{1d0b}' => 'k',
        '\u{1d0d}' => 'm',
        '\u{1d0f}' => 'o',
        '\u{1d18}' => 'p',
        '\u{1d1b}' => 't',
        '\u{1d1c}' => 'u',
        '\u{1d20}' => 'v',
        '\u{1d21}' => 'w',
        '\u{1d22}' => 'z',
        '\u{a730}' => 'f',
        '\u{a731}' => 's',
        other => other,
    }
}

#[inline]
fn is_intraword_split_punct(ch: char) -> bool {
    matches!(
        ch,
        '.' | '-'
            | '_'
            | '*'
            | '·'
            | '•'
            | '/'
            | '\''
            | ','
            | '|'
            | '+'
            | '~'
            | '`'
            | '\\'
            | '"'
            | '\u{2018}'
            | '\u{2019}'
            | '\u{2010}'..='\u{2015}' | '\u{2212}'
    )
}

fn normalize_for_lint(text: &str) -> String {
    let mut mapped = String::with_capacity(text.len());
    for ch in text.nfkd() {
        if matches!(ch, '\n' | '\t' | ' ') {
            mapped.push(ch);
        } else if matches!(ch, '\r' | '\x0b' | '\x0c') {
            mapped.push(' ');
        } else if !is_cf_or_mn(ch) && !is_cc_or_cf(ch) {
            mapped.push(map_confusable_homoglyph(ch));
        }
    }
    neutral_statutory_exemptions_re()
        .replace_all(&mapped, " ")
        .into_owned()
}

fn collapse_intraword_punct_splits(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if is_intraword_split_punct(ch) {
            let mut j = i;
            while j < chars.len() && is_intraword_split_punct(chars[j]) {
                j += 1;
            }
            let prev_alpha = i > 0 && chars[i - 1].is_ascii_alphabetic();
            let next_alpha = j < chars.len() && chars[j].is_ascii_alphabetic();
            if prev_alpha && next_alpha {
                i = j;
                continue;
            }
            for &c in &chars[i..j] {
                out.push(c);
            }
            i = j;
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

fn collect_single_letter_runs(
    view: &str,
    chars: &[(usize, char)],
    allow_punct: bool,
    out: &mut Vec<(usize, usize, String)>,
) {
    let bytes = view.as_bytes();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i].1.is_ascii_alphabetic()
            && (i == 0 || !chars[i - 1].1.is_ascii_alphabetic())
            && (i + 1 == chars.len() || !chars[i + 1].1.is_ascii_alphabetic())
        {
            let mut starts = vec![chars[i].0];
            let mut cur = i;
            loop {
                let mut k = cur + 1;
                while k < chars.len()
                    && (chars[k].1.is_whitespace()
                        || (allow_punct && is_intraword_split_punct(chars[k].1)))
                {
                    k += 1;
                }
                if k > cur + 1
                    && k < chars.len()
                    && chars[k].1.is_ascii_alphabetic()
                    && (k + 1 == chars.len() || !chars[k + 1].1.is_ascii_alphabetic())
                {
                    starts.push(chars[k].0);
                    cur = k;
                } else {
                    break;
                }
            }
            if starts.len() >= 4 {
                let word: String = starts.iter().map(|&p| bytes[p] as char).collect();
                let last_end = starts[starts.len() - 1] + 1;
                out.push((starts[0], last_end, word.clone()));
                // Scan sub-windows across prefixed/suffixed single-letter runs
                // (e.g. `"x f r a u d"`, `"Option B s c a m"`, `"s c a m x"`)
                // using the exact unanchored forbidden-term stem patterns.
                for (_label, sub_re) in forbidden_term_sub_patterns() {
                    for m in sub_re.find_iter(&word) {
                        let s_idx = m.start();
                        let e_idx = m.end();
                        if s_idx == 0 && e_idx == starts.len() {
                            continue;
                        }
                        if e_idx > s_idx && e_idx <= starts.len() {
                            out.push((
                                starts[s_idx],
                                starts[e_idx - 1] + 1,
                                m.as_str().to_string(),
                            ));
                        }
                    }
                }
            }
            i = cur + 1;
        } else {
            i += 1;
        }
    }
}

/// Extract collapsed runs of `>= 4` single ASCII letters separated by whitespace or spaced
/// split punctuation (e.g., `"s  c  a  m"`, `"s\tc\ta\tm"`, `"f - r - a - u - d"`,
/// `"s . c . a . m"`, `"s c a m a lot"`), returning `(byte_start, byte_end, word)`.
fn spaced_single_letter_runs(view: &str) -> Vec<(usize, usize, String)> {
    let chars: Vec<(usize, char)> = view.char_indices().collect();
    let mut out = Vec::new();
    collect_single_letter_runs(view, &chars, false, &mut out);
    collect_single_letter_runs(view, &chars, true, &mut out);
    out
}

const FORBIDDEN_TERM_SPECS: &[(&str, &str)] = &[
    ("scam", r"(?i)scam(?:mers|mer|ming|med|s)?"),
    ("corrupt", r"(?i)corrupt(?:ing|ive|ed|ly|s)?"),
    ("corruption", r"(?i)corruption"),
    ("bribe", r"(?i)brib(?:ery|ers|ing|er|es|ed|e)"),
    (
        "fraud",
        r"(?i)(?:fraud(?:ulently|ulent|sters|ster|s)?|defraud(?:ing|ed|s)?)",
    ),
    ("kickback", r"(?i)kickback(?:s)?"),
    ("guilty", r"(?i)guilty"),
    (
        "stolen",
        r"(?i)(?:stealing|steals|steal|stolen|stole|thefts|theft|thie(?:very|ving|ves|f))",
    ),
    ("rigged", r"(?i)rigg(?:ing|ed)"),
    ("crook", r"(?i)crook(?:edly|ed|s)?"),
    ("loot", r"(?i)loot(?:ers|ing|er|ed|s)?"),
    ("embezzl", r"(?i)embezzl(?:ements|ement|ers|ing|er|es|ed|e)"),
    ("siphon", r"(?i)siphon(?:ing|ed|s)?"),
    (
        "collusion",
        r"(?i)(?:collusively|collusion|collusive|colluding|colluded|colludes|collude)",
    ),
];

fn forbidden_term_patterns() -> &'static [(&'static str, Regex)] {
    static PATS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATS.get_or_init(|| {
        FORBIDDEN_TERM_SPECS
            .iter()
            .map(|&(label, pat)| {
                let anchored = format!(r"\A(?:{pat})\z");
                (
                    label,
                    Regex::new(&anchored).expect("valid forbidden term regex"),
                )
            })
            .collect()
    })
}

fn forbidden_term_sub_patterns() -> &'static [(&'static str, Regex)] {
    static PATS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATS.get_or_init(|| {
        FORBIDDEN_TERM_SPECS
            .iter()
            .map(|&(label, pat)| {
                (
                    label,
                    Regex::new(pat).expect("valid unanchored forbidden term regex"),
                )
            })
            .collect()
    })
}

fn ascii_alpha_words_with_spans(view: &str) -> Vec<(usize, &str)> {
    let bytes = view.as_bytes();
    let mut words = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            words.push((start, &view[start..i]));
        } else {
            i += 1;
        }
    }
    words
}

fn is_exempt_not_guilty(view: &str, guilty_start: usize) -> bool {
    let Some(prefix) = view.get(..guilty_start) else {
        return false;
    };
    let trimmed = prefix.trim_end_matches(|c: char| c.is_whitespace() || c == '-' || c == '_');
    if trimmed.len() == prefix.len() || trimmed.len() < 3 {
        return false;
    }
    let not_start = trimmed.len() - 3;
    if !trimmed.is_char_boundary(not_start) || !trimmed[not_start..].eq_ignore_ascii_case("not") {
        return false;
    }
    !prev_char(trimmed, not_start).is_some_and(|c| c.is_alphanumeric())
}

/// Scan `text` for prohibited BNS Sec 356 accusatory/defamatory stem families after
/// NFKD normalization, `Mn`/`Cf`/`Cc` stripping, homoglyph mapping, intra-word punctuation
/// collapse (`s.c.a.m`, `f-r-a-u-d`, `f/r/a/u/d`), spaced single-letter collapse (`s c a m`),
/// statutory title exemption, and exculpatory `"not guilty"` plea-recital exemption.
pub fn scan_forbidden_terms(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let normalized = normalize_for_lint(text);
    let base_view = normalized.replace('_', " ");
    let collapsed_view = collapse_intraword_punct_splits(&normalized);
    let base_words = ascii_alpha_words_with_spans(&base_view);
    let collapsed_words = ascii_alpha_words_with_spans(&collapsed_view);
    let spaced_runs = spaced_single_letter_runs(&base_view);
    forbidden_term_patterns()
        .iter()
        .filter(|(label, re)| {
            let matches_view = |words: &[(usize, &str)], view: &str| {
                words.iter().any(|&(s, w)| {
                    if !re.is_match(w) {
                        return false;
                    }
                    if *label == "guilty" && is_exempt_not_guilty(view, s) {
                        return false;
                    }
                    true
                })
            };
            let matches_spaced = spaced_runs.iter().any(|(s, _e, w)| {
                if !re.is_match(w) {
                    return false;
                }
                if *label == "guilty" && is_exempt_not_guilty(&base_view, *s) {
                    return false;
                }
                true
            });
            matches_view(&base_words, &base_view)
                || matches_view(&collapsed_words, &collapsed_view)
                || matches_spaced
        })
        .map(|(label, _)| (*label).to_string())
        .collect()
}

fn build_lint_mapped_view(text: &str) -> MappedView {
    let cap = text.len();
    let mut mapped_text = String::with_capacity(cap);
    let mut view_starts = Vec::with_capacity(cap + 1);
    let mut orig_starts = Vec::with_capacity(cap);
    let mut orig_ends = Vec::with_capacity(cap);

    for (orig_start, ch) in text.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        let mut buf = [0u8; 4];
        for d in ch.encode_utf8(&mut buf).nfkd() {
            if matches!(d, '\n' | '\t' | ' ' | '\r' | '\x0b' | '\x0c')
                || (!is_cf_or_mn(d) && !is_cc_or_cf(d))
            {
                view_starts.push(mapped_text.len());
                orig_starts.push(orig_start);
                orig_ends.push(orig_end);
                let out_ch = if matches!(d, '\r' | '\x0b' | '\x0c') {
                    ' '
                } else {
                    map_confusable_homoglyph(d)
                };
                mapped_text.push(out_ch);
            }
        }
    }
    view_starts.push(mapped_text.len());

    MappedView {
        text: mapped_text,
        view_starts,
        orig_starts,
        orig_ends,
    }
}

fn overlaps_any_span(start: usize, end: usize, spans: &[(usize, usize)]) -> bool {
    spans.iter().any(|&(s0, s1)| start < s1 && s0 < end)
}

fn matches_any_forbidden_word(word: &str, view: &str, word_start: usize) -> bool {
    forbidden_term_patterns().iter().any(|(label, re)| {
        if !re.is_match(word) {
            return false;
        }
        if *label == "guilty" && is_exempt_not_guilty(view, word_start) {
            return false;
        }
        true
    })
}

/// Sanitize untrusted external document text (e.g. CAG excerpts, tender descriptions, vendor
/// names, CSR company names) by replacing all BNS Sec 356 forbidden terms with `"compliance-review"`,
/// while preserving exempted statutory titles (e.g. `"Prevention of Corruption Act"`) and
/// exculpatory `"not guilty"` recitals.
///
/// Backed by the exact same `forbidden_term_patterns()`, homoglyph/NFKD normalization,
/// intra-word punctuation collapse, and spaced-letter detection as [`scan_forbidden_terms`],
/// guaranteeing `scan_forbidden_terms(&sanitize_external_neutrality_text(s)).is_empty()`.
pub fn sanitize_external_neutrality_text(text: &str) -> String {
    if text.is_empty() || scan_forbidden_terms(text).is_empty() {
        return text.to_string();
    }

    let mut current = text.to_string();
    for _ in 0..2 {
        let view = build_lint_mapped_view(&current);
        let mapped = &view.text;
        let exempt_spans: Vec<(usize, usize)> = neutral_statutory_exemptions_re()
            .find_iter(mapped)
            .map(|m| (m.start(), m.end()))
            .collect();

        let mut orig_spans = BTreeSet::new();

        // 1. Standard ASCII alphabetic words (matches base_view since '_' is non-alpha).
        for (ws, w) in ascii_alpha_words_with_spans(mapped) {
            let we = ws + w.len();
            if !overlaps_any_span(ws, we, &exempt_spans)
                && matches_any_forbidden_word(w, mapped, ws)
            {
                if let Some(orig) = view.map_span(ws, we) {
                    orig_spans.insert(orig);
                }
            }
        }

        // 2. Intra-word punctuation-split groups (e.g. "s.c.a.m", "f-r-a-u-d", "f/r/a/u/d").
        let char_pos: Vec<(usize, char)> = mapped.char_indices().collect();
        let mut idx = 0usize;
        while idx < char_pos.len() {
            if char_pos[idx].1.is_ascii_alphabetic() {
                let group_start = char_pos[idx].0;
                let mut collapsed = String::new();
                let mut had_punct = false;
                let mut last_end = group_start;
                while idx < char_pos.len() && char_pos[idx].1.is_ascii_alphabetic() {
                    let (bpos, ch) = char_pos[idx];
                    collapsed.push(ch);
                    last_end = bpos + ch.len_utf8();
                    idx += 1;
                    // Look ahead across intra-word split punctuation followed by another ASCII letter.
                    let mut p = idx;
                    while p < char_pos.len() && is_intraword_split_punct(char_pos[p].1) {
                        p += 1;
                    }
                    if p > idx && p < char_pos.len() && char_pos[p].1.is_ascii_alphabetic() {
                        had_punct = true;
                        idx = p;
                    }
                }
                if had_punct
                    && !overlaps_any_span(group_start, last_end, &exempt_spans)
                    && matches_any_forbidden_word(&collapsed, mapped, group_start)
                {
                    if let Some(orig) = view.map_span(group_start, last_end) {
                        orig_spans.insert(orig);
                    }
                }
            } else {
                idx += 1;
            }
        }

        // 3. Spaced single-letter runs (e.g. "s c a m", "a f r a u d").
        let base_view = mapped.replace('_', " ");
        for (rs, re, w) in spaced_single_letter_runs(&base_view) {
            if !overlaps_any_span(rs, re, &exempt_spans)
                && matches_any_forbidden_word(&w, &base_view, rs)
            {
                if let Some(orig) = view.map_span(rs, re) {
                    orig_spans.insert(orig);
                }
            }
        }

        if orig_spans.is_empty() {
            break;
        }
        current = apply_span_replacements(&current, &orig_spans, "compliance-review");
        if scan_forbidden_terms(&current).is_empty() {
            return current;
        }
    }

    if scan_forbidden_terms(&current).is_empty() {
        current
    } else {
        "compliance-review".to_string()
    }
}

/// Lint a single piece of text for BNS Sec 356 journalistic neutrality.
pub fn lint_neutrality(text: &str) -> NeutralityResult {
    let violations: Vec<String> = scan_forbidden_terms(text)
        .into_iter()
        .map(|label| {
            format!(
                "Accusatory or defamatory term '{label}' is disallowed; use neutral factual framing such as 'public record anomaly' or 'statistical divergence'."
            )
        })
        .collect();
    NeutralityResult {
        passed: violations.is_empty(),
        violations,
    }
}

/// Full BNS Sec 356 neutrality and fairness check across a lead's title, summary,
/// benign explanations, and optional extra fields.
pub fn lint_lead_neutrality(
    title: &str,
    summary: &str,
    benign_explanations: &[String],
    extra_fields: Option<&[(&str, &str)]>,
) -> NeutralityResult {
    let mut violations = Vec::new();
    if title.trim().is_empty() {
        violations.push("Title must be a non-empty string.".to_string());
    }
    if summary.trim().is_empty() {
        violations.push("Summary must be a non-empty string.".to_string());
    }
    let valid_benign: Vec<&str> = benign_explanations
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if valid_benign.is_empty() {
        violations.push(
            "At least one non-empty benign_explanations entry is required for fair public-interest framing."
                .to_string(),
        );
    }

    let joined_benign = valid_benign.join(" ");
    let mut fields: Vec<(&str, &str)> = vec![
        ("title", title),
        ("summary", summary),
        ("benign_explanations", &joined_benign),
    ];
    if let Some(extras) = extra_fields {
        for &(k, v) in extras {
            if !v.trim().is_empty() {
                fields.push((k, v));
            }
        }
    }
    for (field_name, content) in fields {
        for label in scan_forbidden_terms(content) {
            violations.push(format!(
                "Accusatory or defamatory term '{label}' is disallowed in {field_name}; use neutral factual framing such as 'public record anomaly' or 'statistical divergence'."
            ));
        }
    }
    NeutralityResult {
        passed: violations.is_empty(),
        violations,
    }
}

// ============================================================================
// SSRF & Safe Public HTTP(S) URL Validation (delegated to crowdsourcecompute::crypto)
// ============================================================================

/// Return `true` only when `ip` is strictly globally routable (rejecting private,
/// loopback, link-local, multicast, unspecified, CGNAT, metadata, documentation,
/// and embedded non-public IPv4-mapped / NAT64 addresses).
pub fn is_public_ip(ip: IpAddr) -> bool {
    crowdsourcecompute::crypto::is_public_ip(ip)
}

/// Validate and return a clean HTTP(S) URL rejecting dangerous schemes, userinfo (`@`),
/// IPv6 zone IDs (`%`), non-canonical numeric hosts, and private/internal/metadata targets
/// unless `allow_private` is `true`.
pub fn validate_safe_http_url(url: &str, allow_private: bool) -> Result<String, String> {
    crowdsourcecompute::crypto::validate_safe_http_url(url, allow_private)
}

/// Validate an HTTP(S) URL with explicit HTTPS enforcement and max-length options.
pub fn validate_safe_http_url_opts(
    url: &str,
    require_https: bool,
    allow_private: bool,
    max_length: usize,
) -> Result<String, String> {
    crowdsourcecompute::crypto::validate_safe_http_url_opts(
        url,
        require_https,
        allow_private,
        max_length,
    )
}

// ============================================================================
// Single-line text, Markdown inline, CSV cell, and SQL LIKE helpers
// ============================================================================

/// Truncate `text` to at most `max_len` Unicode characters without bisecting any `[REDACTED_...]` token.
pub fn truncate_preserving_redaction_tokens(text: &str, max_len: usize) -> String {
    crowdsourcecompute::crypto::truncate_preserving_redaction_tokens(text, max_len)
}

/// Bounded fixed-point `scrub_pii` + `truncate_preserving_redaction_tokens` loop so
/// slicing off a trailing masking character at `max_len` can never expose live PII
/// (phone/PAN/Aadhaar/email) or break idempotency.
pub(crate) fn scrub_and_truncate_preserving_redaction_tokens(text: &str, max_len: usize) -> String {
    let mut cur = scrub_pii(text);
    for _ in 0..16 {
        let truncated = truncate_preserving_redaction_tokens(&cur, max_len);
        let trimmed = truncated.trim_end();
        let resc = scrub_pii(trimmed);
        if resc == trimmed {
            return trimmed.to_string();
        }
        cur = resc;
    }
    let final_out = truncate_preserving_redaction_tokens(&cur, max_len);
    let trimmed = final_out.trim_end();
    if contains_pii(trimmed) {
        String::new()
    } else {
        trimmed.to_string()
    }
}

/// Sanitize a single-line public text field: strips newlines, control and invisible
/// format characters (`Cc`/`Cf`), collapses whitespace, scrubs PII in a fixed-point loop
/// across truncation, and never bisects `[REDACTED_*]` tokens.
pub fn validate_safe_single_line_text(text: &str, max_len: usize) -> String {
    let mut flat = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '\r' | '\n' | '\t') {
            flat.push(' ');
        } else if !is_cc_or_cf(ch) {
            flat.push(ch);
        }
    }
    let collapsed: String = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    scrub_and_truncate_preserving_redaction_tokens(&collapsed, max_len)
}

/// Strict HTTP-422 single-line text validator matching Python's `validate_safe_single_line_text`:
/// rejects CR/LF, `Cc`/`Cf`, and (when `disallow_html`) `<`/`>` before scrubbing PII in a
/// fixed-point loop across truncation.
pub fn validate_strict_single_line_text(
    text: &str,
    field: &str,
    max_len: usize,
    disallow_html: bool,
) -> Result<String, String> {
    if text.contains('\r') || text.contains('\n') {
        return Err(format!(
            "{field} must be a single line (newlines are not allowed)."
        ));
    }
    for ch in text.chars() {
        if is_cc_or_cf(ch) {
            return Err(format!(
                "{field} must not contain control or invisible formatting characters."
            ));
        }
        if disallow_html && matches!(ch, '<' | '>') {
            return Err(format!(
                "{field} must not contain HTML angle brackets ('<' or '>')."
            ));
        }
    }
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    Ok(scrub_and_truncate_preserving_redaction_tokens(
        &collapsed, max_len,
    ))
}

/// Neutralize Excel/CSV formula injection triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`).
pub fn sanitize_csv_cell(cell: &str) -> String {
    crowdsourcecompute::crypto::sanitize_csv_cell(cell)
}

/// Defense-in-depth inline Markdown sanitizer for untrusted/legacy DB strings.
pub fn sanitize_markdown_inline(value: &str, max_len: usize) -> String {
    crowdsourcecompute::crypto::sanitize_markdown_inline(value, max_len)
}

/// Escape SQL LIKE wildcard characters (`\`, `%`, `_`) for use with `ESCAPE '\\'`.
pub fn escape_like(value: &str) -> String {
    crowdsourcecompute::crypto::escape_like(value)
}

// ============================================================================
// Production Cryptography & Secrets (Fail-Closed — delegated to crowdsourcecompute::crypto)
// ============================================================================

/// Return `true` when running in a hosted/production environment (Vercel or `AIWATCHDOGS_ENV=production`).
pub fn is_production_env() -> bool {
    AWD_CRYPTO.is_production_env()
}

/// Return `true` when runtime cryptographic calls must fail closed on missing or short secrets.
/// Aligned with `is_production_env()` so any `VERCEL=1` or production deployment enforces strong secrets.
pub fn is_strict_production_env() -> bool {
    AWD_CRYPTO.is_strict_production_env()
}

/// Return `true` when legacy unsalted SHA-256 token digests must be rejected.
/// Defaults to `true` in strict production unless explicitly opted into migration mode
/// via `AIWATCHDOGS_REJECT_UNSALTED_TOKENS=0` or `AIWATCHDOGS_ALLOW_UNSALTED_TOKENS=1`.
pub fn should_reject_unsalted_tokens() -> bool {
    AWD_CRYPTO.should_reject_unsalted_tokens()
}

/// Fail closed in production if `AIWATCHDOGS_TOKEN_PEPPER` or `AIWATCHDOGS_IP_HASH_SECRET`
/// is missing, shorter than 16 characters, uses a `.env.example` placeholder, or repeats the same value.
pub fn validate_production_crypto_secrets() -> Result<(), String> {
    validate_production_crypto_secrets_opts(false)
}

/// Validate production secrets; when `strict` is `true`, enforces regardless of environment flags.
pub fn validate_production_crypto_secrets_opts(strict: bool) -> Result<(), String> {
    AWD_CRYPTO.validate_production_crypto_secrets_opts(strict, true)
}

/// Compute a lowercase hexadecimal SHA-256 digest.
pub fn compute_sha256(data: &[u8]) -> String {
    crowdsourcecompute::crypto::compute_sha256(data)
}

/// Compute a keyed HMAC-SHA256 digest (`hmac:<hex>`) using `AIWATCHDOGS_TOKEN_PEPPER`,
/// failing closed in strict production if the pepper is missing or shorter than 16 chars.
pub fn compute_token_digest(token: &str) -> Result<String, String> {
    AWD_CRYPTO.compute_token_digest(token)
}

/// Compute candidate `hmac:<hex>` digests for `token` under each rotated pepper listed in the
/// optional comma-separated `AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS` env var.
pub fn compute_previous_token_digests(token: &str) -> Vec<String> {
    AWD_CRYPTO.compute_previous_token_digests(token)
}

/// Compute all candidate lookup digests for `token` in priority order.
pub fn candidate_token_digests(token: &str) -> Result<Vec<String>, String> {
    AWD_CRYPTO.candidate_token_digests(token)
}

/// Constant-time token digest verification supporting current `AIWATCHDOGS_TOKEN_PEPPER`,
/// rotated fallback peppers in comma-separated `AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS`, and
/// optional legacy unsalted SHA-256 digests.
pub fn verify_token_digest(token: &str, stored_digest: &str) -> bool {
    AWD_CRYPTO.verify_token_digest(token, stored_digest)
}

/// Return `true` when a valid current `AIWATCHDOGS_TOKEN_PEPPER` is configured AND
/// `stored_digest` is NOT the `hmac:<hex>` digest of `token` under the *current* pepper.
pub fn token_digest_needs_rehash(stored_digest: &str, token: &str) -> bool {
    AWD_CRYPTO.token_digest_needs_rehash(stored_digest, token)
}

/// Compute a privacy-preserving 32-hex-char salted hash for a real routable client IP
/// (or empty string for local/loopback/test clients).
pub fn compute_client_ip_hash(ip: &str) -> Result<String, String> {
    AWD_CRYPTO.compute_client_ip_hash(ip)
}

/// Compute a salted HMAC-SHA256 voter key scoped to `(finding_id, ip_hash)`.
/// Fails closed in strict production without a configured `>= 16`-char secret.
pub fn finding_voter_key(finding_id: &str, ip_hash: &str) -> Result<String, String> {
    AWD_CRYPTO.scoped_action_key(finding_id, ip_hash)
}

/// Single-argument voter key helper matching `desk.py`'s `finding_voter_key(voter_id)`.
pub fn finding_voter_key_single(voter_id: &str) -> Result<String, String> {
    finding_voter_key("", voter_id)
}

/// Authenticated-encrypt a registration recovery token using AES-256-GCM with `agent_id`
/// bound as AAD and an HKDF-derived subkey (`v2a:<urlsafe-b64>`).
pub fn seal_registration_token_with_key(
    api_token: &str,
    registration_key: &str,
    agent_id: &str,
) -> Result<String, String> {
    AWD_CRYPTO.seal_registration_token_with_key(api_token, registration_key, agent_id)
}

/// Verify and decrypt a sealed registration recovery token (`v2a:`, `v2:`, or legacy `v1:`).
pub fn unseal_registration_token_with_key(
    sealed: &str,
    registration_key: &str,
    agent_id: &str,
) -> Result<String, String> {
    AWD_CRYPTO.unseal_registration_token_with_key(sealed, registration_key, agent_id)
}

/// Seal a registration token binding `agent_id` as AAD via AES-256-GCM (`v2a:<b64>`).
pub fn seal_registration_token(agent_id: &str, token: &str) -> Result<String, String> {
    seal_registration_token_with_key(token, "", agent_id)
}

/// Unseal a registration token sealed with [`seal_registration_token`], verifying `agent_id` AAD.
pub fn unseal_registration_token(agent_id: &str, sealed: &str) -> Result<String, String> {
    unseal_registration_token_with_key(sealed, "", agent_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use std::env;
    use std::path::PathBuf;
    use std::sync::{Mutex, MutexGuard};

    fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("HMAC key");
        mac.update(msg);
        let result = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        out
    }

    fn hmac_token_digest(pepper: &str, token: &str) -> String {
        format!(
            "hmac:{}",
            hex::encode(hmac_sha256_bytes(pepper.as_bytes(), token.as_bytes()))
        )
    }

    /// Serialize env-mutating crypto tests so parallel test threads never race on process env vars,
    /// and always restore original env values on drop/panic.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    const CRYPTO_ENV_KEYS: [&str; 11] = [
        "VERCEL",
        "VERCEL_ENV",
        "AIWATCHDOGS_ENV",
        "AIWATCHDOGS_REQUIRE_CRYPTO_SECRETS",
        "AIWATCHDOGS_ENFORCE_PROD_SECRETS",
        "AIWATCHDOGS_TOKEN_PEPPER",
        "AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS",
        "AIWATCHDOGS_IP_HASH_SECRET",
        "AIWATCHDOGS_VOTE_SALT",
        "AIWATCHDOGS_REJECT_UNSALTED_TOKENS",
        "AIWATCHDOGS_ALLOW_UNSALTED_TOKENS",
    ];

    struct CryptoEnvGuard {
        saved: Vec<(String, Option<String>)>,
        _lock: MutexGuard<'static, ()>,
    }

    impl CryptoEnvGuard {
        fn lock_and_clear() -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut guard = Self {
                saved: Vec::with_capacity(CRYPTO_ENV_KEYS.len()),
                _lock: lock,
            };
            guard.clear_all();
            guard
        }

        fn save_once(&mut self, key: &str) {
            if !self.saved.iter().any(|(k, _)| k == key) {
                self.saved.push((key.to_string(), env::var(key).ok()));
            }
        }

        fn set(&mut self, key: &str, val: &str) {
            self.save_once(key);
            env::set_var(key, val);
        }

        fn remove(&mut self, key: &str) {
            self.save_once(key);
            env::remove_var(key);
        }

        fn clear_all(&mut self) {
            for k in CRYPTO_ENV_KEYS {
                self.remove(k);
            }
        }
    }

    impl Drop for CryptoEnvGuard {
        fn drop(&mut self) {
            for (k, prev) in self.saved.drain(..).rev() {
                match prev {
                    Some(v) => env::set_var(&k, v),
                    None => env::remove_var(&k),
                }
            }
        }
    }

    #[test]
    fn verhoeff_validates_aadhaar_and_rejects_no_superscripts() {
        let check = verhoeff_generate("23456789012").expect("valid check digit");
        assert_eq!(check, '4');
        assert!(verhoeff_validate("234567890124"));
        assert!(!verhoeff_validate("234567890125"));

        // Devanagari Nd digits accepted
        let dev: String = "234567890124"
            .bytes()
            .map(|b| char::from_u32(0x0966 + (b - b'0') as u32).unwrap())
            .collect();
        assert!(verhoeff_validate(&dev));

        // Unicode No superscripts/subscripts cleanly return false / None (zero panic!)
        for bad in ["23456789012²", "23456789012₄", "²³⁴⁵⁶⁷⁸⁹⁰¹²⁴", "123¹", ""]
        {
            assert!(!verhoeff_validate(bad), "should reject {bad:?}");
            assert!(
                verhoeff_generate(bad).is_none(),
                "should return None for {bad:?}"
            );
        }
    }

    #[test]
    fn unicode_nd_table_matches_regex_p_nd_for_all_unicode() {
        let nd_re = Regex::new(r"\A\p{Nd}\z").unwrap();
        let mut buf = [0u8; 4];
        for cp in 0x80u32..=0x10FFFF {
            if let Some(ch) = char::from_u32(cp) {
                let is_nd = nd_re.is_match(ch.encode_utf8(&mut buf));
                assert_eq!(
                    unicode_nd_digit(ch).is_some(),
                    is_nd,
                    "Mismatch for U+{cp:04X} ({ch:?})"
                );
            }
        }
    }

    #[test]
    fn tabular_exemption_excludes_candidate_tokens_and_dates() {
        let (out_a, tags_a) = scrub_pii_with_tags("101 2345 6789 0124 5000");
        assert!(out_a.contains("[REDACTED_AADHAAR]"), "got: {out_a}");
        assert!(tags_a.contains(&"aadhaar".to_string()));
        assert!(!out_a.contains("2345"));

        let (out_p1, tags_p1) = scrub_pii_with_tags("01/04/2024 98765 43210");
        assert!(out_p1.contains("[REDACTED_PHONE]"), "got: {out_p1}");
        assert!(tags_p1.contains(&"phone".to_string()));

        let (out_p2, tags_p2) = scrub_pii_with_tags("2024-04-01 98765 43210 10:30:00");
        assert!(out_p2.contains("[REDACTED_PHONE]"), "got: {out_p2}");
        assert!(tags_p2.contains(&"phone".to_string()));

        // Genuine multi-column statistical rows stay intact.
        for row in [
            "Lakshadweep 12325 1309 5254 2805 8059 1804 1153",
            "Chandigarh 142341 12976 41860 39390 81250 24445 23670",
            "Jharkhand 4811600 41435 2220821 1349141 3569962 731469 468734",
        ] {
            let (out, tags) = scrub_pii_with_tags(row);
            assert_eq!(out, row);
            assert!(tags.is_empty(), "false positive on {row:?}: {tags:?}");
        }
    }

    #[test]
    fn pii_redaction_covers_all_indian_types_and_is_idempotent() {
        let cases = [
            // Mn invisible chars
            ("2345\u{034f}6789\u{fe0f}0124", "aadhaar", "[REDACTED_AADHAAR]"),
            ("98765\u{fe0e}43210", "phone", "[REDACTED_PHONE]"),
            ("rahul\u{034f}.sharma@gmail.com", "email", "[REDACTED_EMAIL]"),
            ("AB\u{fe0f}CDE1234F", "pan", "[REDACTED_PAN]"),
            // Alternate Aadhaar formats
            ("2345.6789.0124", "aadhaar", "[REDACTED_AADHAAR]"),
            ("2345/6789/0124", "aadhaar", "[REDACTED_AADHAAR]"),
            ("2345_6789_0124", "aadhaar", "[REDACTED_AADHAAR]"),
            ("234 567 890 124", "aadhaar", "[REDACTED_AADHAAR]"),
            ("234-567-890-124", "aadhaar", "[REDACTED_AADHAAR]"),
            ("234567 890124", "aadhaar", "[REDACTED_AADHAAR]"),
            ("234567-890124", "aadhaar", "[REDACTED_AADHAAR]"),
            ("2345,6789,0124", "aadhaar", "[REDACTED_AADHAAR]"),
            ("234,567,890,124", "aadhaar", "[REDACTED_AADHAAR]"),
            ("2,34,56,78,90,124", "aadhaar", "[REDACTED_AADHAAR]"),
            ("45678 2345 6789 0124", "aadhaar", "[REDACTED_AADHAAR]"),
            // Alternate phone formats
            ("9876 543 210", "phone", "[REDACTED_PHONE]"),
            ("9876-543-210", "phone", "[REDACTED_PHONE]"),
            ("987.654.3210", "phone", "[REDACTED_PHONE]"),
            ("9876.543.210", "phone", "[REDACTED_PHONE]"),
            ("98765.43210", "phone", "[REDACTED_PHONE]"),
            ("(+91) 9876543210", "phone", "[REDACTED_PHONE]"),
            ("(+91) 98765-43210", "phone", "[REDACTED_PHONE]"),
            ("(+91) 9876 543 210", "phone", "[REDACTED_PHONE]"),
            ("011-23456789", "phone", "[REDACTED_PHONE]"),
            ("(022) 26543210", "phone", "[REDACTED_PHONE]"),
            ("+91-80-22223333", "phone", "[REDACTED_PHONE]"),
            ("0361-2234567", "phone", "[REDACTED_PHONE]"),
            ("Mobile: 9876500000", "phone", "[REDACTED_PHONE]"),
            ("Phone: 9876500000", "phone", "[REDACTED_PHONE]"),
            ("Tel: 9876500000", "phone", "[REDACTED_PHONE]"),
            // UPI
            ("Pay rahul.sharma@okhdfcbank now", "upi", "[REDACTED_UPI]"),
            ("Send to user@upi", "upi", "[REDACTED_UPI]"),
            ("Merchant 9876543210@ybl", "upi", "[REDACTED_UPI]"),
            ("Wallet merchant@paytm", "upi", "[REDACTED_UPI]"),
            ("Account alice@ibl", "upi", "[REDACTED_UPI]"),
            ("UPI ID: civicuser@custombank", "upi", "[REDACTED_UPI]"),
            // Passport, Voter EPIC, DL
            ("Passport No: A1234567", "passport", "[REDACTED_PASSPORT]"),
            ("Passport: K12 34567", "passport", "[REDACTED_PASSPORT]"),
            ("Voter ID: ABC1234567", "voter_id", "[REDACTED_VOTER_ID]"),
            ("EPIC No. DLF7654321", "voter_id", "[REDACTED_VOTER_ID]"),
            ("DL0120190012345", "driving_licence", "[REDACTED_DRIVING_LICENCE]"),
            ("MH12-20201234567", "driving_licence", "[REDACTED_DRIVING_LICENCE]"),
            ("KA01 20180012345", "driving_licence", "[REDACTED_DRIVING_LICENCE]"),
            // Luhn payment cards
            ("4532-0151-1283-0366", "payment_card", "[REDACTED_CARD]"),
            ("4532 0151 1283 0366", "payment_card", "[REDACTED_CARD]"),
            ("Card No: 4532015112830366", "payment_card", "[REDACTED_CARD]"),
            ("3782 822463 10005", "payment_card", "[REDACTED_CARD]"),
            // Fullwidth @ emails
            ("Contact rahul.sharma\u{ff20}gmail.com today", "email", "[REDACTED_EMAIL]"),
            ("\u{ff52}\u{ff41}\u{ff48}\u{ff55}\u{ff4c}\u{ff20}\u{ff47}\u{ff4d}\u{ff41}\u{ff49}\u{ff4c}\u{ff0e}\u{ff43}\u{ff4f}\u{ff4d}", "email", "[REDACTED_EMAIL]"),
        ];

        for (raw, expected_tag, expected_marker) in cases {
            let (cleaned, tags) = scrub_pii_with_tags(raw);
            assert!(
                cleaned.contains(expected_marker),
                "raw={raw:?} -> cleaned={cleaned:?} (tags={tags:?})"
            );
            assert!(
                tags.contains(&expected_tag.to_string()),
                "raw={raw:?} missing tag {expected_tag}; got {tags:?}"
            );
            // Fixed-point idempotency
            assert_eq!(scrub_pii(&cleaned), cleaned, "not idempotent on {raw:?}");
        }
    }

    #[test]
    fn no_over_redaction_on_public_records_and_official_contacts() {
        assert!(luhn_validate("4532015112830366"));
        assert!(!luhn_validate("4532015112830367"));

        let safe_samples = [
            "@pytest.mark.parametrize and @dataclass and @app.get",
            "Official CPIO mailbox cpio@morth.gov.in and rti@nic.in",
            "Budget outlay ₹2,34,56,78,90,124 crore",
            "Invalid card 4532-0151-1283-0367",
            "Works2024A sanctioned for district highway repair",
            "Phase2023C completed ahead of schedule",
            "Order2025B issued by Finance Department",
            "Work0012345 sanctioned 2024-25 100 crore",
            "Account 2024-25 150 crore under Major Head 2055",
            "Allocated ₹ 7543210987 for rural road works",
            "Sanctioned INR 8765432109 for water supply",
            "Tender ID: 8765432109 published on portal",
            "Order No: 7654321098 dated 2024-05-01",
            "Ref: 6543210987 approved by competent authority",
            "Plot Nos. 100,2345,6789,0124,9999 in Sector 4",
            "https://d1jmc0u14z2tmp.cloudfront.net/uploads/LDCE,%202022_311224.pdf",
            "Supreme Court of India Tel: 011-23388922 (Fax)",
        ];

        for sample in safe_samples {
            let (cleaned, tags) = scrub_pii_with_tags(sample);
            assert_eq!(
                cleaned, sample,
                "over-redacted {sample:?} -> {cleaned:?} ({tags:?})"
            );
            assert!(tags.is_empty());
            assert!(!contains_pii(sample));
        }
    }

    #[test]
    fn scrub_pii_in_value_handles_floats_ints_and_sensitive_lists() {
        let payload = serde_json::json!({
            "mobile_float": 9876543210.0,
            "aadhaar_float": 234567890124.0,
            "phone": [9876500000u64, "9876500000", 9876543210.0],
            "bank_account": [123456789012u64, "987654321098"],
            "monetary_exposure_inr": 9876543210.0,
        });
        let (cleaned, changed) = scrub_pii_in_value(&payload);
        assert!(changed);
        assert_eq!(cleaned["mobile_float"], "[REDACTED_PHONE]");
        assert_eq!(cleaned["aadhaar_float"], "[REDACTED_AADHAAR]");
        assert_eq!(
            cleaned["phone"],
            serde_json::json!(["[REDACTED_PHONE]", "[REDACTED_PHONE]", "[REDACTED_PHONE]"])
        );
        assert_eq!(
            cleaned["bank_account"],
            serde_json::json!(["[REDACTED_BANK_ACCOUNT]", "[REDACTED_BANK_ACCOUNT]"])
        );
        assert_eq!(cleaned["monetary_exposure_inr"], 9876543210.0);
    }

    #[test]
    fn zero_false_positives_across_all_active_project_manifests() {
        let projects_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("projects");
        if !projects_dir.is_dir() {
            return;
        }
        let mut checked = 0usize;
        for entry in std::fs::read_dir(&projects_dir).expect("read projects dir") {
            let path = entry.expect("dir entry").path();
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !name.ends_with(".json") || name.starts_with('_') {
                continue;
            }
            let raw = std::fs::read_to_string(&path).expect("read manifest");
            let val: Value = serde_json::from_str(&raw).expect("valid manifest json");
            let (_, tags) = scrub_pii_in_value_with_tags(&val);
            assert!(
                tags.is_empty(),
                "False positive PII tags {tags:?} in checked-in project manifest {name}"
            );
            checked += 1;
        }
        assert!(
            checked >= 20,
            "expected active checked-in manifests, checked {checked}"
        );
    }

    #[test]
    fn neutrality_linter_catches_obfuscations_and_exempts_statutory_names() {
        let obfuscated = [
            "sc\u{fe0f}am",
            "sca\u{034f}m",
            "\u{0455}cam",
            "s\u{0301}cam",
            "ścam",
            "fr\u{0430}ud",
            "c\u{03bf}rrupt",
            "brib\u{0435}",
            "s.c.a.m",
            "f-r-a-u-d",
            "b_r_i_b_e",
            "scamming",
            "corrupts",
            "embezzler",
            "stole",
            "stealing",
            "theft",
            "siphoned",
            "siphoning",
            "collusion",
            "colluded",
            "colluding",
        ];
        for word in obfuscated {
            let msg = format!("Audit report alleges {word} in contract");
            assert!(
                !scan_forbidden_terms(&msg).is_empty(),
                "failed to detect obfuscated term {word:?}"
            );
            assert!(!lint_neutrality(&msg).passed);
        }

        let statutory = [
            "Sanction sought under the Prevention of Corruption Act, 1988",
            "Referred to the Serious Fraud Investigation Office for scrutiny",
            "Complaint forwarded to the Anti-Corruption Bureau",
            "Reviewed under Central Vigilance Commission guidelines",
            "Transferred to the Economic Offences Wing",
            "Directorate of Vigilance and Anti-Corruption inquiry status",
        ];
        for s in statutory {
            assert!(
                scan_forbidden_terms(s).is_empty(),
                "false positive on {s:?}"
            );
            assert!(lint_neutrality(s).passed);
        }

        let mixed = "Under the Prevention of Corruption Act, the contractor took a bribe";
        assert!(scan_forbidden_terms(mixed).contains(&"bribe".to_string()));
    }

    #[test]
    fn url_validation_blocks_ssrf_userinfo_and_zone_ids() {
        let bad_urls = [
            "ftp://example.com/data.csv",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://@example.com/data.csv",
            "https://:@example.com/data.csv",
            "https://user:pass@example.com/data.csv",
            "https://[2606:4700:4700::1111%eth0]/data.csv",
            "https://[2606:4700:4700::1111%25eth0]/data.csv",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://10.0.0.1/internal",
            "http://127.0.0.1:8000/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://100.64.0.1/",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::10.0.0.1]/",
        ];
        for bad in bad_urls {
            assert!(
                validate_safe_http_url(bad, false).is_err(),
                "should reject {bad}"
            );
        }

        assert!(validate_safe_http_url("https://cag.gov.in/report.pdf", false).is_ok());
        assert!(validate_safe_http_url("http://127.0.0.1:8000/api", true).is_ok());
        assert!(is_public_ip("8.8.8.8".parse().unwrap()));
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_public_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_public_ip("fc00::1".parse().unwrap()));
        assert!(!is_public_ip("fe80::1".parse().unwrap()));
    }

    #[test]
    fn single_line_text_scrubs_before_truncating_and_csv_neutralizes_formulas() {
        let raw = format!("{} 9876543210", "A".repeat(114));
        let out = validate_safe_single_line_text(&raw, 120);
        assert!(out.chars().count() <= 120);
        assert!(!out.contains("98765"));
        assert!(!out.contains("[REDACTED_")); // cleanly cut before token, not bisected

        assert_eq!(
            sanitize_csv_cell("=cmd|' /C calc'!A0"),
            "'=cmd|' /C calc'!A0"
        );
        assert_eq!(sanitize_csv_cell("  +SUM(A1:A2)"), "'  +SUM(A1:A2)");
        assert_eq!(sanitize_csv_cell("-1+1"), "'-1+1");
        assert_eq!(sanitize_csv_cell("@SUM(1,2)"), "'@SUM(1,2)");
        assert_eq!(sanitize_csv_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(
            sanitize_csv_cell("Normal Civic Record"),
            "Normal Civic Record"
        );
    }

    #[test]
    fn crypto_fail_closed_domain_separation_and_aes_gcm_seal() {
        let mut guard = CryptoEnvGuard::lock_and_clear();

        // Dev mode succeeds without secrets
        assert!(validate_production_crypto_secrets().is_ok());

        // Strict production fails closed
        guard.set("AIWATCHDOGS_ENV", "production");
        assert!(is_strict_production_env());
        assert!(validate_production_crypto_secrets().is_err());
        assert!(compute_token_digest("tok-secret").is_err());
        assert!(compute_client_ip_hash("203.0.113.10").is_err());
        assert!(finding_voter_key("f-1", "iphash").is_err());
        assert!(seal_registration_token("agent-1", "raw-token").is_err());

        // Short secrets (< 16 chars) still fail closed
        guard.set("AIWATCHDOGS_TOKEN_PEPPER", "short");
        guard.set("AIWATCHDOGS_IP_HASH_SECRET", "short");
        guard.set("AIWATCHDOGS_VOTE_SALT", "short");
        assert!(validate_production_crypto_secrets().is_err());
        assert!(compute_token_digest("tok-secret").is_err());
        assert!(compute_client_ip_hash("203.0.113.10").is_err());
        assert!(finding_voter_key("f-1", "iphash").is_err());
        assert!(seal_registration_token("agent-1", "raw-token").is_err());

        // Valid >= 16-char secrets succeed
        let pepper = "a".repeat(24);
        let ip_secret = "b".repeat(24);
        let vote_salt = "c".repeat(24);
        guard.set("AIWATCHDOGS_TOKEN_PEPPER", &pepper);
        guard.set("AIWATCHDOGS_IP_HASH_SECRET", &ip_secret);
        guard.set("AIWATCHDOGS_VOTE_SALT", &vote_salt);

        assert!(validate_production_crypto_secrets().is_ok());
        let salted = compute_token_digest("my-token").expect("salted digest");
        assert!(salted.starts_with("hmac:"));
        assert!(verify_token_digest("my-token", &salted));
        assert!(!verify_token_digest("wrong-token", &salted));

        let legacy = compute_sha256(b"my-token");
        // In strict production, unsalted legacy SHA-256 digests are rejected by default.
        assert!(!verify_token_digest("my-token", &legacy));
        // Explicit migration opt-in allows legacy verification while peppered tokens keep working.
        guard.set("AIWATCHDOGS_ALLOW_UNSALTED_TOKENS", "1");
        assert!(verify_token_digest("my-token", &legacy));
        guard.remove("AIWATCHDOGS_ALLOW_UNSALTED_TOKENS");
        guard.set("AIWATCHDOGS_REJECT_UNSALTED_TOKENS", "1");
        assert!(!verify_token_digest("my-token", &legacy));
        assert!(verify_token_digest("my-token", &salted));

        // IP hash domain separation & IPv6 /64 collapse
        let h1 = compute_client_ip_hash("2001:db8:abcd:0012::1").expect("v6 hash 1");
        let h2 = compute_client_ip_hash("2001:db8:abcd:0012:ffff::99").expect("v6 hash 2");
        assert_eq!(h1.len(), 32);
        assert_eq!(h1, h2);
        assert_eq!(compute_client_ip_hash("127.0.0.1").unwrap(), "");

        // Voter key
        let vk = finding_voter_key("finding-42", &h1).expect("voter key");
        assert_eq!(vk.len(), 64);

        // AES-256-GCM seal / unseal with AAD binding
        let sealed = seal_registration_token("agent-42", "awd_secret_token_xyz").expect("seal");
        assert!(sealed.starts_with("v2a:"));
        let unsealed = unseal_registration_token("agent-42", &sealed).expect("unseal");
        assert_eq!(unsealed, "awd_secret_token_xyz");
        // Wrong agent_id (AAD mismatch) MUST fail!
        assert!(unseal_registration_token("agent-99", &sealed).is_err());
        // Tampered ciphertext MUST fail!
        let mut tampered = sealed.clone();
        let last_ch = tampered.pop().unwrap();
        tampered.push(if last_ch == 'A' { 'B' } else { 'A' });
        assert!(unseal_registration_token("agent-42", &tampered).is_err());

        // Domain separation between token pepper and client IP hash
        guard.remove("AIWATCHDOGS_ENV");
        guard.remove("AIWATCHDOGS_IP_HASH_SECRET");
        let fallback_ip_hash = compute_client_ip_hash("203.0.113.10").expect("fallback ip hash");
        let raw_pepper_mac = hex::encode(hmac_sha256_bytes(
            pepper.as_bytes(),
            b"awd-ip-v1:203.0.113.10",
        ));
        assert_ne!(fallback_ip_hash, &raw_pepper_mac[..32]);
        guard.set("AIWATCHDOGS_IP_HASH_SECRET", &pepper);
        let explicit_ip_hash = compute_client_ip_hash("203.0.113.10").expect("explicit ip hash");
        assert_ne!(explicit_ip_hash, fallback_ip_hash);
    }

    #[test]
    fn sensitive_numeric_key_suffixes_and_strict_single_line_helpers() {
        let payload = serde_json::json!({
            "aadhaar_index": 234567890124u64,
            "mobile_index": 9876543210u64,
            "mobile_tower_budget_inr": 9876543210u64,
            "rahul.sharma@gmail.com": "value"
        });
        let (cleaned, tags) = scrub_pii_in_value_with_tags(&payload);
        assert_eq!(cleaned["aadhaar_index"], "[REDACTED_AADHAAR]");
        assert_eq!(cleaned["mobile_index"], "[REDACTED_PHONE]");
        assert_eq!(cleaned["mobile_tower_budget_inr"], 9876543210u64);
        assert_eq!(cleaned["[REDACTED_EMAIL]"], "value");
        assert!(tags.contains(&"aadhaar".to_string()));
        assert!(tags.contains(&"phone".to_string()));
        assert!(tags.contains(&"email".to_string()));

        // Strict HTTP-422 single-line text validator rejects HTML & newlines
        assert!(validate_strict_single_line_text("bad\nline", "name", 80, true).is_err());
        assert!(validate_strict_single_line_text("<img src=x>", "name", 80, true).is_err());
        assert_eq!(
            validate_strict_single_line_text("Civic Auditor", "name", 80, true).unwrap(),
            "Civic Auditor"
        );

        // Lead neutrality requires non-empty title, summary, benign_explanations
        let empty_benign = lint_lead_neutrality("Neutral title", "Neutral summary", &[], None);
        assert!(!empty_benign.passed);
        let ok_lead = lint_lead_neutrality(
            "Budget divergence observed",
            "Budget estimate differed from actuals.",
            &["Supplementary grant or accounting timing.".to_string()],
            None,
        );
        assert!(ok_lead.passed);

        // Markdown inline & SQL LIKE escape
        assert_eq!(sanitize_markdown_inline("a<b>c\nd", 50), "a&lt;b&gt;c d");
        assert_eq!(escape_like(r"100%_a\b"), r"100\%\_a\\b");
    }

    #[test]
    fn f009_person_anchored_parentage_and_no_standalone_address_fp() {
        // Person-context-anchored parentage/residential patterns detected even with zero digits and no '@'
        let pii_cases = [
            "The detenu, viz., Thennarasan, S/o.Ramachandiran, is directed to be set at liberty.",
            "Akram S/O Maskeen Ali R/O Jojran Talab Tehsil and District Udhampur is directed to be released.",
            "The petitioner-Hafeez Mohammad S/O Shareef Mohammad R/O Village Dubigali Tehsil Moungri District Udhampur, is directed to be released.",
            "The detenu SR Athoi Chiru, S/o SR Angam Chiru of Chawangkining, Village Thonglang, be set at liberty.",
            "Smt. Asha Devi W/o Suresh Verma, R/o Mohalla Sadar, Tehsil Huzur, Ward No. 4, P.S. Kotwali",
            "Meera D/o Mohan Lal, R/o House No. 12, Gali No. 3",
        ];
        for raw in pii_cases {
            assert!(contains_pii(raw), "expected PII on {raw:?}");
            let (scrubbed, tags) = scrub_pii_with_tags(raw);
            assert!(
                tags.contains(&"residential_address".to_string()),
                "expected residential_address tag on {raw:?}: {tags:?}"
            );
            assert!(
                scrubbed.contains("[REDACTED_ADDRESS]"),
                "expected [REDACTED_ADDRESS] in {scrubbed:?}"
            );
            assert_eq!(scrub_pii(&scrubbed), scrubbed, "not idempotent on {raw:?}");
        }

        // Preserve judicial operative phrase after address and confirm full address scrubbed (no R/O leak)
        let scrubbed_judicial = scrub_pii(
            "Akram S/O Maskeen Ali R/O Jojran Talab Tehsil and District Udhampur is directed to be released.",
        );
        assert!(
            scrubbed_judicial.contains("is directed to be released"),
            "must preserve judicial operative clause: {scrubbed_judicial}"
        );
        for leaked in ["Maskeen", "Jojran", "Udhampur", "/O", "R/O"] {
            assert!(
                !scrubbed_judicial.contains(leaked),
                "must not leak {leaked:?} in {scrubbed_judicial:?}"
            );
        }

        let scrubbed_dubigali = scrub_pii(
            "The petitioner-Hafeez Mohammad S/O Shareef Mohammad R/O Village Dubigali Tehsil Moungri District Udhampur, is directed to be released.",
        );
        for leaked in ["Shareef", "Dubigali", "Moungri", "Udhampur", "/O", "R/O"] {
            assert!(
                !scrubbed_dubigali.contains(leaked),
                "must not leak {leaked:?} in {scrubbed_dubigali:?}"
            );
        }
        assert!(
            scrubbed_dubigali.contains("is directed to be released"),
            "must preserve judicial operative clause: {scrubbed_dubigali}"
        );

        // Standalone civic/public-record terms without person/parentage context MUST NOT match
        let safe_public = [
            "Construction of Village link road in Tehsil Sadar",
            "Ward No. 6 water supply improvement tender",
            "Mohalla sanitation grant for FY 2024-25",
            "R/o Street from Municipal Council office to BDO office in Ward No. 3",
            "Construction of RCC 3 Storied Police Station at Tingkhong P.S.",
            "https://example.gov.in/S/o/public-tender-2025.pdf",
        ];
        for safe in safe_public {
            assert!(!contains_pii(safe), "false positive PII on {safe:?}");
            assert_eq!(scrub_pii(safe), safe, "over-scrubbed {safe:?}");
        }
    }

    #[test]
    fn f025_exempts_not_guilty_while_preserving_guilty_ban() {
        assert!(scan_forbidden_terms("The accused pleaded not guilty to the charges.").is_empty());
        assert!(scan_forbidden_terms("pleaded NOT-GUILTY and was tried").is_empty());
        assert!(scan_forbidden_terms("pleaded not_guilty").is_empty());
        assert!(lint_neutrality("Accused pleaded not guilty.").passed);

        for bad in [
            "Found guilty by the committee",
            "Guilty of misconduct",
            "knot guilty",
            "not, guilty",
            "He pleaded not guilty and was later found guilty",
            "g.u.i.l.t.y",
        ] {
            let hits = scan_forbidden_terms(bad);
            assert!(
                hits.contains(&"guilty".to_string()),
                "expected 'guilty' violation on {bad:?}, got {hits:?}"
            );
        }
    }

    #[test]
    fn f039_rejects_placeholder_and_duplicate_production_secrets() {
        let mut guard = CryptoEnvGuard::lock_and_clear();

        // Reject .env.example placeholders even though len >= 16
        guard.set(
            "AIWATCHDOGS_TOKEN_PEPPER",
            "replace-with-64-hex-char-token-pepper",
        );
        guard.set(
            "AIWATCHDOGS_IP_HASH_SECRET",
            "replace-with-64-hex-char-ip-hash-secret",
        );
        let err = validate_production_crypto_secrets_opts(true).unwrap_err();
        assert!(err.contains("placeholder"), "err={err}");

        // Reject identical values across pepper and ip_hash_secret
        let reused = "0123456789abcdef0123456789abcdef";
        guard.set("AIWATCHDOGS_TOKEN_PEPPER", reused);
        guard.set("AIWATCHDOGS_IP_HASH_SECRET", reused);
        let dup_err = validate_production_crypto_secrets_opts(true).unwrap_err();
        assert!(dup_err.contains("distinct"), "dup_err={dup_err}");

        // Reject identical vote salt when set
        guard.set(
            "AIWATCHDOGS_IP_HASH_SECRET",
            "fedcba9876543210fedcba9876543210",
        );
        guard.set("AIWATCHDOGS_VOTE_SALT", reused);
        let vote_dup_err = validate_production_crypto_secrets_opts(true).unwrap_err();
        assert!(
            vote_dup_err.contains("distinct"),
            "vote_dup_err={vote_dup_err}"
        );

        // Distinct non-placeholder secrets succeed
        guard.set("AIWATCHDOGS_VOTE_SALT", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert!(validate_production_crypto_secrets_opts(true).is_ok());

        // CO-16: short AIWATCHDOGS_VOTE_SALT rejected by validator, and placeholder secrets
        // rejected at runtime across all strict-production cryptographic functions.
        guard.set("AIWATCHDOGS_VOTE_SALT", "tiny");
        let short_vote_err = validate_production_crypto_secrets_opts(true).unwrap_err();
        assert!(
            short_vote_err.contains("AIWATCHDOGS_VOTE_SALT"),
            "{short_vote_err}"
        );

        guard.set("AIWATCHDOGS_ENV", "production");
        guard.set(
            "AIWATCHDOGS_TOKEN_PEPPER",
            "replace-with-64-hex-char-token-pepper",
        );
        guard.set(
            "AIWATCHDOGS_IP_HASH_SECRET",
            "replace-with-64-hex-char-ip-hash-secret",
        );
        guard.set(
            "AIWATCHDOGS_VOTE_SALT",
            "replace-with-64-hex-char-vote-salt-value",
        );
        assert!(compute_token_digest("tok").is_err());
        assert!(!verify_token_digest("tok", "hmac:00"));
        assert!(compute_client_ip_hash("203.0.113.10").is_err());
        assert!(finding_voter_key("f-1", "ip").is_err());
        assert!(seal_registration_token("agent-1", "raw-token").is_err());
    }

    #[test]
    fn wave1_safety_regressions_co01_to_co06_co08_co12_co20_cp05_cp25_ec01_ec18() {
        // CO-01: non-ASCII before "guilty" must never panic on char boundary slicing
        for sample in [
            "The court\u{2019}s guilty verdict",
            "\u{20b9}10 guilty",
            "caf\u{00e9} guilty",
        ] {
            let hits = scan_forbidden_terms(sample);
            assert!(
                hits.contains(&"guilty".to_string()),
                "CO-01 expected guilty hit on {sample:?}, got {hits:?}"
            );
        }

        // CO-02: leading invalid digit groups must not skip over subsequent valid Aadhaar
        for sample in [
            "Year 2024 2345 6789 0124",
            "FY 2024\n2345 6789 0124",
            "201 234 567 890 124",
            "400001 234567 890124",
        ] {
            let (out, tags) = scrub_pii_with_tags(sample);
            assert!(
                out.contains("[REDACTED_AADHAAR]") && tags.contains(&"aadhaar".to_string()),
                "CO-02 leaked Aadhaar in {sample:?} -> {out:?}"
            );
        }

        // CO-03: hex digest + card + EPIC + Unicode must not corrupt spans or miss PII
        let digest = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let mixed = format!(
            "Card: 4532-0151-1283-0366 \u{200b}SHA {digest} Voter ABC1234567 Aadhaar 2345 6789 0124"
        );
        let (out_c3, tags_c3) = scrub_pii_with_tags(&mixed);
        assert!(
            out_c3.contains(digest),
            "hex digest must stay intact: {out_c3}"
        );
        assert!(out_c3.contains("[REDACTED_CARD]"), "{out_c3}");
        assert!(out_c3.contains("[REDACTED_VOTER_ID]"), "{out_c3}");
        assert!(out_c3.contains("[REDACTED_AADHAAR]"), "{out_c3}");
        assert!(tags_c3.contains(&"payment_card".to_string()));
        assert!(tags_c3.contains(&"voter_id".to_string()));
        assert!(tags_c3.contains(&"aadhaar".to_string()));

        // CO-04: forbidden-term stem, punctuation, spaced-letter, and homoglyph evasions
        for bad in [
            "attempt to siphon public funds",
            "siphons funds from welfare account",
            "conspired to defraud taxpayers",
            "defrauding the exchequer",
            "caught as a thief in the audit",
            "thieves took the public money",
            "public thievery documented",
            "this is a s c a m in procurement",
            "f r a u d reported in scheme",
            "f/r/a/u/d in bidding",
            "f'r'a'u'd in contract",
            "f\u{2014}r\u{2014}a\u{2014}u\u{2014}d",
            "c\u{0585}rrupt official",          // Armenian 'օ'
            "\u{a731}\u{1d04}\u{1d00}\u{1d0d}", // Latin small caps 'ꜱᴄᴀᴍ'
            "fr\u{0251}ud",                     // Latin IPA 'ɑ'
        ] {
            assert!(
                !scan_forbidden_terms(bad).is_empty(),
                "CO-04 missed forbidden term in {bad:?}"
            );
        }

        // CO-05: URL before whitespace + S/o and fullwidth slash S／o
        let url_then_addr =
            "Order: https://ecourts.gov.in/ord/123 Petitioner Ramesh S/o Suresh R/o Sector 4";
        let (out_addr, tags_addr) = scrub_pii_with_tags(url_then_addr);
        assert!(
            out_addr.contains("[REDACTED_ADDRESS]")
                && tags_addr.contains(&"residential_address".to_string())
                && !out_addr.contains("Suresh"),
            "CO-05 leaked address after URL: {out_addr}"
        );
        let fw_addr = "Petitioner Ramesh S\u{ff0f}o Suresh R\u{ff0f}o Sector 4";
        let (out_fw, tags_fw) = scrub_pii_with_tags(fw_addr);
        assert!(
            out_fw.contains("[REDACTED_ADDRESS]")
                && tags_fw.contains(&"residential_address".to_string()),
            "CO-05 missed fullwidth slash address: {out_fw}"
        );

        // CO-06: ASCII control chars, Math Alphanumerics, small-form @, (91) landline
        for (raw, marker) in [
            ("Call 98765\x0143210 now", "[REDACTED_PHONE]"),
            ("ID 2345\x076789\x070124 here", "[REDACTED_AADHAAR]"),
            ("PAN ABCDE\x1b1234F filed", "[REDACTED_PAN]"),
            (
                "PAN \u{1d400}\u{1d401}\u{1d402}\u{1d403}\u{1d404}1234\u{1d405}",
                "[REDACTED_PAN]",
            ),
            ("Mail rahul\u{fe6b}gmail.com", "[REDACTED_EMAIL]"),
            ("Landline (91) 11-23456789", "[REDACTED_PHONE]"),
        ] {
            let out = scrub_pii(raw);
            assert!(
                out.contains(marker),
                "CO-06 failed on {raw:?} -> {out:?} (expected {marker})"
            );
            assert_eq!(scrub_pii(&out), out, "CO-06 not idempotent on {raw:?}");
        }

        // CO-08: sensitive numeric tokens, nested objects, prefixed keys, mixed strings
        let val = serde_json::json!({
            "card_count": 4532015112830366u64,
            "bank_account_value": 234567890124u64,
            "bank_account": {
                "primary": "123456789012",
                "balance_inr": 123456789012u64
            },
            "vendor_bank_account": "SBI 123456789012",
            "applicant_passport": "A1234567 (valid)",
            "beneficiary_pan": "abcde1234f (individual)",
            "payee_upi": "Pay via alice@custombank",
            "officer_phone": "9876500000 (office)"
        });
        let (clean_val, tags_val) = scrub_pii_in_value_with_tags(&val);
        assert_eq!(clean_val["card_count"], "[REDACTED_CARD]");
        assert_eq!(clean_val["bank_account_value"], "[REDACTED_AADHAAR]");
        assert_eq!(
            clean_val["bank_account"]["primary"],
            "[REDACTED_BANK_ACCOUNT]"
        );
        assert_eq!(clean_val["bank_account"]["balance_inr"], 123456789012u64);
        assert_eq!(
            clean_val["vendor_bank_account"],
            "SBI [REDACTED_BANK_ACCOUNT]"
        );
        assert_eq!(
            clean_val["applicant_passport"],
            "[REDACTED_PASSPORT] (valid)"
        );
        assert_eq!(clean_val["beneficiary_pan"], "[REDACTED_PAN] (individual)");
        assert_eq!(clean_val["payee_upi"], "Pay via [REDACTED_UPI]");
        assert_eq!(clean_val["officer_phone"], "[REDACTED_PHONE] (office)");
        assert!(!tags_val.is_empty());

        // CP-05: JSON nesting deeper than MAX_VALUE_PII_DEPTH fails closed with DEPTH_EXCEEDED_TAG
        let mut deep = serde_json::json!("9876543210");
        for _ in 0..(MAX_VALUE_PII_DEPTH + 3) {
            deep = serde_json::json!({"nested": deep});
        }
        let (_, deep_tags) = scrub_pii_in_value_with_tags(&deep);
        assert!(
            deep_tags.contains(&DEPTH_EXCEEDED_TAG.to_string()),
            "CP-05 expected {DEPTH_EXCEEDED_TAG} in {deep_tags:?}"
        );
        assert!(contains_pii_in_value(&deep));

        // CO-12, EC-01/CP-03, CP-25: IP ranges, backslash URLs, double-dot hosts, canonical return
        assert!(!is_public_ip("2002:7f00:1::1".parse().unwrap()));
        assert!(!is_public_ip("2001:0::1".parse().unwrap()));
        assert!(!is_public_ip("2001:1ff::1".parse().unwrap()));
        assert!(!is_public_ip("3fff::1".parse().unwrap()));
        assert!(!is_public_ip("192.88.99.1".parse().unwrap()));
        assert!(is_public_ip("2001:4860:4860::8888".parse().unwrap()));
        for bad_url in [
            r"https://raw.githubusercontent.com\attacker\evil\main/org/repo/0123456789abcdef0123456789abcdef01234567/data.csv",
            r"https://data.gov.in\..\internal/public.pdf",
            "https://8.8.8.8../",
            "https://8.8.8.8./",
            "https://example..com/data.csv",
        ] {
            assert!(
                validate_safe_http_url_opts(bad_url, true, false, 2048).is_err(),
                "expected URL rejection for {bad_url}"
            );
        }
        assert_eq!(
            validate_safe_http_url_opts("https://CAG.GOV.IN/report.pdf", true, false, 2048)
                .unwrap(),
            "https://cag.gov.in/report.pdf"
        );

        // CO-20: sanitize_markdown_inline never bisects &lt;/&gt; or [REDACTED_*]
        let md1 = sanitize_markdown_inline("<b>hello</b>", 8);
        assert!(md1.chars().count() <= 8, "md1={md1:?}");
        assert!(!md1.contains("&g…") && !md1.contains("&l…"), "md1={md1:?}");
        let md2 = sanitize_markdown_inline("abc [REDACTED_PHONE] def", 12);
        assert!(md2.chars().count() <= 12, "md2={md2:?}");
        assert!(!md2.contains("[REDACT"), "md2={md2:?}");

        // EC-18: shared external neutrality sanitizer covers all forbidden families while
        // preserving statutory titles and "not guilty"
        let ext = "Under the Prevention of Corruption Act, 1988 the accused pleaded not guilty despite claims of siphoning, colluding, theft, s.c.a.m, and f r a u d.";
        let sanitized = sanitize_external_neutrality_text(ext);
        assert!(
            scan_forbidden_terms(&sanitized).is_empty(),
            "EC-18 leftover terms in {sanitized:?}: {:?}",
            scan_forbidden_terms(&sanitized)
        );
        assert!(sanitized.contains("Prevention of Corruption Act, 1988"));
        assert!(sanitized.contains("not guilty"));
        assert!(sanitized.contains("compliance-review"));
        assert_eq!(
            sanitize_external_neutrality_text("Routine CAG audit observation on fund utilization."),
            "Routine CAG audit observation on fund utilization."
        );
    }

    #[test]
    fn issue192_previous_pepper_fallback_and_rehash_detection() {
        let mut guard = CryptoEnvGuard::lock_and_clear();

        let token = "awd_test_agent_token_0123456789abcdef";
        let old_pepper_1 = "old-pepper-one-0123456789abcdef";
        let old_pepper_2 = "old-pepper-two-fedcba9876543210";
        let cur_pepper = "new-pepper-cur-aaaaaaaaaaaaaaaa";

        // Hash token under old_pepper_1 and old_pepper_2 before rotation
        guard.set("AIWATCHDOGS_ENV", "production");
        guard.set("AIWATCHDOGS_TOKEN_PEPPER", old_pepper_1);
        let old_digest_1 = compute_token_digest(token).expect("old digest 1");
        guard.set("AIWATCHDOGS_TOKEN_PEPPER", old_pepper_2);
        let old_digest_2 = compute_token_digest(token).expect("old digest 2");

        // Rotate to cur_pepper with comma-separated previous peppers (including whitespace & blanks)
        guard.set("AIWATCHDOGS_TOKEN_PEPPER", cur_pepper);
        guard.set(
            "AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS",
            &format!(" , {old_pepper_1} , , {old_pepper_2} , {cur_pepper} "),
        );
        let cur_digest = compute_token_digest(token).expect("current digest");
        assert_ne!(cur_digest, old_digest_1);
        assert_ne!(cur_digest, old_digest_2);

        // Current pepper match: verify == true, needs_rehash == false
        assert!(verify_token_digest(token, &cur_digest));
        assert!(!token_digest_needs_rehash(&cur_digest, token));

        // Previous pepper matches: verify == true, needs_rehash == true, candidate list includes both
        let prev_candidates = compute_previous_token_digests(token);
        assert_eq!(
            prev_candidates,
            vec![old_digest_1.clone(), old_digest_2.clone()]
        );
        let all_candidates = candidate_token_digests(token).expect("candidate digests");
        assert_eq!(
            all_candidates,
            vec![
                cur_digest.clone(),
                old_digest_1.clone(),
                old_digest_2.clone(),
                compute_sha256(token.as_bytes()),
            ]
        );
        assert!(verify_token_digest(token, &old_digest_1));
        assert!(token_digest_needs_rehash(&old_digest_1, token));
        assert!(verify_token_digest(token, &old_digest_2));
        assert!(token_digest_needs_rehash(&old_digest_2, token));

        // Wrong token fails verification under both current and previous peppers
        assert!(!verify_token_digest("awd_wrong_token", &cur_digest));
        assert!(!verify_token_digest("awd_wrong_token", &old_digest_1));
        assert!(!verify_token_digest("awd_wrong_token", &old_digest_2));

        // Placeholder entries in AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS are ignored in strict prod
        // and flagged by validate_production_crypto_secrets_opts
        let placeholder = "replace-with-64-hex-char-old-pepper";
        let placeholder_digest = hmac_token_digest(placeholder, token);
        guard.set(
            "AIWATCHDOGS_IP_HASH_SECRET",
            "ip-secret-value-1234567890abcdef",
        );
        guard.set("AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS", placeholder);
        assert!(!verify_token_digest(token, &placeholder_digest));
        assert!(compute_previous_token_digests(token).is_empty());
        let err = validate_production_crypto_secrets_opts(true).unwrap_err();
        assert!(
            err.contains("AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS"),
            "err={err}"
        );
        guard.remove("AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS");

        // Unsalted legacy SHA-256 match when migration mode allows it -> verify == true, needs_rehash == true
        let legacy_sha = compute_sha256(token.as_bytes());
        assert!(!verify_token_digest(token, &legacy_sha)); // rejected by default in strict prod
        guard.set("AIWATCHDOGS_ALLOW_UNSALTED_TOKENS", "1");
        assert!(verify_token_digest(token, &legacy_sha));
        assert!(token_digest_needs_rehash(&legacy_sha, token));

        // Without current pepper configured (dev mode), needs_rehash returns false
        guard.clear_all();
        assert!(verify_token_digest(token, &legacy_sha));
        assert!(!token_digest_needs_rehash(&legacy_sha, token));
    }

    #[test]
    fn audit01_to_05_and_11_to_14_safety_regressions() {
        // #1: Small Commercial At U+FE6B in UPI VPAs
        for raw in [
            "Pay rahul.sharma\u{fe6b}okhdfcbank",
            "UPI ID: alice\u{fe6b}custombank",
        ] {
            let (out, tags) = scrub_pii_with_tags(raw);
            assert!(out.contains("[REDACTED_UPI]"), "raw={raw:?} -> {out:?}");
            assert!(tags.contains(&"upi".to_string()), "tags={tags:?}");
            assert_eq!(scrub_pii(&out), out);
        }

        // #2: Fixed-point pass exposes PAN/IFSC concatenated right after bank account and ensures idempotency
        let (pan_concat, pan_tags) = scrub_pii_with_tags("Account: 123456789012ABCDE1234F");
        assert_eq!(pan_concat, "Account: [REDACTED_BANK_ACCOUNT][REDACTED_PAN]");
        assert!(pan_tags.contains(&"bank_account".to_string()));
        assert!(pan_tags.contains(&"pan".to_string()));
        assert_eq!(scrub_pii(&pan_concat), pan_concat);

        let (ifsc_concat, ifsc_tags) = scrub_pii_with_tags("Account: 123456789012SBIN0001234");
        assert_eq!(
            ifsc_concat,
            "Account: [REDACTED_BANK_ACCOUNT][REDACTED_IFSC]"
        );
        assert!(ifsc_tags.contains(&"bank_account".to_string()));
        assert!(ifsc_tags.contains(&"ifsc".to_string()));
        assert_eq!(scrub_pii(&ifsc_concat), ifsc_concat);

        // #3: phone_prefixed_re preserves decimal floats, percentages, NE India longitudes, and financial/doc IDs
        for safe in [
            "Execution rate: 91.6666666667%",
            "Guwahati longitude 91.7362345678",
            "Outlay ₹ 91.7500000001 crore",
            "Allocated INR 919876543210",
            "Tender ID: 09876543210",
        ] {
            let (out, tags) = scrub_pii_with_tags(safe);
            assert_eq!(out, safe, "over-redacted {safe:?} -> {out:?} ({tags:?})");
            assert!(tags.is_empty());
        }
        // Genuine prefixed phones with cue or explicit prefix/+91/multi-dot are still redacted
        for phone in [
            "Phone: 91.9876543210",
            "+91.9876543210",
            "91.98765.43210",
            "+91-9876543210",
            "Call 09876543210",
        ] {
            let out = scrub_pii(phone);
            assert!(
                out.contains("[REDACTED_PHONE]"),
                "missed {phone:?} -> {out:?}"
            );
        }

        // #4: underscore is not a phone boundary blocker
        for raw in [
            "phone_9876543210_alt",
            "rahul_+919876543210",
            "+91-9876543210_work",
            "user_9876543210",
            "record_011-23456789",
        ] {
            let out = scrub_pii(raw);
            assert!(
                out.contains("[REDACTED_PHONE]"),
                "missed {raw:?} -> {out:?}"
            );
            assert!(!out.contains("9876543210") && !out.contains("23456789"));
        }
        let agent_scrub = crate::coding_agents::normalize_coding_agent("custom_agent_9876543210");
        assert!(
            agent_scrub.contains("[REDACTED_PHONE]"),
            "got {agent_scrub:?}"
        );
        assert!(!agent_scrub.contains("9876543210"));

        // #5: Aadhaar across CRLF and whitespace-around-newline line breaks
        for raw in [
            "2345\r\n6789\r\n0124",
            "2345 \n6789 \n0124",
            "2345\n 6789\n 0124",
            "2345 \r\n 6789 \r\n 0124",
        ] {
            let (out, tags) = scrub_pii_with_tags(raw);
            assert_eq!(
                out, "[REDACTED_AADHAAR]",
                "missed Aadhaar {raw:?} -> {out:?}"
            );
            assert!(tags.contains(&"aadhaar".to_string()));
        }

        // #11: '=' in bank_acct_context_re and Indian standard ':-' label separator across contextual PII regexes
        for (raw, expected) in [
            ("Bank Account = 001234567890", "[REDACTED_BANK_ACCOUNT]"),
            ("A/C = 123456789012", "[REDACTED_BANK_ACCOUNT]"),
            ("Account No :- 001234567890", "[REDACTED_BANK_ACCOUNT]"),
            ("Passport No :- A1234567", "[REDACTED_PASSPORT]"),
            ("PAN :- abcde1234f", "[REDACTED_PAN]"),
            ("IFSC :- sbin0001234", "[REDACTED_IFSC]"),
            ("UPI ID :- alice@custombank", "[REDACTED_UPI]"),
            ("Mobile No :- 9876500000", "[REDACTED_PHONE]"),
        ] {
            let out = scrub_pii(raw);
            assert!(
                out.contains(expected),
                "#11 missed {raw:?} -> {out:?} (expected {expected})"
            );
        }

        // #12: Hindi पैन (and आईएफएससी) cues preserved in views.dropped despite Devanagari Mn marks
        let (hi_pan, hi_pan_tags) = scrub_pii_with_tags("पैन: abcde\u{200b}1234f");
        assert_eq!(hi_pan, "पैन: [REDACTED_PAN]");
        assert!(hi_pan_tags.contains(&"pan".to_string()));

        let (hi_ifsc, hi_ifsc_tags) = scrub_pii_with_tags("आईएफएससी: sbin\u{200b}0001234");
        assert_eq!(hi_ifsc, "आईएफएससी: [REDACTED_IFSC]");
        assert!(hi_ifsc_tags.contains(&"ifsc".to_string()));

        // Adversarial Devanagari Mn injected inside an ASCII PAN is still dropped and redacted
        let (adv_pan, _) = scrub_pii_with_tags("पैन: abcde\u{0948}1234f");
        assert_eq!(adv_pan, "पैन: [REDACTED_PAN]");

        // #13: camelCase sensitive JSON keys in scrub_pii_in_value
        let camel = serde_json::json!({
            "bankAccount": "001234567890",
            "passportNumber": "A1234567",
            "panNumber": "abcde1234f",
            "upiId": "alice@custombank",
            "phoneNumber": "9876500000",
            "userUPIId": "bob@custombank",
            "PANNumber": "abcde1234f"
        });
        let (clean_camel, changed) = scrub_pii_in_value(&camel);
        assert!(changed);
        assert_eq!(clean_camel["bankAccount"], "[REDACTED_BANK_ACCOUNT]");
        assert_eq!(clean_camel["passportNumber"], "[REDACTED_PASSPORT]");
        assert_eq!(clean_camel["panNumber"], "[REDACTED_PAN]");
        assert_eq!(clean_camel["upiId"], "[REDACTED_UPI]");
        assert_eq!(clean_camel["phoneNumber"], "[REDACTED_PHONE]");
        assert_eq!(clean_camel["userUPIId"], "[REDACTED_UPI]");
        assert_eq!(clean_camel["PANNumber"], "[REDACTED_PAN]");

        // #14: neutrality linter catches multi-space/tab/newline/spaced-punct/trailing-a runs
        // AND exempts statutory names with Unicode dashes (en-dash, Unicode hyphen)
        for obfuscated in [
            "s  c  a  m",
            "s\tc\ta\tm",
            "s\nc\na\nm",
            "f - r - a - u - d",
            "s . c . a . m",
            "s c a m a lot",
            "a s c a m a lot",
            "e.g. s c a m",
        ] {
            let hits = scan_forbidden_terms(obfuscated);
            assert!(!hits.is_empty(), "#14 missed obfuscated {obfuscated:?}");
            let sanitized = sanitize_external_neutrality_text(obfuscated);
            assert!(
                scan_forbidden_terms(&sanitized).is_empty(),
                "#14 sanitizer failed on {obfuscated:?} -> {sanitized:?}"
            );
        }
        for statutory_dash in [
            "Complaint forwarded to the Anti\u{2013}Corruption Bureau",
            "Referred to Anti\u{2010}Corruption Bureau for inquiry",
            "Directorate of Vigilance and Anti\u{2014}Corruption report",
        ] {
            assert!(
                scan_forbidden_terms(statutory_dash).is_empty(),
                "#14 false positive on {statutory_dash:?}"
            );
            assert_eq!(
                sanitize_external_neutrality_text(statutory_dash),
                statutory_dash
            );
        }
    }

    #[test]
    fn stack01_vb_h27_h28_m54_m55_core_safety_regressions() {
        // VB-H27: Nested generic wrapper keys (value/id/count/total) under sensitive parents + plural keys
        for payload in [
            serde_json::json!({"aadhaar": {"value": 234567890124u64}}),
            serde_json::json!({"phone": {"value": 9876543210u64}}),
            serde_json::json!({"card_number": {"value": 4532015112830366u64}}),
            serde_json::json!({"bank_account": {"value": "123456789012"}}),
            serde_json::json!({"passport": {"value": "A1234567"}}),
            serde_json::json!({"pan": {"value": "abcde1234f"}}),
            serde_json::json!({"upi": {"id": "alice@custombank"}}),
            serde_json::json!({"bank_accounts": ["123456789012"]}),
            serde_json::json!({"phone_numbers": ["9876543210"]}),
            serde_json::json!({"aadhaar_numbers": [234567890124u64]}),
            serde_json::json!({"mobile_numbers": [9876543210u64]}),
        ] {
            assert!(
                contains_pii_in_value(&payload),
                "VB-H27 missed nested/plural PII in {payload}"
            );
            let (scrubbed, tags) = scrub_pii_in_value_with_tags(&payload);
            assert!(!tags.is_empty(), "VB-H27 expected tags for {payload}");
            let serialized = scrubbed.to_string();
            assert!(
                serialized.contains("[REDACTED_"),
                "VB-H27 expected redaction marker for {payload} -> {serialized}"
            );
        }
        // Explicit measure suffix under sensitive parent still allowed
        let benign_measure = serde_json::json!({"bank_account": {"balance_inr": 234567890124u64}});
        assert!(!contains_pii_in_value(&benign_measure));

        // VB-H28: CR/FF/VT word-gluing, prefixed/suffixed single-letter runs, expanded split punct
        for bad in [
            "committed\rscam\rin",
            "alleged\x0cfraud",
            "noted\x0bbribe\x0bhere",
            "x f r a u d",
            "Option B s c a m",
            "s c a m x",
            "s,c,a,m",
            "f|r|a|u|d",
            "b+r+i+b+e",
            "s~c~a~m",
            "s`c`a`m",
            "s\\c\\a\\m",
            "s\"c\"a\"m",
        ] {
            let hits = scan_forbidden_terms(bad);
            assert!(!hits.is_empty(), "VB-H28 missed {bad:?}");
            let clean = sanitize_external_neutrality_text(bad);
            assert!(
                scan_forbidden_terms(&clean).is_empty(),
                "VB-H28 sanitizer missed {bad:?} -> {clean:?}"
            );
        }

        // VB-M54: Bank account numbers preceding IFSC codes (Account | IFSC)
        for acct_before_ifsc in [
            "Beneficiary: Ramesh, 123456789012, SBIN0001234",
            "0123000100123456, IFSC PUNB0012300",
        ] {
            let scrubbed = scrub_pii(acct_before_ifsc);
            assert!(
                scrubbed.contains("[REDACTED_BANK_ACCOUNT]")
                    && scrubbed.contains("[REDACTED_IFSC]"),
                "VB-M54 failed to redact pre-IFSC account in {acct_before_ifsc:?} -> {scrubbed:?}"
            );
        }
        // Financial amount preceding IFSC must NOT be redacted as bank account
        let fin_before_ifsc = "Amount Rs. 123456789012 paid via SBIN0001234";
        let scrubbed_fin = scrub_pii(fin_before_ifsc);
        assert!(
            scrubbed_fin.contains("123456789012") && scrubbed_fin.contains("[REDACTED_IFSC]"),
            "VB-M54 over-redacted financial amount: {scrubbed_fin:?}"
        );

        // VB-M55: Document-global Aadhaar cue must not corrupt distant currency figures
        let distant_doc = format!(
            "Page 1: Aadhaar seeding status reviewed by UIDAI.\n{}\nPage 2: Total outlay ₹2,34,56,78,90,124 crore for state works.",
            "Neutral audit line with standard budget metrics.\n".repeat(10)
        );
        let scrubbed_doc = scrub_pii(&distant_doc);
        assert!(
            scrubbed_doc.contains("2,34,56,78,90,124"),
            "VB-M55 over-redacted distant currency figure: {scrubbed_doc:?}"
        );
        // Local Aadhaar cue on same line MUST still redact
        let local_doc = "Aadhaar record: 2,34,56,78,90,124 linked to beneficiary.";
        assert!(
            scrub_pii(local_doc).contains("[REDACTED_AADHAAR]"),
            "VB-M55 missed local Aadhaar cue"
        );
    }

    #[test]
    fn wave2_vb2_awd_h15_and_m20_post_truncation_pii_and_nul_key_collision() {
        // VB2-AWD-H15: Post-scrub truncation must never expose masked trailing PII or break idempotency
        for payload in [
            "my-custom-agent-v1-build-refx-98765432101",
            "my-agent-prefix-padded-to-30x-ABCDE1234FX",
            "my-agent-prefix-padded-to-28x-2345678901249",
        ] {
            let safe = validate_safe_single_line_text(payload, 40);
            assert!(
                !contains_pii(&safe),
                "VB2-AWD-H15 validate_safe_single_line_text leaked PII: {payload:?} -> {safe:?}"
            );
            assert!(safe.chars().count() <= 40, "exceeded max_len: {safe:?}");
            assert_eq!(
                validate_safe_single_line_text(&safe, 40),
                safe,
                "validate_safe_single_line_text not idempotent: {safe:?}"
            );

            let strict = validate_strict_single_line_text(payload, "field", 40, true).unwrap();
            assert!(
                !contains_pii(&strict),
                "VB2-AWD-H15 validate_strict_single_line_text leaked PII: {payload:?} -> {strict:?}"
            );
            assert!(strict.chars().count() <= 40, "exceeded max_len: {strict:?}");
            assert_eq!(
                validate_strict_single_line_text(&strict, "field", 40, true).unwrap(),
                strict,
                "validate_strict_single_line_text not idempotent: {strict:?}"
            );
        }

        // VB2-AWD-M20: NUL-suffixed or NUL-prefixed sibling keys must never clobber clean siblings
        let (clean_trail, tags_trail) =
            scrub_pii_in_value_with_tags(&serde_json::json!({"amount": 100, "amount\0": 999999}));
        assert_eq!(clean_trail["amount"], 100);
        assert!(
            tags_trail.iter().any(|t| t == "nul_key_collision"),
            "expected nul_key_collision tag, got {tags_trail:?}"
        );

        let (clean_lead, tags_lead) =
            scrub_pii_in_value_with_tags(&serde_json::json!({"\0amount": 999999, "amount": 100}));
        assert_eq!(clean_lead["amount"], 100);
        assert!(
            tags_lead.iter().any(|t| t == "nul_key_collision"),
            "expected nul_key_collision tag for leading NUL, got {tags_lead:?}"
        );

        let (clean_aadhaar, tags_aadhaar) = scrub_pii_in_value_with_tags(
            &serde_json::json!({"aadhaar": 234567890124u64, "aadhaar\0": "benign"}),
        );
        assert_eq!(clean_aadhaar["aadhaar"], "[REDACTED_AADHAAR]");
        assert!(tags_aadhaar.iter().any(|t| t == "aadhaar"));
        assert!(tags_aadhaar.iter().any(|t| t == "nul_key_collision"));
    }

    #[test]
    fn bns_filter_exempts_technical_file_and_ocr_corruption_without_weakening_defamation_guard() {
        for technical in [
            "Scanned Hindi PDF has corrupted ASCII OCR layer and corrupted digits.",
            "Skipped corrupt PDF download with corrupted header bytes.",
            "Corrupted embedded text layer prevented text-layer grounding.",
            "ZIP archive contained corrupt CSV files and corrupted UTF-8 encoding.",
        ] {
            assert!(
                scan_forbidden_terms(technical).is_empty(),
                "technical file/OCR phrase must be exempt: {technical}"
            );
            assert_eq!(
                sanitize_external_neutrality_text(technical),
                technical,
                "sanitize_external_neutrality_text must preserve technical phrase: {technical}"
            );
        }

        for accusatory in [
            "corrupt official approved the tender",
            "corrupted tender award process",
            "corrupt contractor won the bid",
            "the department is corrupt",
            "corrupted public procurement",
            "corrupt PDF by a corrupt officer",
        ] {
            let hits = scan_forbidden_terms(accusatory);
            assert!(
                hits.iter().any(|h| h == "corrupt"),
                "accusatory phrasing must still trigger BNS Sec 356 filter: {accusatory} -> {hits:?}"
            );
            let sanitized = sanitize_external_neutrality_text(accusatory);
            assert!(
                scan_forbidden_terms(&sanitized).is_empty(),
                "sanitized accusatory text must pass scan_forbidden_terms: {sanitized}"
            );
        }
    }

    #[test]
    fn aadhaar_scrubber_preserves_fiscal_year_table_headers_without_weakening_real_aadhaar() {
        // Confirm "202420252025" is genuinely Verhoeff-valid so the test exercises the exemption.
        assert!(verhoeff_validate("202420252025"));

        for header in [
            "2024 - 2025    2025",
            "2024 - 2025    2025 - 2026    2025 - 2026    2026 - 2027",
            "2023-2024  2024",
            "2024-2025 2025",
            "2026 - 2027    2025 - 2026    2025 - 2026    2024 - 2025",
            "2023 2024 2025",
        ] {
            let (out, tags) = scrub_pii_with_tags(header);
            assert_eq!(out, header, "year header must not be redacted: {header}");
            assert!(
                !tags.iter().any(|t| t == "aadhaar"),
                "year header must not emit aadhaar tag: {header} -> {tags:?}"
            );
        }

        // Valid Verhoeff Aadhaar numbers — including 12-digit contiguous, non-year 2024 prefix,
        // and explicit Aadhaar cue beside year-like groups — must still be redacted.
        let non_year_2024 = format!(
            "2024 1234 567{}",
            verhoeff_generate("20241234567").expect("valid check digit")
        );
        for sensitive in [
            "2345 6789 0124",
            "202420252025",
            non_year_2024.as_str(),
            "Aadhaar: 2024 - 2025    2025",
            "2024 - 2025    2025 2345 6789 0124",
        ] {
            let (out, tags) = scrub_pii_with_tags(sensitive);
            assert!(
                out.contains("[REDACTED_AADHAAR]") && tags.iter().any(|t| t == "aadhaar"),
                "expected Aadhaar redaction for {sensitive:?}, got {out:?} ({tags:?})"
            );
        }
    }

    #[test]
    fn core03_multiline_aadhaar_and_phone_never_exempt_as_single_table_row() {
        for aadhaar_case in [
            "Row 1 10 20 2345\n6789\n0124 30",
            "Row 1 10 20 2345\r\n6789\r\n0124 30",
        ] {
            let (out, tags) = scrub_pii_with_tags(aadhaar_case);
            assert!(
                out.contains("[REDACTED_AADHAAR]") && tags.iter().any(|t| t == "aadhaar"),
                "CORE-03 leaked multi-line Aadhaar on {aadhaar_case:?} -> {out:?} ({tags:?})"
            );
            assert!(!out.contains("6789"), "leaked middle digits: {out:?}");
        }

        for phone_case in [
            "Record 10 20 98765\n43210 30 40",
            "Record 10 20 98765\r\n43210 30 40",
        ] {
            let (out, tags) = scrub_pii_with_tags(phone_case);
            assert!(
                out.contains("[REDACTED_PHONE]") && tags.iter().any(|t| t == "phone"),
                "CORE-03 leaked multi-line phone on {phone_case:?} -> {out:?} ({tags:?})"
            );
            assert!(
                !out.contains("98765") && !out.contains("43210"),
                "leaked phone digits: {out:?}"
            );
        }

        // Single-row statistical tables remain exempt
        let single_row = "Row 1 10 20 2345 6789 0124 30 40";
        let (out_row, tags_row) = scrub_pii_with_tags(single_row);
        assert_eq!(out_row, single_row);
        assert!(tags_row.is_empty());
    }

    #[test]
    fn core04_glued_long_prefix_email_is_scrubbed() {
        let glued =
            "2025-01-01-Notice-Inviting-Tender-Executive-Engineer-PWD.rahul.sharma@gmail.com";
        assert!(
            contains_pii(glued),
            "CORE-04 contains_pii missed glued email"
        );
        let (out, tags) = scrub_pii_with_tags(glued);
        assert_eq!(out, "[REDACTED_EMAIL]");
        assert!(tags.iter().any(|t| t == "email"), "tags={tags:?}");

        let very_long_glued = format!("{}.citizen@example.org", "a-".repeat(150));
        let (out_long, tags_long) = scrub_pii_with_tags(&very_long_glued);
        assert_eq!(out_long, "[REDACTED_EMAIL]");
        assert!(tags_long.iter().any(|t| t == "email"));

        // Official role emails remain preserved
        for official in ["cpio@nic.in", "pio@education.gov.in"] {
            let (o, t) = scrub_pii_with_tags(official);
            assert_eq!(o, official);
            assert!(t.is_empty());
        }
    }
}
