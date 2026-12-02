"""Comprehensive regression tests for Track 1 audit fixes.

Covers Core Safety (crypto secrets, Verhoeff No-digits, tabular exemption bypass,
PII redaction gaps, destructive over-redaction, BNS Sec 356 neutrality obfuscation
and statutory exemptions, URL & single-line text hardening), Coding Agents (PII
ordering & Q4/Q4b canonicalization), RTI (28 states + 8 UTs, Central PSUs,
unresolved fallback, INR rounding, PII/neutrality/template guards), Plain-Language
writers (p1, p5, p6, p7, p8, p9, p10, ub1, or1, _common, __init__), Models
(byte_size >= 0), and Usage (split(0), bool/malformed layer_tokens, None estimates).
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

import pytest
from pydantic import ValidationError

from aiwatchdogs.core.coding_agents import normalize_coding_agent, normalize_coding_agent_model
from aiwatchdogs.core.models import LoadedDataset
from aiwatchdogs.core.plain import BRIEF_MAX, plain_brief
from aiwatchdogs.core.plain import p1 as plain_p1
from aiwatchdogs.core.plain import p7 as plain_p7
from aiwatchdogs.core.plain import p8 as plain_p8
from aiwatchdogs.core.plain import p9 as plain_p9
from aiwatchdogs.core.plain import p10 as plain_p10
from aiwatchdogs.core.plain import ub1 as plain_ub1
from aiwatchdogs.core.rti import (
    CENTRAL_RTI_PORTAL_URL,
    _clean_single_line,
    _extract_reference_ids,
    _format_inr,
    generate_rti_draft,
    resolve_rti_jurisdiction,
)
from aiwatchdogs.core.safety import (
    compute_client_ip_hash,
    compute_sha256,
    compute_token_digest,
    lint_neutrality,
    luhn_validate,
    scan_forbidden_terms,
    scrub_pii,
    scrub_pii_in_obj,
    validate_production_crypto_secrets,
    validate_safe_http_url,
    validate_safe_single_line_text,
    verhoeff_generate_check_digit,
    verhoeff_validate,
    verify_token_digest,
)
from aiwatchdogs.core.usage import UsageReport, layer_tokens, summarise_tokens

AADHAAR = "23456789012" + verhoeff_generate_check_digit("23456789012")
assert AADHAAR == "234567890124"


# ---------------------------------------------------------------------------
# 1. Crypto secrets, domain separation, production fail-closed, unsalted tokens
# ---------------------------------------------------------------------------


def test_crypto_ip_hash_domain_separation_from_token_pepper(monkeypatch: pytest.MonkeyPatch) -> None:
    pepper = "super-strong-pepper-value-123456"
    monkeypatch.delenv("AIWATCHDOGS_IP_HASH_SECRET", raising=False)
    monkeypatch.delenv("AIWATCHDOGS_ENV", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.setenv("AIWATCHDOGS_TOKEN_PEPPER", pepper)

    ip_hash = compute_client_ip_hash("203.0.113.10")
    raw_pepper_hmac = hmac.new(pepper.encode("utf-8"), b"awd-ip-v1:203.0.113.10", hashlib.sha256).hexdigest()[:32]
    token_digest = compute_token_digest("awd-ip-v1:203.0.113.10")

    assert len(ip_hash) == 32
    # Must NOT reuse the raw pepper key directly across domains.
    assert ip_hash != raw_pepper_hmac
    assert ip_hash != token_digest[5:37]

    # Separate explicit IP secret produces a distinct digest from token-pepper fallback.
    monkeypatch.setenv("AIWATCHDOGS_IP_HASH_SECRET", pepper)
    ip_hash_explicit = compute_client_ip_hash("203.0.113.10")
    assert ip_hash_explicit != ip_hash
    assert ip_hash_explicit != raw_pepper_hmac


def test_validate_production_crypto_secrets_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("VERCEL", "VERCEL_ENV", "AIWATCHDOGS_ENV", "AIWATCHDOGS_TOKEN_PEPPER", "AIWATCHDOGS_IP_HASH_SECRET"):
        monkeypatch.delenv(var, raising=False)

    # Dev/test mode passes cleanly without prod secrets.
    validate_production_crypto_secrets()

    # Production mode fails closed if missing or < 16 chars.
    for prod_env in ({"VERCEL": "1"}, {"AIWATCHDOGS_ENV": "production"}, {"AIWATCHDOGS_ENV": "prod"}):
        for var in ("VERCEL", "AIWATCHDOGS_ENV", "AIWATCHDOGS_TOKEN_PEPPER", "AIWATCHDOGS_IP_HASH_SECRET"):
            monkeypatch.delenv(var, raising=False)
        for k, v in prod_env.items():
            monkeypatch.setenv(k, v)

        with pytest.raises(RuntimeError, match="AIWATCHDOGS_TOKEN_PEPPER"):
            validate_production_crypto_secrets()

        monkeypatch.setenv("AIWATCHDOGS_TOKEN_PEPPER", "too-short")
        monkeypatch.setenv("AIWATCHDOGS_IP_HASH_SECRET", "also-short")
        with pytest.raises(RuntimeError, match="at least 16 characters"):
            validate_production_crypto_secrets()

        monkeypatch.setenv("AIWATCHDOGS_TOKEN_PEPPER", "p" * 16)
        monkeypatch.setenv("AIWATCHDOGS_IP_HASH_SECRET", "i" * 16)
        validate_production_crypto_secrets()


def test_runtime_crypto_functions_fail_closed_in_strict_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIWATCHDOGS_ENV", "production")
    monkeypatch.delenv("AIWATCHDOGS_TOKEN_PEPPER", raising=False)
    monkeypatch.delenv("AIWATCHDOGS_IP_HASH_SECRET", raising=False)

    with pytest.raises(RuntimeError, match="AIWATCHDOGS_TOKEN_PEPPER"):
        compute_token_digest("tok-secret")
    with pytest.raises(RuntimeError, match="AIWATCHDOGS_IP_HASH_SECRET"):
        compute_client_ip_hash("203.0.113.10")

    monkeypatch.setenv("AIWATCHDOGS_TOKEN_PEPPER", "short")
    monkeypatch.setenv("AIWATCHDOGS_IP_HASH_SECRET", "short")
    with pytest.raises(RuntimeError, match="AIWATCHDOGS_TOKEN_PEPPER"):
        compute_token_digest("tok-secret")
    with pytest.raises(RuntimeError, match="AIWATCHDOGS_IP_HASH_SECRET"):
        compute_client_ip_hash("203.0.113.10")

    monkeypatch.setenv("AIWATCHDOGS_TOKEN_PEPPER", "a" * 24)
    monkeypatch.setenv("AIWATCHDOGS_IP_HASH_SECRET", "b" * 24)
    assert compute_token_digest("tok-secret").startswith("hmac:")
    assert len(compute_client_ip_hash("203.0.113.10")) == 32


def test_verify_token_digest_reject_unsalted_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIWATCHDOGS_ENV", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.delenv("AIWATCHDOGS_REJECT_UNSALTED_TOKENS", raising=False)
    pepper = "z" * 24
    monkeypatch.setenv("AIWATCHDOGS_TOKEN_PEPPER", pepper)

    legacy_hash = compute_sha256("my-token")
    salted_hash = compute_token_digest("my-token")

    # Backwards-compatible default accepts both legacy and salted.
    assert verify_token_digest("my-token", legacy_hash) is True
    assert verify_token_digest("my-token", salted_hash) is True

    # Strict env flag rejects legacy unsalted hashes while keeping salted hashes working.
    monkeypatch.setenv("AIWATCHDOGS_REJECT_UNSALTED_TOKENS", "1")
    assert verify_token_digest("my-token", legacy_hash) is False
    assert verify_token_digest("my-token", salted_hash) is True


# ---------------------------------------------------------------------------
# 2. Verhoeff crash on Unicode No superscript/subscript digits
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["23456789012²", "23456789012₄", "²³⁴⁵⁶⁷⁸⁹⁰¹²⁴", "123¹", ""])
def test_verhoeff_rejects_non_decimal_unicode_digits_cleanly(bad: str) -> None:
    assert verhoeff_validate(bad) is False
    with pytest.raises(ValueError):
        verhoeff_generate_check_digit(bad)


def test_verhoeff_accepts_devanagari_decimal_digits() -> None:
    dev = "".join("०१२३४५६७८९"[int(c)] for c in AADHAAR)
    assert verhoeff_validate(dev) is True


# ---------------------------------------------------------------------------
# 3. Tabular exemption PII bypass fixes
# ---------------------------------------------------------------------------


def test_tabular_exemption_excludes_candidate_tokens_and_dates() -> None:
    # 4-4-4 Aadhaar must NOT count its own 3 tokens toward table threshold.
    out_a, tags_a = scrub_pii("101 2345 6789 0124 5000")
    assert "[REDACTED_AADHAAR]" in out_a and "aadhaar" in tags_a
    assert "2345" not in out_a

    # Date tokens (01/04/2024) + split mobile must NOT trigger table exemption.
    out_p1, tags_p1 = scrub_pii("01/04/2024 98765 43210")
    assert "[REDACTED_PHONE]" in out_p1 and "phone" in tags_p1
    assert "98765" not in out_p1

    out_p2, tags_p2 = scrub_pii("2024-04-01 98765 43210 10:30:00")
    assert "[REDACTED_PHONE]" in out_p2 and "phone" in tags_p2

    # Genuine multi-column statistical rows stay intact.
    for row in (
        "Lakshadweep 12325 1309 5254 2805 8059 1804 1153",
        "Chandigarh 142341 12976 41860 39390 81250 24445 23670",
        "Jharkhand 4811600 41435 2220821 1349141 3569962 731469 468734",
    ):
        assert scrub_pii(row) == (row, [])


# ---------------------------------------------------------------------------
# 4. PII redaction gaps (Mn chars, alt Aadhaar/phone, floats/lists, UPI/IDs/cards/fullwidth)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected_tag", "expected_marker"),
    [
        # Invisible Mn characters (CGJ U+034F, VS-15 U+FE0E, VS-16 U+FE0F, combining accent U+0301)
        (f"2345\u034f6789\ufe0f0124", "aadhaar", "[REDACTED_AADHAAR]"),
        ("98765\ufe0e43210", "phone", "[REDACTED_PHONE]"),
        ("rahul\u034f.sharma@gmail.com", "email", "[REDACTED_EMAIL]"),
        ("AB\ufe0fCDE1234F", "pan", "[REDACTED_PAN]"),
        # Alternate Aadhaar formats (Verhoeff-valid)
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
        # Alternate Indian phone formats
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
        # UPI VPAs
        ("Pay rahul.sharma@okhdfcbank now", "upi", "[REDACTED_UPI]"),
        ("Send to user@upi", "upi", "[REDACTED_UPI]"),
        ("Merchant 9876543210@ybl", "upi", "[REDACTED_UPI]"),
        ("Wallet merchant@paytm", "upi", "[REDACTED_UPI]"),
        ("Account alice@ibl", "upi", "[REDACTED_UPI]"),
        ("UPI ID: civicuser@custombank", "upi", "[REDACTED_UPI]"),
        # Indian Passport, Voter EPIC, Driving Licence
        ("Passport No: A1234567", "passport", "[REDACTED_PASSPORT]"),
        ("Passport: K12 34567", "passport", "[REDACTED_PASSPORT]"),
        ("Voter ID: ABC1234567", "voter_id", "[REDACTED_VOTER_ID]"),
        ("EPIC No. DLF7654321", "voter_id", "[REDACTED_VOTER_ID]"),
        ("DL0120190012345", "driving_licence", "[REDACTED_DRIVING_LICENCE]"),
        ("MH12-20201234567", "driving_licence", "[REDACTED_DRIVING_LICENCE]"),
        ("KA01 20180012345", "driving_licence", "[REDACTED_DRIVING_LICENCE]"),
        # Luhn-validated payment cards
        ("4532-0151-1283-0366", "payment_card", "[REDACTED_CARD]"),
        ("4532 0151 1283 0366", "payment_card", "[REDACTED_CARD]"),
        ("Card No: 4532015112830366", "payment_card", "[REDACTED_CARD]"),
        ("3782 822463 10005", "payment_card", "[REDACTED_CARD]"),
        # Fullwidth ＠ emails
        ("Contact rahul.sharma\uff20gmail.com today", "email", "[REDACTED_EMAIL]"),
        ("\uff52\uff41\uff48\uff55\uff4c\uff20\uff47\uff4d\uff41\uff49\uff4c\uff0e\uff43\uff4f\uff4d", "email", "[REDACTED_EMAIL]"),
    ],
)
def test_pii_redaction_gaps_closed(raw: str, expected_tag: str, expected_marker: str) -> None:
    cleaned, tags = scrub_pii(raw)
    assert expected_marker in cleaned, f"{raw!r} -> {cleaned!r}"
    assert expected_tag in tags


def test_upi_and_card_do_not_false_positive_on_code_or_official_mail() -> None:
    assert luhn_validate("4532015112830366") is True
    assert luhn_validate("4532015112830367") is False
    safe_samples = (
        "@pytest.mark.parametrize and @dataclass and @app.get",
        "Official CPIO mailbox cpio@morth.gov.in and rti@nic.in",
        "Budget outlay ₹2,34,56,78,90,124 crore",
        "Invalid card 4532-0151-1283-0367",
    )
    for sample in safe_samples:
        cleaned, tags = scrub_pii(sample)
        assert cleaned == sample, f"False positive on {sample!r} -> {cleaned!r} ({tags})"
        assert tags == []


def test_scrub_pii_in_obj_handles_floats_and_list_valued_sensitive_keys() -> None:
    payload = {
        "mobile_float": 9876543210.0,
        "aadhaar_float": 234567890124.0,
        "phone": [9876500000, "9876500000", 9876543210.0],
        "bank_account": [123456789012, "987654321098"],
        "monetary_exposure_inr": 9876543210.0,
    }
    cleaned, tags = scrub_pii_in_obj(payload)
    assert cleaned["mobile_float"] == "[REDACTED_PHONE]"
    assert cleaned["aadhaar_float"] == "[REDACTED_AADHAAR]"
    assert cleaned["phone"] == ["[REDACTED_PHONE]", "[REDACTED_PHONE]", "[REDACTED_PHONE]"]
    assert cleaned["bank_account"] == ["[REDACTED_BANK_ACCOUNT]", "[REDACTED_BANK_ACCOUNT]"]
    assert cleaned["monetary_exposure_inr"] == 9876543210.0
    assert {"phone", "aadhaar", "bank_account"}.issubset(set(tags))


# ---------------------------------------------------------------------------
# 5. Destructive over-redaction fixes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "safe_text",
    [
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
    ],
)
def test_no_destructive_over_redaction_on_public_records(safe_text: str) -> None:
    cleaned, tags = scrub_pii(safe_text)
    assert cleaned == safe_text
    assert tags == []


# ---------------------------------------------------------------------------
# 6. BNS Sec 356 neutrality linter (obfuscation, stems, statutory exemptions)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "obfuscated",
    [
        "sc\ufe0fam",
        "sca\u034fm",
        "\u0455cam",
        "s\u0301cam",
        "ścam",
        "fr\u0430ud",
        "c\u03bfrrupt",
        "brib\u0435",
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
    ],
)
def test_neutrality_linter_catches_obfuscations_and_stems(obfuscated: str) -> None:
    assert scan_forbidden_terms(f"Audit report alleges {obfuscated} in contract")
    assert not lint_neutrality(f"Record {obfuscated}", "Neutral summary.", ["Lawful explanation."]).passed


@pytest.mark.parametrize(
    "statutory_text",
    [
        "Sanction sought under the Prevention of Corruption Act, 1988",
        "Referred to the Serious Fraud Investigation Office for scrutiny",
        "Complaint forwarded to the Anti-Corruption Bureau",
        "Reviewed under Central Vigilance Commission guidelines",
        "Transferred to the Economic Offences Wing",
        "Directorate of Vigilance and Anti-Corruption inquiry status",
    ],
)
def test_neutrality_linter_exempts_official_statutory_and_agency_names(statutory_text: str) -> None:
    assert scan_forbidden_terms(statutory_text) == []
    assert lint_neutrality("Public record observation", statutory_text, ["Routine statutory referral."]).passed


def test_statutory_exemption_still_catches_adjacent_accusation() -> None:
    mixed = "Under the Prevention of Corruption Act, the contractor took a bribe"
    assert "bribe" in scan_forbidden_terms(mixed)


# ---------------------------------------------------------------------------
# 7. URL & single-line text hardening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://@example.com/data.csv",
        "https://:@example.com/data.csv",
        "https://[2606:4700:4700::1111%eth0]/data.csv",
        "https://[2606:4700:4700::1111%25eth0]/data.csv",
    ],
)
def test_validate_safe_http_url_rejects_empty_userinfo_and_ipv6_zone(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_safe_http_url(bad_url)


def test_validate_safe_single_line_text_scrubs_before_slicing_and_preserves_tokens() -> None:
    raw = ("A" * 114) + " 9876543210"
    out = validate_safe_single_line_text(raw, max_length=120)
    assert len(out) <= 120
    assert "98765" not in out
    assert "[REDACTED_" not in out  # truncated cleanly before token rather than bisecting it


# ---------------------------------------------------------------------------
# 8. Coding agents: PII before _SAFE & Q4/Q4b canonicalization + idempotency
# ---------------------------------------------------------------------------


def test_coding_agents_scrubs_email_before_stripping_at_sign() -> None:
    agent_out = normalize_coding_agent("rahul.sharma@gmail.com")
    model_out = normalize_coding_agent_model("rahul.sharma@gmail.com")
    assert "rahul.sharma" not in agent_out
    assert "gmail" not in agent_out
    assert "rahul.sharma" not in model_out
    assert "gmail" not in model_out


def test_coding_agents_q4_q4b_canonicalization_and_idempotency() -> None:
    assert normalize_coding_agent("Claude Code") == normalize_coding_agent("Claude_Code") == "Claude Code"
    assert normalize_coding_agent("claude-code!") == "Claude Code"
    assert normalize_coding_agent("Gemini CLI") == normalize_coding_agent("gemini") == "Gemini CLI"
    assert normalize_coding_agent("Codex") == normalize_coding_agent("codex-cli") == "Codex"
    assert normalize_coding_agent_model("claude-opus-4-5") == normalize_coding_agent_model("claude_opus_4_5")
    assert normalize_coding_agent_model("claude-opus-4-5!") == "claude-opus-4-5"

    samples = [
        "Claude_Code",
        "claude-code!",
        "Ｃｌａｕｄｅ　Ｃｏｄｅ",
        "gemini",
        "codex-cli",
        "Some New Agent!",
        "rahul.sharma@gmail.com",
        "unknown!",
        "claude_opus_4_5",
        "Claude Opus",
    ]
    for s in samples:
        a1 = normalize_coding_agent(s)
        assert normalize_coding_agent(a1) == a1
        m1 = normalize_coding_agent_model(s)
        assert normalize_coding_agent_model(m1) == m1


# ---------------------------------------------------------------------------
# 9. RTI: 28 States + 8 UTs, Central PSUs, unresolved, INR rounding, guards
# ---------------------------------------------------------------------------


ALL_28_STATES = [
    "Andhra Pradesh", "Arunachal Pradesh", "Assam", "Bihar", "Chhattisgarh", "Goa",
    "Gujarat", "Haryana", "Himachal Pradesh", "Jharkhand", "Karnataka", "Kerala",
    "Madhya Pradesh", "Maharashtra", "Manipur", "Meghalaya", "Mizoram", "Nagaland",
    "Odisha", "Punjab", "Rajasthan", "Sikkim", "Tamil Nadu", "Telangana",
    "Tripura", "Uttar Pradesh", "Uttarakhand", "West Bengal",
]

ALL_8_UTS = [
    "Andaman and Nicobar Islands", "Chandigarh", "Dadra and Nagar Haveli and Daman and Diu",
    "Delhi", "Jammu and Kashmir", "Ladakh", "Lakshadweep", "Puducherry",
]


@pytest.mark.parametrize("state", ALL_28_STATES)
def test_rti_resolves_all_28_states_never_central(state: str) -> None:
    for jur in (f"State:{state}", state):
        res = resolve_rti_jurisdiction({"jurisdiction": jur, "entity_name": f"Department of {state}"})
        assert res["jurisdiction_level"] == "state"
        assert res["jurisdiction"] == f"State:{state}"
        assert res["rti_portal_url"] != CENTRAL_RTI_PORTAL_URL
        assert res["central_portal_warning"] is not None


@pytest.mark.parametrize("ut", ALL_8_UTS)
def test_rti_resolves_all_8_union_territories_without_state_rewrite(ut: str) -> None:
    for jur in (f"UT:{ut}", ut):
        res = resolve_rti_jurisdiction({"jurisdiction": jur, "entity_name": f"Administration of {ut}"})
        assert res["jurisdiction_level"] == "ut"
        assert res["jurisdiction"] == f"UT:{ut}"
        assert not res["jurisdiction"].startswith("State:")
        assert f"Government of {ut}" not in res["filing_channel"] or ut in {"Delhi", "Puducherry"}
        assert "State RTI Rules" not in res["fee_rules"]
        assert res["rti_portal_url"] != CENTRAL_RTI_PORTAL_URL


@pytest.mark.parametrize(
    "psu",
    [
        "Punjab National Bank",
        "State Bank of India",
        "Bank of Baroda",
        "Bank of Maharashtra",
        "Indian Bank",
        "Canara Bank",
        "Central Bank of India",
    ],
)
def test_rti_central_psus_and_banks_stay_central(psu: str) -> None:
    res = resolve_rti_jurisdiction({"jurisdiction": "", "suggested_authority": psu, "entity_name": psu})
    assert res["jurisdiction_level"] == "central"
    assert res["rti_portal_url"] == CENTRAL_RTI_PORTAL_URL


def test_rti_unrecognized_jurisdiction_is_unresolved_not_central() -> None:
    res = resolve_rti_jurisdiction({"jurisdiction": "Atlantis Province", "entity_name": "Harbour Board"})
    assert res["jurisdiction_level"] == "unresolved"
    assert res["rti_portal_url"] == ""
    assert res["central_portal_warning"] is not None


def test_rti_format_inr_rounds_before_unit_boundary() -> None:
    assert _format_inr(9_999_999.99) == "INR 1.00 crore"
    assert _format_inr(9_999_500.0) == "INR 1.00 crore"
    assert _format_inr(99_999.9) == "INR 1.00 lakh"
    assert _format_inr(99_999.0) == "INR 99,999"


def test_rti_clean_single_line_scrubs_before_slicing_and_guards_citations_and_neutrality() -> None:
    long_with_phone = ("A" * 400) + " 9876543210"
    cleaned = _clean_single_line(long_with_phone, max_len=160)
    assert "9876543210" not in cleaned
    assert len(cleaned) <= 160

    # Non-sequence citations must never raise TypeError.
    for bad_citations in ({"record_id": "X"}, 42, "str-cit", None):
        assert isinstance(_extract_reference_ids({"citations": bad_citations, "rule_triggered": "R-1"}), str)

    # Accusatory terms in entity_name / suggested_authority rejected.
    with pytest.raises(ValueError, match="disallowed accusatory"):
        generate_rti_draft({"entity_name": "Corrupt Scam Agency", "jurisdiction": "Union of India"})
    with pytest.raises(ValueError, match="disallowed accusatory"):
        generate_rti_draft({"suggested_authority": "Bribe Commission", "jurisdiction": "Union of India"})

    # Specific methodology RTI templates for P1, P5, UB1, OR1.
    for code, expected_phrase in (
        ("P1", "Police Major Head"),
        ("P5", "UDISE+"),
        ("UB1", "Notes on Demands for Grants"),
        ("OR1", "CAG Audit Report"),
    ):
        draft = generate_rti_draft(
            {
                "methodology_code": code,
                "entity_name": "Sample Department",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2024-25",
            }
        )
        assert expected_phrase in draft["body_text"]
        assert draft["word_count"] <= 500
        assert scan_forbidden_terms(draft["body_text"]) == []


# ---------------------------------------------------------------------------
# 10. Plain-language writers & Models
# ---------------------------------------------------------------------------


def test_plain_p8_lakh_crore_pin_codes_and_backticks() -> None:
    cag_finding = {
        "rule_triggered": "P8-ARREARS-OR-UNFUNDED-PROMISE",
        "monetary_exposure_inr": 1.5e12,
        "anomaly_metrics": {
            "scheme_name": "Union CAG Audit — State Finances Audit",
            "revised_metric": "CAG finding: ₹1.5 lakh crore",
            "metric_unit": "CAG audited outlay / delivery variance",
            "state_or_ut": "Maharashtra",
            "walkback_summary": "CAG Audit Finding (p.12): Unpaid liabilities stood at ₹1.5 lakh crore.",
        },
    }
    head, brief = plain_p8.render(cag_finding)
    assert "₹1.5 lakh crore" in head
    assert "₹1.5 lakh " not in head.replace("₹1.5 lakh crore", "")

    # PIN codes and notification IDs must not get comma-corrupted; backticks must not become ₹.
    assert "110001" in plain_p8._tidy("PIN 110001")
    assert "1,10,001" not in plain_p8._tidy("PIN 110001")
    assert "123456" in plain_p8._tidy("Notification No. 123456")
    assert "₹" not in plain_p8._tidy("Field `scheme_code` updated")


def test_plain_ub1_and_p1_no_rounded_contradiction_and_word_cut_guard() -> None:
    # Negative/zero room in ub1._word_cut must return "" instead of slicing from the end.
    assert plain_ub1._word_cut("National Rural Employment Guarantee Scheme", 0) == ""
    assert plain_ub1._word_cut("National Rural Employment Guarantee Scheme", -10) == ""

    # UB1: ₹100.4 crore vs ₹100 crore (gap ₹40 lakh) must not print both as ₹100 crore.
    ub_finding = {
        "methodology_code": "UB1",
        "entity_name": "Rural Roads (Ministry of Rural Development)",
        "jurisdiction": "Union of India",
        "fiscal_year": "FY2024-25",
        "rule_triggered": "UB1-ACTUAL-BELOW-BE>10%",
        "anomaly_metrics": {
            "compare": "actual_vs_budget_estimate",
            "budget_estimate": 100.4,
            "actual": 100.0,
            "unspent": 0.4,
            "unspent_pct": 0.4,
            "actual_printed": True,
        },
    }
    _, ub_brief = plain_ub1.render(ub_finding)
    assert "₹100.4 crore" in ub_brief
    assert "₹40 lakh" in ub_brief

    # P1: ₹100 crore revised to ₹100.4 crore (+₹40 lakh) must not print both as ₹100 crore.
    p1_finding = {
        "methodology_code": "P1",
        "entity_name": "Goa Police",
        "jurisdiction": "State:Goa",
        "fiscal_year": "FY2024-25",
        "monetary_exposure_inr": 4_000_000.0,
        "rule_triggered": "P1-RE-VS-BE>10%",
        "anomaly_metrics": {
            "line_key": "goa-police-4055",
            "compare": "re_vs_be",
            "re": 100.4,
            "be": 100.0,
            "unit": "crore",
            "pct_difference": 0.4,
        },
        "summary": "",
    }
    _, p1_brief = plain_p1.render(p1_finding)
    assert "₹100 crore" in p1_brief
    assert "₹100.4 crore" in p1_brief
    assert "₹40 lakh" in p1_brief


def test_plain_p9_special_caution_and_balanced_parens() -> None:
    assert plain_p9._unwrap_outer_parens("(Prelims) and (Mains)") == "(Prelims) and (Mains)"
    assert plain_p9._unwrap_outer_parens("(Single Wrapper)") == "Single Wrapper"

    # _special path must enforce _CAUTION and scan_forbidden_terms.
    caution_special = {
        "methodology_code": "P9",
        "rule_triggered": "P9-DELAYED",
        "entity_name": "CBSE",
        "anomaly_metrics": {
            "authority": "Central Board of Secondary Education (CBSE)",
            "exam_name": "CBSE Board Examination Affiliation Action — Alleged Cheating Region",
            "cycle_or_stage": "Disaffiliated over alleged mass cheating and scam",
            "disruption_type": "delayed",
        },
    }
    head, brief = plain_p9.render(caution_special)
    assert "cheating" not in (head + brief).lower()
    assert "scam" not in (head + brief).lower()


def test_plain_p10_prison_and_caution_guard() -> None:
    assert plain_p10._prison("State and Central Jail") == "State and Central Jail"
    assert plain_p10._prison("Central Prison, Rongyek and to the Jail Authority fo") == "Central Prison, Rongyek"

    doc_caution = {
        "methodology_code": "P10",
        "rule_triggered": "P10-STATUTORY-UNLAWFUL-DETENTION",
        "entity_name": "NHRC",
        "anomaly_metrics": {
            "portal_category": "nhrc_shrc",
            "acquittal_court": "NHRC",
            "acquittal_order_type": "institutional_compliance_review",
            "case_title": "NHRC Report: Alleged Illegal Detention and Unlawful Custody",
        },
    }
    head, brief = plain_p10.render(doc_caution)
    assert "illegal" not in head.lower()
    assert "alleged" not in head.lower()
    assert "unlawful" not in head.lower()


def test_plain_p7_unbounded_shares_and_opc_masking() -> None:
    finding = {
        "methodology_code": "P7",
        "rule_triggered": "P7-REPEAT-WINNER",
        "entity_name": "Public Works Department",
        "jurisdiction": "State:Assam",
        "monetary_exposure_inr": 5_000_000.0,
        "anomaly_metrics": {
            "signal_category": "repeat_winner_concentration",
            "triggered_rules": ["P7-REPEAT-WINNER", "P7-HIGH-AWARD-COUNT-SHARE", "P7-HIGH-AWARD-VALUE-SHARE"],
            "winner_name": "RAMESH KUMAR OPC PRIVATE LIMITED",
            "winner_total_wins": 5,
            "winner_share_by_count_pct": 500.0,
            "winner_share_by_value_pct": 500.0,
        },
    }
    head, brief = plain_p7.render(finding)
    assert "500%" not in (head + brief)
    assert "ramesh" not in (head + brief).lower()


def test_plain_dispatcher_non_dict_and_strict_brief_max(monkeypatch: pytest.MonkeyPatch) -> None:
    assert plain_brief(None) == {"headline": "Public record observation", "brief": ""}  # type: ignore[arg-type]
    assert plain_brief("not a dict") == {"headline": "Public record observation", "brief": ""}  # type: ignore[arg-type]

    from aiwatchdogs.core import plain

    exact_260 = "a" * BRIEF_MAX
    monkeypatch.setitem(plain._writers, "P9", lambda _: ("Short headline", exact_260))
    out = plain_brief({"methodology_code": "P9"})
    assert len(out["brief"]) <= BRIEF_MAX


def test_models_loaded_dataset_byte_size_non_negative() -> None:
    ok = LoadedDataset(sha256="a" * 64, byte_size=0, format="csv", source_ref="https://data.gov.in/a.csv")
    assert ok.byte_size == 0
    with pytest.raises(ValidationError):
        LoadedDataset(sha256="a" * 64, byte_size=-1, format="csv", source_ref="https://data.gov.in/a.csv")


# ---------------------------------------------------------------------------
# 11. Token usage guards (split(0), bool/malformed layer_tokens, None estimates)
# ---------------------------------------------------------------------------


def test_usage_guards() -> None:
    report = UsageReport(input_tokens=10, iterations=2)
    for bad_parts in (0, -1, False, True):
        with pytest.raises(ValueError):
            report.split(bad_parts)  # type: ignore[arg-type]

    assert layer_tokens({"input_tokens": True}) is None
    assert layer_tokens({"input_tokens": False}) is None
    assert layer_tokens({"input_tokens": "not-a-number"}) is None
    assert layer_tokens({"input_tokens": -5}) is None
    assert layer_tokens({"input_tokens": "120", "output_tokens": 30}) == 150

    summary = summarise_tokens([], [{"estimated_tokens": None}, {}])
    assert summary["estimated_tokens"] is None
    assert summary["remaining_tokens"] is None
    assert summary["tokens_used"] is None
