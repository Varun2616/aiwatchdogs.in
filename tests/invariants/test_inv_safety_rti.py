"""PII (P), neutrality (N), RTI (R), money (M), manifest (J) and identity (I) invariants."""

from __future__ import annotations

import itertools
import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aiwatchdogs.cli.identity import RESERVED_HANDLES, sanitize_handle
from aiwatchdogs.core import safety
from aiwatchdogs.core.rti import _format_inr, generate_rti_draft, resolve_rti_jurisdiction
from aiwatchdogs.core.safety import lint_neutrality, scrub_pii, verhoeff_generate_check_digit, verhoeff_validate
from aiwatchdogs.hub.desk import HANDLE_RE
from aiwatchdogs.projects import SHA256_RE, TASK_ID_RE

D, P, INV = safety._VERHOEFF_D, safety._VERHOEFF_P, safety._VERHOEFF_INV
AADHAAR = "234567890124"  # Verhoeff-valid, first digit 2-9
SPACED = "2345 6789 0124"


def test_P1_verhoeff_algebra_proof() -> None:
    """Proved by exhaustive enumeration of the finite tables + induction on length:
    D is a group (identity 0, associative, INV inverse), every P row is a permutation, hence
    validate(x + generate(x)) for every digit string x; every single-digit substitution and every
    adjacent transposition changes the checksum (so is detected)."""
    r = range(10)
    assert all(D[0][a] == a == D[a][0] for a in r)
    assert all(D[D[a][b]][c] == D[a][D[b][c]] for a in r for b in r for c in r)
    assert all(D[INV[a]][a] == 0 == D[a][INV[a]] for a in r)
    assert all(sorted(row) == list(r) for row in P)
    for i in range(8):
        for a, b in itertools.permutations(r, 2):
            assert D[P[i][a]][P[(i + 1) % 8][b]] != D[P[i][b]][P[(i + 1) % 8][a]]


@given(st.text(alphabet="0123456789", min_size=1, max_size=40))
def test_P1b_generate_validate_roundtrip(x: str) -> None:
    assert verhoeff_validate(x + verhoeff_generate_check_digit(x))


@given(st.integers(2 * 10**10, 10**11 - 1), st.sampled_from(["Aadhaar {}.", "UID {} ", "x{}y", "({})"]),
       st.sampled_from(["contig", "space", "hyphen"]))
def test_P2_canonical_aadhaar_formats_redacted(body: int, ctx: str, fmt: str) -> None:
    """Checked by Hypothesis (not proved): canonical 12-digit formats in non-digit context are redacted."""
    s = str(body)
    n = s + verhoeff_generate_check_digit(s)
    if len(set(n)) == 1:
        return
    shown = {"contig": n, "space": f"{n[:4]} {n[4:8]} {n[8:]}", "hyphen": f"{n[:4]}-{n[4:8]}-{n[8:]}"}[fmt]
    assert re.sub(r"\D", "", scrub_pii(ctx.format(shown))[0]) == ""


# Formerly xfail (P2 counterexamples: table-row heuristic, double spaces, Devanagari digits, soft hyphens); fixed.
@pytest.mark.parametrize("text", [f"Ram Kumar {SPACED} 45 5000 12", "2345  6789  0124",
                                  "".join("०१२३४५६७८९"[int(c)] for c in AADHAAR), "2345­6789­0124"])
def test_P2_no_false_negatives(text: str) -> None:
    out = scrub_pii(text)[0]
    assert "[REDACTED_AADHAAR]" in out


# Formerly xfail (P3: the first pass leaked an Aadhaar the second pass redacted); scrub_pii now reaches a fixed point.
def test_P3_scrub_idempotent() -> None:
    once = scrub_pii(f"9876543210 {SPACED} 1")[0]
    assert scrub_pii(once)[0] == once


@pytest.mark.xfail(strict=True, reason="N1/N2/N3: invisible Mn chars, homoglyphs, composed accents and inflections bypass the linter")
@pytest.mark.parametrize("word", ["sc️am", "sca͏m", "ѕcam", "ścam", "scamming", "corrupts", "embezzler"])
def test_N_neutrality_obfuscation(word: str) -> None:
    assert not lint_neutrality(f"Department {word} record", "Summary text", ["benign"]).passed


@given(st.dictionaries(st.sampled_from(["entity_name", "suggested_authority", "jurisdiction", "fiscal_year",
                                        "methodology_code", "rule_triggered"]),
                       st.text(max_size=400), max_size=6),
       st.floats(allow_nan=True, allow_infinity=True))
def test_R1_rti_word_limit_and_human_filing(fields: dict, exposure: float) -> None:
    """Checked by Hypothesis (not proved): <=500 words, footer kept, state drafts never use the central portal."""
    out = generate_rti_draft({**fields, "monetary_exposure_inr": exposure})
    assert out["word_count"] == len(out["body_text"].split()) <= 500
    assert "never auto-filed" in out["body_text"] and out["human_filing_required"] is True
    if out["jurisdiction_level"] == "state":
        assert out["rti_portal_url"] != "https://rtionline.gov.in"
        assert "Online Filing Portal: https://rtionline.gov.in" not in out["body_text"]


@pytest.mark.xfail(strict=True, reason="R2: unprefixed state jurisdiction for a state missing from _STATE_ALIASES routes to the central portal")
def test_R2_state_authority_never_central() -> None:
    r = resolve_rti_jurisdiction({"jurisdiction": "Uttarakhand",
                                  "suggested_authority": "Public Works Department, Government of Uttarakhand"})
    assert r["jurisdiction_level"] == "state"


@pytest.mark.xfail(strict=True, reason="M3: lakh figure rounds to 100.00 lakh instead of switching to crore")
def test_M3_format_inr_unit_consistency() -> None:
    assert _format_inr(9_999_999.99) != "INR 100.00 lakh"


@pytest.mark.xfail(strict=True, reason="J2: '$' anchors accept a trailing newline in task ids and SHA-256 digests")
def test_J2_manifest_regex_anchors() -> None:
    assert not TASK_ID_RE.match("task-1\n") and not SHA256_RE.match("a" * 64 + "\n")


@given(st.text(max_size=80))
def test_I1_sanitize_handle_valid_and_idempotent(raw: str) -> None:
    """Checked by Hypothesis (not proved)."""
    out = sanitize_handle(raw)
    if out is not None:
        assert HANDLE_RE.fullmatch(out) and out not in RESERVED_HANDLES
        assert sanitize_handle(out) == out
