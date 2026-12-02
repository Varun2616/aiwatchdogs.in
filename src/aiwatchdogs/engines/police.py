"""P1: Police budget-head variance from official budget documents (PDF pages).

Built for community projects that audit police department finances. Official
Indian budget books print police heads (Major Head 2055 "Police", 4055 "Capital
Outlay on Police") as tables of Actuals, Budget Estimates (BE) and Revised
Estimates (RE). Most are only published as PDFs, so a task tells this engine
exactly where to look:

``context.budget_lines`` — one entry per budget head::

    {
      "key": "delhi-police-total",
      "entity": "Delhi Police",
      "label": "Demand No. 51 line 5 'Delhi Police' (revenue + capital)",
      "unit": "crore" | "lakh" | "thousand",
      "parts": [                                   # one part per printed line
        {"page": 1, "pattern": "^\\s*5\\.\\s*Delhi Police\\b",
         "values": {"actual": 2, "be": 5, "re": 8, "be_next": 11}}
      ],
      "years": {"actual": "FY2023-24", "be": "FY2024-25", "re": "FY2024-25", "be_next": "FY2025-26"},
      "references": {                              # optional figures from another official document
        "be_of_actual_year": {"value": 11662.03, "source_url": "...", "sha256": "...", "page": 1}
      }
    }

``context.comparisons`` — which pairs to compare, with a threshold::

    [{"a": "re", "b": "be", "label": "Revised vs budget estimate (same year)", "threshold_pct": 10}]

``context.flag_re_equals_be`` — also report heads whose RE repeats the BE exactly.

Numbers are read from the matched line as whitespace-separated tokens; ``...``, ``..``,
``–`` and ``-`` mean nil. Indian digit grouping (``1670,92.50``) is handled by
dropping commas. Every reading is cited with page and the exact printed line,
so a second agent can reproduce it from the same checksummed PDF.

Some books print a table row one cell per line (the label on one line, each figure
on a line of its own). A part can then set ``lines_before`` / ``lines_after``
(0 to 12) and the matched line is read together with that many neighbouring lines,
joined in the order they appear on the page.
"""

from __future__ import annotations

import math
import re
from typing import Any

from aiwatchdogs.core.models import AuditLeadCandidate
from aiwatchdogs.core.safety import validate_safe_http_url

UNIT_MULTIPLIER = {"crore": 1e7, "lakh": 1e5, "thousand": 1e3, "rupee": 1.0}
_NUM_TOKEN = re.compile(r"^[-\u2212]?\d[\d,]*(?:\.\d+)?$")
_NIL_TOKENS = {"..", "...", "–", "-", "—", "…"}
_UNSAFE_REGEX_RE = re.compile(
    r"(\([^)]*(?:[+*?]|\{\s*\d+\s*(?:,\s*\d*\s*)?\})[^)]*\)(?:[+*]|\{\s*(?:[2-9]|\d{2,}|0?\s*,\s*(?:[2-9]|\d{2,}|))\s*\})"
    r"|\([^)]*\|[^)]*\)(?:[+*]|\{\s*(?:[2-9]|\d{2,}|0?\s*,\s*(?:[2-9]|\d{2,}|))\s*\})"
    r"|(?:\.[+*]|\[\^[^\]]*\][+*]).*(?:\.[+*]|\[\^[^\]]*\][+*])"
    r"|\\[1-9]|\(\?P=[^)]+\))"
)
_BRACE_QUANT_RE = re.compile(r"\{(\d*)(?:,(\d*))?\}")
_MAX_PATTERN_LEN = 200
_MAX_WINDOW_LINES = 12
_ACB_RE = re.compile(r"\banti[\s-]+corruption\s+bureau\b", re.IGNORECASE)
_NEUTRAL_REPLACE_RE = re.compile(
    r"(?<![a-z])(?:scam(?:s|med|mer|mers)?|corrupt(?:ed|ing|ly|ion)?|brib(?:e|es|ed|ing|ery)|"
    r"fraud(?:s|ulent|ulently|ster|sters)?|kickback(?:s)?|guilty|stolen|rigged|"
    r"crook(?:s|ed)?|loot(?:s|ed|ing|er|ers)?|embezzl(?:e|es|ed|ing|ement))(?![a-z])",
    re.IGNORECASE,
)


def _parse_regex_quantifier(pattern: str, pos: int) -> tuple[int, bool, bool, bool, bool]:
    """Parse a regex quantifier starting at ``pos``.

    Returns ``(next_pos, is_quantifier, can_repeat_gt1, is_unbounded_or_large, is_optional)``.
    """
    n = len(pattern)
    if pos >= n:
        return pos, False, False, False, False
    ch = pattern[pos]
    if ch in {"*", "+"}:
        nxt = pos + 1
        if nxt < n and pattern[nxt] in {"?", "+"}:
            nxt += 1
        return nxt, True, True, True, ch == "*"
    if ch == "?":
        nxt = pos + 1
        if nxt < n and pattern[nxt] in {"?", "+"}:
            nxt += 1
        return nxt, True, False, False, True
    if ch == "{":
        m = _BRACE_QUANT_RE.match(pattern, pos)
        if m is not None and (m.group(1) or m.group(2)):
            low = int(m.group(1)) if m.group(1) else 0
            has_comma = "," in m.group(0)
            high_str = m.group(2)
            nxt = m.end()
            if nxt < n and pattern[nxt] in {"?", "+"}:
                nxt += 1
            if has_comma:
                if not high_str:
                    return nxt, True, True, True, low == 0
                high = int(high_str)
                return nxt, True, high >= 2, high > 10, (low == 0 or low < high)
            return nxt, True, low >= 2, low > 10, False
    return pos, False, False, False, False


_ASCII_ALL_MASK = (1 << 128) - 1
_NON_ASCII_DIGIT = 1 << 128
_NON_ASCII_WORD_NON_DIGIT = 1 << 129
_NON_ASCII_SPACE = 1 << 130
_NON_ASCII_OTHER = 1 << 131
_NON_ASCII_ALL = _NON_ASCII_DIGIT | _NON_ASCII_WORD_NON_DIGIT | _NON_ASCII_SPACE | _NON_ASCII_OTHER
_ALL_CHARS_MASK = _ASCII_ALL_MASK | _NON_ASCII_ALL


def _char_mask(ch: str) -> int:
    o = ord(ch)
    if o < 128:
        return 1 << o
    if ch.isspace():
        return _NON_ASCII_SPACE
    if ch.isdigit():
        return _NON_ASCII_DIGIT
    if ch.isalnum() or ch == "_":
        return _NON_ASCII_WORD_NON_DIGIT
    return _NON_ASCII_OTHER


def _mask_from_chars(chars: str) -> int:
    m = 0
    for ch in chars:
        m |= _char_mask(ch)
    return m


_DIGITS_MASK = _mask_from_chars("0123456789") | _NON_ASCII_DIGIT
_WORD_MASK = (
    _mask_from_chars("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
    | _NON_ASCII_DIGIT
    | _NON_ASCII_WORD_NON_DIGIT
)
_SPACE_MASK = _mask_from_chars(" \t\n\r\f\v") | _NON_ASCII_SPACE
_NON_DIGITS_MASK = _ALL_CHARS_MASK & ~_DIGITS_MASK
_NON_WORD_MASK = _ALL_CHARS_MASK & ~_WORD_MASK
_NON_SPACE_MASK = _ALL_CHARS_MASK & ~_SPACE_MASK
_DOT_MASK = _ALL_CHARS_MASK & ~(1 << ord("\n"))
_ESCAPE_MASKS: dict[str, int] = {
    "d": _DIGITS_MASK,
    "D": _NON_DIGITS_MASK,
    "w": _WORD_MASK,
    "W": _NON_WORD_MASK,
    "s": _SPACE_MASK,
    "S": _NON_SPACE_MASK,
    "n": 1 << ord("\n"),
    "r": 1 << ord("\r"),
    "t": 1 << ord("\t"),
    "f": 1 << ord("\f"),
    "v": 1 << ord("\v"),
}


def _parse_charclass_mask(body: str, negated: bool) -> tuple[int, bool]:
    """Compute a character-equivalence bitmask and broad-wildcard flag for a regex bracket class."""
    mask = 0
    n = len(body)
    idx = 0
    prev_single_ord: int | None = None

    def _read_cc_token(pos: int) -> tuple[int, int, int | None]:
        """Return (next_pos, mask_bits, single_char_ord_or_None)."""
        if body[pos] == "\\" and pos + 1 < n:
            nxt = body[pos + 1]
            if nxt in {"d", "D", "w", "W", "s", "S"}:
                return pos + 2, _ESCAPE_MASKS[nxt], None
            if nxt in _ESCAPE_MASKS:
                esc_char = {"n": "\n", "r": "\r", "t": "\t", "f": "\f", "v": "\v"}[nxt]
                return pos + 2, _ESCAPE_MASKS[nxt], ord(esc_char)
            return pos + 2, _char_mask(nxt), ord(nxt)
        return pos + 1, _char_mask(body[pos]), ord(body[pos])

    while idx < n:
        if body[idx] == "-" and prev_single_ord is not None and idx + 1 < n:
            end_pos, end_bits, end_ord = _read_cc_token(idx + 1)
            if end_ord is not None and prev_single_ord <= end_ord:
                lo = prev_single_ord
                hi = min(end_ord, 127)
                if lo <= hi:
                    mask |= ((1 << (hi - lo + 1)) - 1) << lo
                if end_ord >= 128:
                    mask |= _NON_ASCII_ALL
            else:
                mask |= (1 << ord("-")) | end_bits
            prev_single_ord = None
            idx = end_pos
            continue
        nxt_pos, bits, single_ord = _read_cc_token(idx)
        mask |= bits
        prev_single_ord = single_ord
        idx = nxt_pos

    if negated:
        mask = _ALL_CHARS_MASK & ~mask
    is_broad = negated or (mask & _ASCII_ALL_MASK).bit_count() >= 64
    return mask, is_broad


def _atoms_may_overlap(
    a: tuple[str, int, bool, bool] | None,
    b: tuple[str, int, bool, bool] | None,
    chain_len: int = 1,
) -> bool:
    """Reject adjacent unbounded/large-quantified atoms with dangerous overlap.

    Tuple format: ``(sig, char_mask, is_broad, is_charclass_or_group)``.
    Allows benign ``\\s+\\D+`` pairs while rejecting identical repeats (``\\w+\\w+``),
    broad wildcard chains (``[\\s\\S]+[\\w\\W]+``, ``(.)+(.)+``), overlapping bracket
    character classes or groups (``[a-z]+[a-f]+``, ``[a-z]+\\w+``, ``(a)+(a)+``),
    overlapping word/digit escapes (``\\w+\\d+``), and chains of >=3 overlapping atoms.
    """
    if a is None or b is None:
        return False
    a_sig, a_mask, a_broad, a_cc = a
    b_sig, b_mask, b_broad, b_cc = b
    if not a_sig or not b_sig:
        return False
    if a_sig == b_sig:
        return True
    if (a_mask & b_mask) == 0:
        return False
    if a_broad and b_broad:
        return True
    if a_cc or b_cc:
        return True
    if a_sig in {"esc:w", "esc:d"} and b_sig in {"esc:w", "esc:d"}:
        return True
    if chain_len >= 2:
        return True
    return False


def _is_unsafe_regex(pattern: str) -> bool:
    """Reject ReDoS-prone regexes: nested quantifiers (including ``{m,n}``),
    alternation inside repeating groups, optional/variable-width repetition bombs,
    backreferences, chained broad wildcards (including parenthesized wildcards and
    universal character classes like ``[\\s\\S]``), and overlapping adjacent quantifiers.
    """
    if not isinstance(pattern, str) or len(pattern) > _MAX_PATTERN_LEN:
        return True
    if _UNSAFE_REGEX_RE.search(pattern):
        return True

    n = len(pattern)
    i = 0
    in_charclass = False
    charclass_start = -1
    charclass_negated = False
    # Group frame:
    # [has_inner_q, has_inner_alt, has_broad_atom, union_mask, saved_prev_quant, saved_chain_len]
    group_stack: list[list[Any]] = []
    last_atom: tuple[str, int, bool, bool] | None = None
    prev_quant_atom: tuple[str, int, bool, bool] | None = None
    overlap_chain_len = 0
    broad_wildcard_count = 0
    optional_quant_count = 0

    def _record_atom_in_group(atom: tuple[str, int, bool, bool]) -> None:
        if group_stack:
            group_stack[-1][2] = bool(group_stack[-1][2] or atom[2])
            group_stack[-1][3] |= atom[1]

    def _finish_unquantified_atom() -> None:
        nonlocal prev_quant_atom, overlap_chain_len
        if last_atom is not None:
            prev_quant_atom = None
            overlap_chain_len = 0

    while i < n:
        ch = pattern[i]
        if in_charclass:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "^" and i == charclass_start + 1:
                charclass_negated = True
                i += 1
                continue
            if ch == "]" and i > charclass_start + (2 if charclass_negated else 1):
                in_charclass = False
                cc_start = charclass_start + (2 if charclass_negated else 1)
                cc_body = pattern[cc_start:i]
                cc_mask, cc_broad = _parse_charclass_mask(cc_body, charclass_negated)
                cc_sig = "broad" if cc_broad else ("cc:" + cc_body)
                last_atom = (cc_sig, cc_mask, cc_broad, True)
                _record_atom_in_group(last_atom)
                i += 1
                continue
            i += 1
            continue

        if ch == "\\":
            _finish_unquantified_atom()
            if i + 1 < n:
                nxt = pattern[i + 1]
                if "1" <= nxt <= "9":
                    return True
                if nxt == "g" and i + 2 < n and pattern[i + 2] == "<":
                    return True
                if nxt in {"b", "B", "A", "Z"}:
                    last_atom = None
                    prev_quant_atom = None
                    overlap_chain_len = 0
                elif nxt in {"D", "S", "W"}:
                    last_atom = (f"esc:{nxt}", _ESCAPE_MASKS[nxt], True, False)
                    _record_atom_in_group(last_atom)
                elif nxt in {"d", "s", "w"}:
                    last_atom = (f"esc:{nxt}", _ESCAPE_MASKS[nxt], False, False)
                    _record_atom_in_group(last_atom)
                else:
                    esc_mask = _ESCAPE_MASKS.get(nxt, _char_mask(nxt))
                    last_atom = (f"lit:{nxt}", esc_mask, False, False)
                    _record_atom_in_group(last_atom)
                i += 2
                continue
            last_atom = None
            prev_quant_atom = None
            overlap_chain_len = 0
            i += 1
            continue

        if ch == "[":
            _finish_unquantified_atom()
            in_charclass = True
            charclass_start = i
            charclass_negated = False
            last_atom = None
            i += 1
            continue

        if ch == "(":
            _finish_unquantified_atom()
            if pattern.startswith("(?P=", i):
                return True
            if pattern.startswith("(?#", i):
                end_c = pattern.find(")", i + 3)
                if end_c == -1:
                    return True
                i = end_c + 1
                continue
            # Save the outer prev_quant_atom across the group boundary so chained groups
            # like (.)+(.)+ or (a)+(a)+ are compared against the preceding quantified atom.
            group_stack.append([False, False, False, 0, prev_quant_atom, overlap_chain_len])
            last_atom = None
            prev_quant_atom = None
            overlap_chain_len = 0
            if i + 1 < n and pattern[i + 1] == "?":
                if pattern.startswith("(?P<", i):
                    end_name = pattern.find(">", i + 4)
                    i = (end_name + 1) if end_name != -1 else (i + 2)
                elif pattern.startswith(("(?<=", "(?<!"), i):
                    i += 4
                elif pattern.startswith(("(?:", "(?=", "(?!", "(?>"), i):
                    i += 3
                else:
                    j = i + 2
                    while j < n and pattern[j] in "aiLmsux-":
                        j += 1
                    if j < n and pattern[j] == ":":
                        j += 1
                    i = j
            else:
                i += 1
            continue

        if ch == ")":
            if group_stack:
                has_q, has_alt, has_broad, grp_mask, outer_prev, outer_chain = group_stack.pop()
            else:
                has_q, has_alt, has_broad, grp_mask, outer_prev, outer_chain = False, False, False, 0, None, 0
            nxt, is_q, can_repeat, is_large, is_opt = _parse_regex_quantifier(pattern, i + 1)
            if is_q and can_repeat and (has_q or has_alt):
                return True
            if is_opt:
                optional_quant_count += 1
                if optional_quant_count >= 10:
                    return True
            grp_atom: tuple[str, int, bool, bool] = (
                "broad" if has_broad else f"grp:{grp_mask}",
                grp_mask if grp_mask else _ALL_CHARS_MASK,
                has_broad,
                True,
            )
            if group_stack:
                if has_q or is_q:
                    group_stack[-1][0] = True
                if has_alt:
                    group_stack[-1][1] = True
                if has_broad:
                    group_stack[-1][2] = True
                group_stack[-1][3] |= grp_atom[1]
            if is_q and is_large:
                if has_broad:
                    broad_wildcard_count += 1
                    if broad_wildcard_count >= 2:
                        return True
                if _atoms_may_overlap(outer_prev, grp_atom, outer_chain):
                    return True
                if outer_prev is not None and (outer_prev[1] & grp_atom[1]) != 0:
                    overlap_chain_len = outer_chain + 1
                else:
                    overlap_chain_len = 1
                prev_quant_atom = grp_atom
            else:
                prev_quant_atom = None
                overlap_chain_len = 0
            last_atom = None
            i = nxt
            continue

        if ch == "|":
            if group_stack:
                group_stack[-1][1] = True
            last_atom = None
            prev_quant_atom = None
            overlap_chain_len = 0
            i += 1
            continue

        if ch == ".":
            _finish_unquantified_atom()
            last_atom = ("broad", _DOT_MASK, True, False)
            _record_atom_in_group(last_atom)
            i += 1
            continue

        nxt, is_q, _can_repeat, is_large, is_opt = _parse_regex_quantifier(pattern, i)
        if is_q:
            if group_stack:
                group_stack[-1][0] = True
            if is_opt:
                optional_quant_count += 1
                if optional_quant_count >= 10:
                    return True
            if is_large:
                if _atoms_may_overlap(prev_quant_atom, last_atom, overlap_chain_len):
                    return True
                if last_atom is not None and last_atom[2]:
                    broad_wildcard_count += 1
                    if broad_wildcard_count >= 2:
                        return True
                if prev_quant_atom is not None and last_atom is not None and (prev_quant_atom[1] & last_atom[1]) != 0:
                    overlap_chain_len += 1
                else:
                    overlap_chain_len = 1 if last_atom is not None else 0
                prev_quant_atom = last_atom
            else:
                prev_quant_atom = None
                overlap_chain_len = 0
            last_atom = None
            i = nxt
            continue

        _finish_unquantified_atom()
        if ch in {"^", "$"}:
            last_atom = None
            prev_quant_atom = None
            overlap_chain_len = 0
        else:
            last_atom = (f"lit:{ch}", _char_mask(ch), False, False)
            _record_atom_in_group(last_atom)
        i += 1

    return False


def _neutralize_text(text: str) -> str:
    cleaned = _ACB_RE.sub("Vigilance / ACB", text or "")
    return _NEUTRAL_REPLACE_RE.sub("compliance-review", cleaned)


def _parse_number(token: str) -> float | None:
    if token in _NIL_TOKENS:
        return 0.0
    if _NUM_TOKEN.match(token):
        try:
            val = float(token.replace("\u2212", "-").replace(",", ""))
        except ValueError:
            return None
        return val if math.isfinite(val) else None
    return None


def _numbers_on_line(line: str) -> list[float]:
    out: list[float] = []
    for tok in line.split():
        val = _parse_number(tok.strip())
        if val is not None:
            out.append(val)
    return out


def _window(raw: Any) -> int:
    """A part's ``lines_before`` / ``lines_after``: a whole number of lines, 0 when absent or invalid."""
    if isinstance(raw, bool) or not isinstance(raw, int):
        return 0
    return max(0, min(raw, _MAX_WINDOW_LINES))


def _find_line(pages: dict[int, str], page: int, pattern: str, before: int = 0, after: int = 0) -> str | None:
    text = pages.get(page)
    if text is None or not isinstance(pattern, str) or not pattern.strip():
        return None
    if _is_unsafe_regex(pattern):
        return None
    try:
        rx = re.compile(pattern)
    except re.error:
        return None
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if rx.search(line):
            if before or after:
                window = lines[max(0, i - before) : i + after + 1]
                return " ".join(part.strip() for part in window if part.strip())
            return line.strip()
    return None


_BENIGN = {
    "re_be": [
        "Mid-year revisions commonly reflect pay commission arrears, dearness allowance revisions or new posts sanctioned during the year.",
        "Capital works are often re-phased across years because of land, approvals or tendering timelines.",
        "Supplementary grants and re-appropriations approved by the legislature can move the revised estimate.",
    ],
    "growth": [
        "Year-on-year growth can follow pay revisions, recruitment drives or newly sanctioned units.",
        "One-time capital projects (buildings, communication systems, vehicles) can raise a single year's budget.",
    ],
    "actual": [
        "Actual spending can differ from the budget because of savings on vacant posts, delayed procurement or late release of funds.",
        "Accounts are finalised after the year closes and may include book adjustments that are not visible in estimates.",
    ],
    "re_equals_be": [
        "An unchanged revised estimate can mean spending tracked the budget closely and no revision was needed.",
        "Some budget books carry the BE forward as the RE for heads that are revised only at a higher level.",
    ],
}


_FIGURE_NAMES = {"actual": "Actuals", "be": "BE", "re": "RE", "be_next": "BE", "be_of_actual_year": "BE"}


def _figure_label(name: str, years: dict[str, Any]) -> str:
    """How a figure is named in a lead: 'BE FY2026-27', 'Actuals FY2024-25'."""
    base = _FIGURE_NAMES.get(name, name.upper().replace("_", " "))
    # The budget estimate cited for the accounts year belongs to that same year.
    year = years.get(name) or (years.get("actual") if name == "be_of_actual_year" else "")
    return f"{base} {year}".strip()


def _fmt(value: float, unit: str) -> str:
    return f"{value:,.2f} {unit}" if unit != "thousand" else f"{value:,.0f} thousand"


def _severity(pct: float) -> str:
    a = abs(pct)
    if a >= 50:
        return "high"
    if a >= 25:
        return "medium"
    return "low"


def run_p1_police_budget_heads(
    records: list[dict[str, Any]],
    context: dict[str, Any] | None = None,
) -> tuple[list[AuditLeadCandidate], int, float, str, dict[str, Any]]:
    ctx = context or {}
    raw_lines = ctx.get("budget_lines") or []
    lines = [spec for spec in raw_lines if isinstance(spec, dict)] if isinstance(raw_lines, list) else []
    raw_comps = ctx.get("comparisons") or [
        {"a": "re", "b": "be", "label": "Revised estimate vs budget estimate (same year)", "threshold_pct": 10.0}
    ]
    comparisons = [c for c in raw_comps if isinstance(c, dict)] if isinstance(raw_comps, list) else []
    flag_equal = bool(ctx.get("flag_re_equals_be", False))
    raw_src = str(ctx.get("retrieval_url") or ctx.get("source_url") or "").strip()
    try:
        source_url = validate_safe_http_url(raw_src, require_https=True, allow_private=False) if raw_src else ""
    except ValueError:
        source_url = ""
    sha = str(ctx.get("expected_sha256") or "")
    jurisdiction = str(ctx.get("jurisdiction") or "India")
    authority = _neutralize_text(str(ctx.get("suggested_authority") or ctx.get("official_publisher") or "Finance Department"))

    pages: dict[int, str] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        raw_page = rec.get("page")
        if isinstance(raw_page, bool):
            continue
        try:
            pages[int(raw_page)] = str(rec.get("raw_text") or "")
        except (TypeError, ValueError):
            continue

    leads: list[AuditLeadCandidate] = []
    cleared = 0
    unevaluable = 0
    audited_inr = 0.0
    readings: list[dict[str, Any]] = []

    for spec in lines:
        key = str(spec.get("key", "line"))
        entity = _neutralize_text(str(spec.get("entity", key)))
        label = _neutralize_text(str(spec.get("label", key)))
        unit = str(spec.get("unit", "crore"))
        mult = UNIT_MULTIPLIER.get(unit)
        years = spec.get("years") if isinstance(spec.get("years"), dict) else {}
        raw_parts = spec.get("parts") if isinstance(spec.get("parts"), list) and spec.get("parts") else [spec]
        parts = [p for p in raw_parts if isinstance(p, dict)]
        if mult is None or not parts:
            unevaluable += 1
            continue

        values: dict[str, float] = {}
        cites: list[dict[str, Any]] = []
        ok = True
        for part in parts:
            raw_p = part.get("page", 0)
            if isinstance(raw_p, bool):
                ok = False
                break
            try:
                page = int(raw_p)
            except (TypeError, ValueError):
                ok = False
                break
            line = _find_line(
                pages,
                page,
                str(part.get("pattern", "")),
                _window(part.get("lines_before")),
                _window(part.get("lines_after")),
            )
            if line is None:
                ok = False
                break
            nums = _numbers_on_line(line)
            val_map = part.get("values")
            if not isinstance(val_map, dict):
                ok = False
                break
            for name, idx in val_map.items():
                if isinstance(idx, bool) or not isinstance(idx, int) or idx < 0 or idx >= len(nums):
                    ok = False
                    break
                values[str(name)] = nums[idx]
            if not ok:
                break
            cites.append({"source_url": source_url, "page": page, "printed_line": line, "sha256": sha})
        if not ok:
            unevaluable += 1
            readings.append({"key": key, "status": "unevaluable", "reason": "printed line not found as specified"})
            continue

        refs = spec.get("references") if isinstance(spec.get("references"), dict) else {}
        for name, ref in refs.items():
            if not isinstance(ref, dict):
                continue
            ref_val = ref.get("value")
            if isinstance(ref_val, bool) or not isinstance(ref_val, (int, float)):
                continue
            fval = float(ref_val)
            if not math.isfinite(fval) or fval < 0:
                continue
            raw_ref_url = str(ref.get("source_url", "") or "").strip()
            try:
                safe_ref_url = (
                    validate_safe_http_url(raw_ref_url, require_https=True, allow_private=False)
                    if raw_ref_url
                    else ""
                )
            except ValueError:
                safe_ref_url = ""
            values[str(name)] = fval
            cites.append(
                {
                    "source_url": safe_ref_url,
                    "page": ref.get("page"),
                    "printed_line": str(ref.get("printed_line", "")),
                    "sha256": str(ref.get("sha256", "")),
                    "role": f"reference:{name}",
                    "verification_basis": "static_context_reference",
                }
            )

        audited_inr = max(audited_inr, max((v for v in values.values()), default=0.0) * mult)
        readings.append({"key": key, "status": "read", "values": values, "unit": unit})

        for comp in comparisons:
            a_name, b_name = str(comp.get("a")), str(comp.get("b"))
            if a_name not in values or b_name not in values:
                continue
            a_val, b_val = values[a_name], values[b_name]
            if b_val <= 0:
                unevaluable += 1
                continue
            pct = (a_val - b_val) / b_val * 100.0
            raw_thr = comp.get("threshold_pct", 10.0)
            try:
                threshold = float(raw_thr) if not isinstance(raw_thr, bool) else 10.0
            except (TypeError, ValueError):
                threshold = 10.0
            if not math.isfinite(threshold) or threshold < 0:
                threshold = 10.0
            kind = str(comp.get("kind", "re_be"))
            if abs(pct) <= threshold:
                cleared += 1
                continue
            comp_label = _neutralize_text(str(comp.get("label", f"{a_name} vs {b_name}")))
            a_year = years.get(a_name, "")
            b_year = years.get(b_name, "")
            direction = "above" if pct > 0 else "below"
            leads.append(
                AuditLeadCandidate(
                    title=f"{entity}: {comp_label} is {abs(pct):.1f}% {direction} ({label})",
                    summary=(
                        f"The official budget document prints {_fmt(a_val, unit)} for {_figure_label(a_name, years)} "
                        f"against {_fmt(b_val, unit)} for {_figure_label(b_name, years)} on {label}, a difference of "
                        f"{pct:+.1f}% (threshold >{threshold:.0f}%). This is a statistical divergence in published "
                        "figures for public review, not a finding of wrongdoing."
                    ),
                    methodology_code="P1",
                    entity_name=entity,
                    jurisdiction=jurisdiction,
                    fiscal_year=str(a_year or b_year or ctx.get("fiscal_year") or "Unspecified"),
                    monetary_exposure_inr=abs(a_val - b_val) * mult,
                    severity=_severity(pct),  # type: ignore[arg-type]
                    anomaly_metrics={
                        "line_key": key,
                        "compare": f"{a_name}_vs_{b_name}",
                        a_name: a_val,
                        b_name: b_val,
                        "unit": unit,
                        "pct_difference": round(pct, 2),
                        "threshold_pct": threshold,
                    },
                    rule_triggered=f"P1-{a_name.upper()}-VS-{b_name.upper()}>{threshold:.0f}%",
                    citations=cites,
                    benign_explanations=_BENIGN.get(kind, _BENIGN["re_be"]),
                    suggested_authority=authority,
                    source_locator=", ".join(f"p.{c['page']}" for c in cites if c.get("page")),
                    amount_type="budget_and_treasury_expenditure",
                )
            )

        if flag_equal and values.get("re") is not None and values.get("be") is not None:
            if values["be"] > 0 and values["re"] == values["be"]:
                # Not nested in the f-string below: reusing its quote character needs Python 3.12+.
                re_years = f" for {years.get('re')}" if years.get("re") else ""
                leads.append(
                    AuditLeadCandidate(
                        title=f"{entity}: revised estimate repeats the budget estimate exactly ({label})",
                        summary=(
                            f"The official budget document prints the same figure, {_fmt(values['be'], unit)}, as both "
                            f"BE and RE{re_years} on {label}. Worth checking "
                            "whether the head was actually reviewed mid-year. Statistical observation for public review."
                        ),
                        methodology_code="P1",
                        entity_name=entity,
                        jurisdiction=jurisdiction,
                        fiscal_year=str(years.get("re") or ctx.get("fiscal_year") or "Unspecified"),
                        monetary_exposure_inr=0.0,
                        severity="low",
                        anomaly_metrics={"line_key": key, "be": values["be"], "re": values["re"], "unit": unit},
                        rule_triggered="P1-RE-EQUALS-BE",
                        citations=cites,
                        benign_explanations=_BENIGN["re_equals_be"],
                        suggested_authority=authority,
                        source_locator=", ".join(f"p.{c['page']}" for c in cites if c.get("page")),
                        amount_type="budget_and_treasury_expenditure",
                    )
                )

    leads.sort(key=lambda lead: (-float(lead.monetary_exposure_inr), lead.title))
    total_detected = len(leads)
    max_leads = int(ctx.get("max_leads", 0))
    if max_leads > 0:
        leads = leads[:max_leads]
    read_count = sum(1 for r in readings if r["status"] == "read")
    summary = (
        f"P1 read {read_count} of {len(lines)} police budget heads; {total_detected} signals, "
        f"{cleared} comparisons within threshold, {unevaluable} unevaluable."
    )
    meta = {
        "omitted_leads": total_detected - len(leads),
        "unevaluable_count": unevaluable,
        "amount_type": "budget_and_treasury_expenditure",
        "readings": readings,
    }
    if total_detected > len(leads):
        summary += f" The configured limit omitted {total_detected - len(leads)} signals."
    return leads, cleared, audited_inr, summary, meta
