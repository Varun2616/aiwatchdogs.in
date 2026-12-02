"""Audit projects (community-listed and team-curated).

Anyone who needs compute to audit or scrutinise public spending or government
records can list a project by adding one JSON file under ``projects/`` and
opening a pull request (see ``projects/README.md`` and ``/enlist.txt``). On
every deploy the hub syncs those files into the ``missions`` table (projects are
stored as missions internally so the existing agent protocol keeps working).

This module owns the file format, validation (used by CI and by
``aiwatchdogs project validate``) and the database sync.

A project may be renamed: list its earlier slugs under ``formerly`` and the sync moves the
existing record (tasks, findings, history) to the new slug instead of starting a new one.
"""

from __future__ import annotations

import functools
import hashlib
import inspect
import json
import logging
import math
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from aiwatchdogs.core.safety import contains_pii, scan_forbidden_terms, validate_safe_http_url
from aiwatchdogs.core.usage import DEFAULT_WORK_TYPE, MAX_TOKENS, PEER_ESTIMATE_BASIS, WORK_TYPES

logger = logging.getLogger(__name__)

PROJECT_ID_PREFIX = "project-"
SLUG_RE = re.compile(r"\A[a-z0-9]+(?:-[a-z0-9]+)*\Z")
PROJECT_CODE_RE = re.compile(r"\AP[1-9][0-9]*\Z")
TASK_ID_RE = re.compile(r"\A[a-z0-9]+(?:-[a-z0-9]+)*\Z")
CANONICAL_PROJECT_CODES: dict[str, str] = {
    "police-finances": "P1",
    "gov-in-public-information": "P2",
    "union-budget-unspent-funds": "P3",
    "one-road-two-bills": "P4",
    "one-teacher-five-grades": "P5",
    "parliaments-to-do-list": "P6",
    "only-one-bid": "P7",
    "sovereign-lies": "P8",
    "auditing-government-exams": "P9",
    "innocent-but-locked-up": "P10",
    "flagged-and-forgotten": "P11",
    "no-doctor-on-duty": "P12",
    "empty-benches": "P13",
    "right-to-wait": "P14",
    "written-off-never-recovered": "P15",
    "cess-without-benefit": "P16",
    "off-the-tracks": "P17",
    "fined-on-paper": "P18",
    "deadly-highways": "P19",
    "smart-on-paper": "P20",
    "empty-lecture-halls": "P21",
    "subsidies-ranked": "P22",
    "sewer-deaths-vs-manual-scavenging-count": "P23",
    "road-black-spots-rectification-audit": "P24",
    "karnataka-public-health-procurement-cag": "P25",
    "east-singhbhum-public-spending": "P26",
    "chennai-metro-phase-2-porur-connectivity": "P27",
    "just-released": "P28",
    "ap-liquor-procurement": "P29",
}
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
PINNED_GITHUB_RAW_PATH_RE = re.compile(r"\A/[^/]+/[^/]+/[0-9a-f]{40}/.+\Z")
ENLISTED_PR_URL_RE = re.compile(r"\Ahttps://github\.com/aiwatchdogsindia/aiwatchdogs\.in/pull/[1-9][0-9]*\Z")
_COMMIT_SHA40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_HTML_ENTITY_IN_URL_RE = re.compile(r"&(?:#\d+|#x[0-9a-fA-F]+|amp|apos|quot|lt|gt|nbsp|ndash|mdash);")

# Reserved legacy seed mission slugs that community projects cannot collide with.
RESERVED_MISSION_SLUGS = frozenset(
    {
        "single-bidder-procurement-scrutiny",
        "split-order-threshold-audit",
        "vendor-concentration-hhi-watch",
        "price-escalation-estimate-gap",
        "fiscal-pacing-march-rush-audit",
        "cag-pending-atn-accountability",
        "scheme-delivery-utilization-gap",
        "electoral-bond-csr-proximity",
    }
)

# Loader-control keys that community project payload.context MUST NOT set.
FORBIDDEN_CONTEXT_KEYS = frozenset(
    {
        "allow_local_files",
        "use_cache",
        "secondary_path",
        "secondary_dataset_url",
        "secondary_sha256",
        "max_download_bytes",
        "max_decompressed_bytes",
        "max_compression_ratio",
        "max_zip_members",
        "max_parse_rows",
        "max_pdf_pages",
        "max_pdf_chars",
        "_archive_member",
        "_extract_html_text",
    }
)
# Heuristic guard against catastrophic-backtracking regex patterns in P1 context.
_UNSAFE_REGEX_RE = re.compile(
    r"(\([^)]*(?:[+*?]|\{\s*\d+\s*(?:,\s*\d*\s*)?\})[^)]*\)(?:[+*]|\{\s*(?:[2-9]|\d{2,}|0?\s*,\s*(?:[2-9]|\d{2,}|))\s*\})"
    r"|\([^)]*\|[^)]*\)(?:[+*]|\{\s*(?:[2-9]|\d{2,}|0?\s*,\s*(?:[2-9]|\d{2,}|))\s*\})"
    r"|(?:\.[+*]|\[?\^[^\]]*\][+*]).*(?:\.[+*]|\[?\^[^\]]*\][+*])"
    r"|\\[1-9]|\(\?P=[^)]+\))"
)
_BRACE_QUANT_RE = re.compile(r"\{(\d*)(?:,(\d*))?\}")

_ASCII_ALL_MASK = (1 << 128) - 1


def _build_ascii_mask(chars: str) -> int:
    m = 0
    for c in chars:
        o = ord(c)
        if o < 128:
            m |= 1 << o
    return m


_ASCII_DIGIT_MASK = _build_ascii_mask("0123456789")
_ASCII_SPACE_MASK = _build_ascii_mask(" \t\n\r\f\v")
_ASCII_WORD_MASK = _build_ascii_mask(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
)
_ASCII_DOT_MASK = _ASCII_ALL_MASK & ~(1 << ord("\n"))
_SHORTHAND_MASKS: dict[str, int] = {
    "d": _ASCII_DIGIT_MASK,
    "D": _ASCII_ALL_MASK & ~_ASCII_DIGIT_MASK,
    "s": _ASCII_SPACE_MASK,
    "S": _ASCII_ALL_MASK & ~_ASCII_SPACE_MASK,
    "w": _ASCII_WORD_MASK,
    "W": _ASCII_ALL_MASK & ~_ASCII_WORD_MASK,
}
_BROAD_CHARCLASS_POPCOUNT = 64
_MAX_OPTIONAL_QUANTIFIERS = 10


def _parse_regex_quantifier(pattern: str, pos: int) -> tuple[int, bool, bool, bool, bool]:
    """Parse a regex quantifier starting at ``pos``.

    Returns ``(next_pos, is_quantifier, can_repeat_gt1, is_unbounded_or_large, is_optional_or_variable)``.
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
                return nxt, True, high >= 2, high > 10, (low < high)
            return nxt, True, low >= 2, low > 10, False
    return pos, False, False, False, False


def _eval_charclass_mask(body: str, negated: bool) -> tuple[int, bool]:
    """Compute a 128-bit ASCII bitmask and broadness flag for a regex ``[...]`` character class body."""
    mask = 0
    seen_shorthands: set[str] = set()
    n = len(body)
    j = 0
    prev_cp: int | None = None
    while j < n:
        ch = body[j]
        if ch == "\\" and j + 1 < n:
            nxt = body[j + 1]
            if nxt in _SHORTHAND_MASKS:
                mask |= _SHORTHAND_MASKS[nxt]
                seen_shorthands.add(nxt)
                prev_cp = None
            else:
                cp = ord(nxt)
                if cp < 128:
                    mask |= 1 << cp
                prev_cp = cp
            j += 2
            continue
        if ch == "-" and prev_cp is not None and j + 1 < n:
            end_ch = body[j + 1]
            if end_ch == "\\" and j + 2 < n:
                end_cp = ord(body[j + 2])
                j += 3
            else:
                end_cp = ord(end_ch)
                j += 2
            if prev_cp <= end_cp:
                lo = max(0, prev_cp)
                hi = min(127, end_cp)
                if lo <= hi:
                    mask |= ((1 << (hi - lo + 1)) - 1) << lo
            prev_cp = None
            continue
        cp = ord(ch)
        if cp < 128:
            mask |= 1 << cp
        prev_cp = cp
        j += 1
    if negated:
        mask = _ASCII_ALL_MASK & ~mask
    has_complementary_pair = (
        ("s" in seen_shorthands and "S" in seen_shorthands)
        or ("w" in seen_shorthands and "W" in seen_shorthands)
        or ("d" in seen_shorthands and "D" in seen_shorthands)
    )
    is_broad = negated or has_complementary_pair or mask.bit_count() >= _BROAD_CHARCLASS_POPCOUNT
    return mask, is_broad


def is_unsafe_regex(pattern: str) -> bool:
    """Reject ReDoS-prone regexes: nested quantifiers (incl. ``{m,n}``), alternation inside
    repeating groups, backreferences, exponential optional chains (``a?a?...``), parenthesized
    broad wildcards (``(.)+(.)+``), multiple broad wildcards, and overlapping quantified
    character-class chains (``[\\s\\S]+[\\w\\W]+[\\d\\D]+``).
    """
    if not isinstance(pattern, str):
        return True
    n = len(pattern)
    i = 0
    in_charclass = False
    charclass_start = -1
    charclass_negated = False
    # Stack frames: [has_inner_quantifier, has_inner_alternation, has_broad_atom, union_mask]
    group_stack: list[list[Any]] = []
    last_atom_broad = False
    last_atom_mask = 0
    broad_wildcard_count = 0
    optional_quant_count = 0
    # Adjacent unbounded/large quantified atom chain tracking for overlapping classes.
    adj_overlap_mask = 0
    adj_overlap_chain = 0

    def _reset_adj_chain() -> None:
        nonlocal adj_overlap_mask, adj_overlap_chain
        adj_overlap_mask = 0
        adj_overlap_chain = 0

    def _record_large_quant_atom(atom_broad: bool, atom_mask: int) -> bool:
        nonlocal broad_wildcard_count, adj_overlap_mask, adj_overlap_chain
        if atom_broad:
            broad_wildcard_count += 1
            if broad_wildcard_count >= 2:
                return True
        if atom_mask != 0:
            if adj_overlap_chain > 0 and (adj_overlap_mask & atom_mask):
                adj_overlap_chain += 1
                adj_overlap_mask |= atom_mask
                if adj_overlap_chain >= 3:
                    return True
            else:
                adj_overlap_chain = 1
                adj_overlap_mask = atom_mask
        else:
            _reset_adj_chain()
        return False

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
                body_start = charclass_start + (2 if charclass_negated else 1)
                body = pattern[body_start:i]
                mask, is_broad = _eval_charclass_mask(body, charclass_negated)
                in_charclass = False
                last_atom_broad = is_broad
                last_atom_mask = mask
                if group_stack:
                    if is_broad:
                        group_stack[-1][2] = True
                    group_stack[-1][3] |= mask
                i += 1
                # If NOT followed by a quantifier, this mandatory token breaks any adjacent overlap chain.
                _, next_is_q, _, _, _ = _parse_regex_quantifier(pattern, i)
                if not next_is_q:
                    _reset_adj_chain()
                continue
            i += 1
            continue

        if ch == "\\":
            if i + 1 < n:
                nxt = pattern[i + 1]
                if "1" <= nxt <= "9":
                    return True
                if nxt == "g" and i + 2 < n and pattern[i + 2] == "<":
                    return True
                if nxt in _SHORTHAND_MASKS:
                    mask = _SHORTHAND_MASKS[nxt]
                    is_broad = nxt in {"D", "S", "W"}
                elif nxt in {"b", "B", "A", "Z"}:
                    mask = 0
                    is_broad = False
                else:
                    cp = ord(nxt)
                    mask = (1 << cp) if cp < 128 else 0
                    is_broad = False
                last_atom_broad = is_broad
                last_atom_mask = mask
                if group_stack:
                    if is_broad:
                        group_stack[-1][2] = True
                    group_stack[-1][3] |= mask
                i += 2
                if nxt not in {"b", "B", "A", "Z"}:
                    _, next_is_q, _, _, _ = _parse_regex_quantifier(pattern, i)
                    if not next_is_q:
                        _reset_adj_chain()
                continue
            last_atom_broad = False
            last_atom_mask = 0
            _reset_adj_chain()
            i += 1
            continue

        if ch == "[":
            in_charclass = True
            charclass_start = i
            charclass_negated = False
            last_atom_broad = False
            last_atom_mask = 0
            i += 1
            continue

        if ch == "(":
            if pattern.startswith("(?P=", i):
                return True
            if pattern.startswith("(?#", i):
                end_c = pattern.find(")", i + 3)
                if end_c == -1:
                    return False
                i = end_c + 1
                continue
            group_stack.append([False, False, False, 0])
            last_atom_broad = False
            last_atom_mask = 0
            if i + 1 < n and pattern[i + 1] == "?":
                # Skip group header prefix so '?' isn't parsed as a quantifier.
                if pattern.startswith("(?P<", i):
                    end_name = pattern.find(">", i + 4)
                    i = (end_name + 1) if end_name != -1 else (i + 2)
                elif pattern.startswith(("(?<=", "(?<!"), i):
                    i += 4
                elif pattern.startswith(("(?:", "(?=", "(?!", "(?>"), i):
                    i += 3
                else:
                    # Inline flags like (?i:...) or (?im)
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
            has_q, has_alt, grp_broad, grp_mask = (
                group_stack.pop() if group_stack else (False, False, False, 0)
            )
            nxt, is_q, can_repeat, is_large, is_opt = _parse_regex_quantifier(pattern, i + 1)
            if is_q and can_repeat and (has_q or has_alt):
                return True
            if is_q and is_opt:
                optional_quant_count += 1
                if optional_quant_count >= _MAX_OPTIONAL_QUANTIFIERS:
                    return True
            if is_q and is_large:
                if _record_large_quant_atom(grp_broad, grp_mask):
                    return True
            elif not is_q:
                _reset_adj_chain()
            if group_stack:
                if has_q or is_q:
                    group_stack[-1][0] = True
                if has_alt:
                    group_stack[-1][1] = True
                if grp_broad:
                    group_stack[-1][2] = True
                group_stack[-1][3] |= grp_mask
            last_atom_broad = False
            last_atom_mask = 0
            i = nxt
            continue

        if ch == "|":
            if group_stack:
                group_stack[-1][1] = True
            last_atom_broad = False
            last_atom_mask = 0
            _reset_adj_chain()
            i += 1
            continue

        if ch == ".":
            last_atom_broad = True
            last_atom_mask = _ASCII_DOT_MASK
            if group_stack:
                group_stack[-1][2] = True
                group_stack[-1][3] |= _ASCII_DOT_MASK
            i += 1
            _, next_is_q, _, _, _ = _parse_regex_quantifier(pattern, i)
            if not next_is_q:
                _reset_adj_chain()
            continue

        nxt, is_q, _can_repeat, is_large, is_opt = _parse_regex_quantifier(pattern, i)
        if is_q:
            if group_stack:
                group_stack[-1][0] = True
            if is_opt:
                optional_quant_count += 1
                if optional_quant_count >= _MAX_OPTIONAL_QUANTIFIERS:
                    return True
            if is_large:
                if _record_large_quant_atom(last_atom_broad, last_atom_mask):
                    return True
            last_atom_broad = False
            last_atom_mask = 0
            i = nxt
            continue

        if ch in {"^", "$"}:
            last_atom_broad = False
            last_atom_mask = 0
            i += 1
            continue

        cp = ord(ch)
        lit_mask = (1 << cp) if cp < 128 else 0
        last_atom_broad = False
        last_atom_mask = lit_mask
        if group_stack:
            group_stack[-1][3] |= lit_mask
        i += 1
        _, next_is_q, _, _, _ = _parse_regex_quantifier(pattern, i)
        if not next_is_q:
            _reset_adj_chain()

    return False

VALID_PILLARS = {"procurement", "budget", "audit", "infra", "scheme", "disclosure", "parliament", "justice"}
VALID_STATUSES = {"active", "needs_data", "paused"}
VALID_QUANTITY_TYPES = {
    "tender_estimates",
    "awarded_contract_values",
    "budget_and_treasury_expenditure",
    "cag_report_monetary_figures",
    "public_website_information",
    "consumer_prices",
    "scheme_outlay_and_expenditure",
    "electoral_bond_disclosures",
    "school_staffing_and_enrolment",
    "parliamentary_assurances",
    "scheme_promises_and_revisions",
    "public_examination_conduct",
    "custody_overrun_and_contempt",
    "public_record_audit",
    "not_applicable",
}
REQUIRED_TOP_LEVEL = ("slug", "title", "summary", "posted_by", "pillar", "jurisdiction", "authority")
MAX_FORMER_SLUGS = 10
_COLUMN_NAME_RE = re.compile(r"\A[a-z_][a-z0-9_]*\Z")
MAX_PART_WINDOW_LINES = 12
UNION_BUDGET_PROJECT_SLUG = "union-budget-unspent-funds"
UNION_BUDGET_METHODOLOGY = "UB1"
READING_EXTRACTION_METHODOLOGY = "R1"
SWARM_DISCOVERY_METHODOLOGY = "S1"
SWARM_CROSS_CHECK_METHODOLOGY = "X1"
ONE_ROAD_TWO_BILLS_PROJECT_SLUG = "one-road-two-bills"
ONE_ROAD_TWO_BILLS_METHODOLOGY = "OR1"
ONE_TEACHER_FIVE_GRADES_PROJECT_SLUG = "one-teacher-five-grades"
ONE_TEACHER_FIVE_GRADES_METHODOLOGY = "P5"
PARLIAMENTS_TO_DO_LIST_PROJECT_SLUG = "parliaments-to-do-list"
PARLIAMENTS_TO_DO_LIST_METHODOLOGY = "P6"
ONLY_ONE_BID_PROJECT_SLUG = "only-one-bid"
ONLY_ONE_BID_METHODOLOGY = "P7"
SOVEREIGN_LIES_PROJECT_SLUG = "sovereign-lies"
SOVEREIGN_LIES_METHODOLOGY = "P8"
AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG = "auditing-government-exams"
AUDITING_GOVERNMENT_EXAMS_METHODOLOGY = "P9"
INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG = "innocent-but-locked-up"
INNOCENT_BUT_LOCKED_UP_METHODOLOGY = "P10"
MAX_WEBSITE_PROJECT_TASKS = 1000
MAX_PROJECT_TASKS = 20_000
DEFAULT_PRIORITY = 5
SYNC_STATE_KEY = "community_projects"
# Set once a sync has accepted every project file as it is on disk: the same files need no second look.
FILES_STATE_KEY = "community_project_files"


@dataclass
class ProjectFile:
    path: Path
    data: dict[str, Any]
    errors: list[str] = field(default_factory=list)

    @property
    def slug(self) -> str:
        if not isinstance(self.data, dict):
            return ""
        raw = self.data.get("slug", "")
        return str(raw) if isinstance(raw, str) else ""


def default_projects_dir() -> Path:
    """Locate ``projects/`` at the repository root (Vercel, Docker and local checkouts)."""
    explicit = os.environ.get("AIWATCHDOGS_PROJECTS_DIR")
    if explicit:
        return Path(explicit)
    env_root = os.environ.get("AIWATCHDOGS_REPO_ROOT")
    candidates = []
    if env_root:
        candidates.append(Path(env_root) / "projects")
    candidates.append(Path(__file__).resolve().parents[2] / "projects")
    candidates.append(Path.cwd() / "projects")
    for c in candidates:
        if c.is_dir():
            return c
    return candidates[0]


def _known_methodologies() -> set[str]:
    from aiwatchdogs.engines.registry import _ENGINE_DISPATCH

    return set(_ENGINE_DISPATCH) | {
        "W1",
        READING_EXTRACTION_METHODOLOGY,
        SWARM_DISCOVERY_METHODOLOGY,
        SWARM_CROSS_CHECK_METHODOLOGY,
    }


def _is_hub_spawned_task_id(task_id: str) -> bool:
    """Return True for swarm-prefixed Hub-spawned task IDs (kept for legacy callers)."""
    tid = str(task_id or "")
    return tid.startswith("tsk-sw-")


_HUB_SPAWNED_REF_KEYS = (
    "second_model_for_task_id",
    "corroborates_task_id",
    "parent_task_id",
    "discovered_by_task_id",
)


def _dict_has_hub_spawned_marker(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if obj.get("hub_spawned"):
        return True
    for key in _HUB_SPAWNED_REF_KEYS:
        if str(obj.get(key) or "").strip():
            return True
    return False


def _is_hub_spawned_task(task_id: str, payload_json: Any = None) -> bool:
    """Return True ONLY for dynamically Hub-spawned tasks (swarm Stage 2/3 ``tsk-sw-*`` or
    second-reader tasks carrying parent/corroboration metadata in ``payload_json``).

    Manifest tasks whose ID happens to end in ``-r2`` are NOT treated as hub-spawned unless
    their payload carries explicit hub-spawned/parent-reference markers.
    """
    tid = str(task_id or "")
    if tid.startswith("tsk-sw-"):
        return True
    payload_obj: Any = None
    if isinstance(payload_json, dict):
        payload_obj = payload_json
    elif isinstance(payload_json, str) and payload_json.strip():
        try:
            payload_obj = json.loads(payload_json)
        except (ValueError, TypeError):
            payload_obj = None
    if not isinstance(payload_obj, dict):
        return False
    if _dict_has_hub_spawned_marker(payload_obj):
        return True
    ctx = payload_obj.get("context")
    if isinstance(ctx, dict):
        if _dict_has_hub_spawned_marker(ctx):
            return True
        for sub_key in ("reading", "cross_check", "discovery"):
            if _dict_has_hub_spawned_marker(ctx.get(sub_key)):
                return True
    return False


# Every accusatory-term pattern needs one of these letter runs to match. Plain printable ASCII is
# left unchanged by the lint's normalisation, so text without any of them cannot match and is not
# scanned further. A project with ten thousand tasks has ten thousand titles to check.
_TERM_STEMS = ("scam", "corrupt", "brib", "fraud", "kickback", "guilty", "stolen", "rigged", "crook", "loot", "embezzl")


@functools.lru_cache(maxsize=4096)
def _scan_terms_cached(text: str) -> tuple[str, ...]:
    if text.isascii() and text.isprintable():
        lowered = text.lower()
        if not any(stem in lowered for stem in _TERM_STEMS):
            return ()
    return tuple(scan_forbidden_terms(text))


def _scan_terms(text: str) -> list[str]:
    return list(_scan_terms_cached(text or ""))


@functools.lru_cache(maxsize=8192)
def _is_https_text(url: str) -> bool:
    try:
        validate_safe_http_url(url, require_https=True, allow_private=False)
        return True
    except ValueError:
        return False


def _is_https(url: Any) -> bool:
    if isinstance(url, str):
        return _is_https_text(url)
    try:
        validate_safe_http_url(url, require_https=True, allow_private=False)
        return True
    except (ValueError, TypeError):
        return False


def _has_personal_data(value: Any) -> tuple[bool, list[str]]:
    """``contains_pii`` over a project, checking each distinct (field, value) pair once.

    The check looks at one string at a time, and at one field name with its value, so a pair
    that occurs ten thousand times needs checking only once.
    """
    pairs: dict[tuple[str, Any], None] = {}
    bare: dict[Any, None] = {}

    def walk(item: Any, key: str | None, depth: int) -> None:
        if depth > 32:
            return
        if isinstance(item, dict):
            for k, v in item.items():
                if isinstance(k, str):
                    walk(v, k, depth + 1)
                else:
                    walk(v, None, depth + 1)
        elif isinstance(item, (list, tuple, set)):
            for v in item:
                walk(v, key, depth + 1)
        elif isinstance(item, (str, int, float, bool)) or item is None:
            try:
                if key is None:
                    bare[item] = None
                else:
                    pairs[(key, item)] = None
            except TypeError:
                pass

    walk(value, None, 0)
    return contains_pii([{key: item} for key, item in pairs] + list(bare))


def _validate_url_clean(url: str, *, allow_fragment: bool = False) -> str | None:
    """Reject raw HTML entities (e.g. &#039;, &amp;) or unexpected URL fragments in artifact URLs."""
    if _HTML_ENTITY_IN_URL_RE.search(url):
        return "contains an unescaped HTML entity (such as &#039; or &amp;); unescape the URL."
    if not allow_fragment and "#" in url:
        return "must not contain a '#' URL fragment."
    return None


def _decode_url_path_fully(path: str, max_passes: int = 4) -> str:
    cur = path
    for _ in range(max_passes):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _validate_github_immutability(url: str) -> str | None:
    """Return an error string if a GitHub/Gist raw URL is not pinned to a 40-char commit SHA or contains traversal."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    raw_path = parsed.path or ""
    decoded_path = _decode_url_path_fully(raw_path)

    for candidate in (raw_path, decoded_path):
        norm = candidate.replace("\\", "/")
        if ".." in norm.split("/"):
            return "must not contain '..' path segments."
    if "\\" in decoded_path:
        return "must not contain backslash path segments."

    if host == "raw.github.com":
        return "must use raw.githubusercontent.com pinned to a 40-character commit SHA."
    if host == "raw.githubusercontent.com":
        if not PINNED_GITHUB_RAW_PATH_RE.match(raw_path) or not PINNED_GITHUB_RAW_PATH_RE.match(decoded_path):
            return "must pin a full 40-character commit SHA (lowercase hex), not a branch name."
    if host in {"github.com", "www.github.com"}:
        low_dec = decoded_path.lower()
        q_items = parse_qsl(parsed.query or "", keep_blank_values=True)
        has_raw_query = any(
            k.lower() == "raw" and v.strip().lower() not in {"0", "false"}
            for k, v in q_items
        )
        if "/raw/" in low_dec or has_raw_query:
            parts = [p for p in decoded_path.split("/") if p]
            if (
                len(parts) < 5
                or parts[2].lower() not in {"raw", "blob"}
                or not _COMMIT_SHA40_RE.match(parts[3])
            ):
                return "must pin a full 40-character commit SHA (lowercase hex), not a mutable GitHub branch."
    if host == "gist.githubusercontent.com":
        parts = [p for p in decoded_path.split("/") if p]
        if len(parts) < 4 or parts[2].lower() != "raw" or not _COMMIT_SHA40_RE.match(parts[3]):
            return "must pin a full 40-character commit SHA (lowercase hex) on gist.githubusercontent.com."
    if host == "gist.github.com":
        parts = [p for p in decoded_path.split("/") if p]
        if len(parts) >= 3 and parts[2].lower() == "raw":
            if len(parts) < 4 or not _COMMIT_SHA40_RE.match(parts[3]):
                return "must pin a full 40-character commit SHA (lowercase hex) on gist.github.com."
    return None


def _validate_p1_context(ctx: dict[str, Any], where: str, errors: list[str]) -> None:
    budget_lines = ctx.get("budget_lines")
    if budget_lines is None:
        return
    if not isinstance(budget_lines, list) or len(budget_lines) > 50:
        errors.append(f"{where}.payload.context.budget_lines must be a list of at most 50 entries.")
        return
    for bi, spec in enumerate(budget_lines):
        bwhere = f"{where}.payload.context.budget_lines[{bi}]"
        if not isinstance(spec, dict):
            errors.append(f"{bwhere} must be an object.")
            continue
        parts = spec.get("parts") or []
        if not isinstance(parts, list) or len(parts) > 30:
            errors.append(f"{bwhere}.parts must be a list of at most 30 items.")
        else:
            for pi, part in enumerate(parts):
                pwhere = f"{bwhere}.parts[{pi}]"
                if not isinstance(part, dict):
                    errors.append(f"{pwhere} must be an object.")
                    continue
                pattern = part.get("pattern")
                if not isinstance(pattern, str) or not pattern.strip() or len(pattern) > 200:
                    errors.append(f"{pwhere}.pattern must be a regex string <= 200 characters.")
                elif is_unsafe_regex(pattern):
                    errors.append(f"{pwhere}.pattern uses unsafe backtracking constructs (ReDoS risk).")
                else:
                    try:
                        re.compile(pattern)
                    except re.error as exc:
                        errors.append(f"{pwhere}.pattern is not a valid regex: {exc}")
                idx = part.get("index", 0)
                if isinstance(idx, bool) or not isinstance(idx, int) or idx < 0 or idx > 50:
                    errors.append(f"{pwhere}.index must be a non-negative integer <= 50.")
                for wkey in ("lines_before", "lines_after"):
                    win = part.get(wkey, 0)
                    if isinstance(win, bool) or not isinstance(win, int) or not 0 <= win <= MAX_PART_WINDOW_LINES:
                        errors.append(f"{pwhere}.{wkey} must be a whole number from 0 to {MAX_PART_WINDOW_LINES}.")
        refs = spec.get("references") or {}
        if refs and not isinstance(refs, dict):
            errors.append(f"{bwhere}.references must be an object.")
        elif isinstance(refs, dict):
            for rname, ref in refs.items():
                if not isinstance(ref, dict):
                    errors.append(f"{bwhere}.references.{rname} must be an object.")
                    continue
                val = ref.get("value")
                if val is not None and (
                    isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val))
                ):
                    errors.append(f"{bwhere}.references.{rname}.value must be a finite number.")
                ref_url = ref.get("source_url")
                if ref_url not in (None, "") and not _is_https(ref_url):
                    errors.append(f"{bwhere}.references.{rname}.source_url must be a public https:// link.")


def _validate_r1_context(ctx: Any, where: str, errors: list[str]) -> None:
    if not isinstance(ctx, dict) or not isinstance(ctx.get("reading"), dict):
        errors.append(f"{where}.payload.context.reading is required for {READING_EXTRACTION_METHODOLOGY} tasks.")
        return
    reading = ctx["reading"]
    doc_type = str(reading.get("document_type") or "").strip()
    if not doc_type or len(doc_type) > 64:
        errors.append(f"{where}.payload.context.reading.document_type must be a short non-empty string.")
    page_count = reading.get("page_count")
    if page_count is not None and (isinstance(page_count, bool) or not isinstance(page_count, int) or page_count < 1):
        errors.append(f"{where}.payload.context.reading.page_count must be a positive integer.")
    table_pages = reading.get("table_pages")
    if table_pages is not None:
        if (
            not isinstance(table_pages, list)
            or len(table_pages) != 2
            or any(isinstance(p, bool) or not isinstance(p, int) or p < 1 for p in table_pages)
            or table_pages[0] > table_pages[1]
        ):
            errors.append(f"{where}.payload.context.reading.table_pages must be [start_page, end_page].")
    exp_gt = reading.get("expected_grand_total")
    if doc_type == "union_budget_sbe" and (not isinstance(exp_gt, dict) or not exp_gt):
        errors.append(f"{where}.payload.context.reading.expected_grand_total is required for union_budget_sbe tasks.")
    if exp_gt is not None:
        if not isinstance(exp_gt, dict) or not exp_gt:
            errors.append(f"{where}.payload.context.reading.expected_grand_total must be a non-empty object.")
        else:
            for col, val in exp_gt.items():
                if not isinstance(col, str) or not col.strip():
                    errors.append(f"{where}.payload.context.reading.expected_grand_total keys must be strings.")
                if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
                    errors.append(f"{where}.payload.context.reading.expected_grand_total['{col}'] must be finite.")
    pt_path = reading.get("page_texts_path")
    if pt_path is not None:
        cleaned_pt = pt_path.strip() if isinstance(pt_path, str) else ""
        norm_pt = cleaned_pt.replace("\\", "/")
        first_seg = norm_pt.split("/", 1)[0] if norm_pt else ""
        if (
            not isinstance(pt_path, str)
            or not cleaned_pt
            or pt_path != cleaned_pt
            or "\x00" in cleaned_pt
            or norm_pt.startswith("/")
            or ".." in norm_pt.split("/")
            or ".." in norm_pt
            or ":" in first_seg
        ):
            errors.append(f"{where}.payload.context.reading.page_texts_path must be a safe relative path under projects/.")
        pt_sha = reading.get("page_texts_sha256")
        if not isinstance(pt_sha, str) or not SHA256_RE.match(pt_sha):
            errors.append(
                f"{where}.payload.context.reading.page_texts_sha256 must be a 64-character lowercase SHA-256 when page_texts_path is set."
            )
    min_rows = reading.get("min_rows")
    if min_rows is not None and (isinstance(min_rows, bool) or not isinstance(min_rows, int) or min_rows < 1):
        errors.append(f"{where}.payload.context.reading.min_rows must be a positive integer.")
    min_ga = reading.get("min_golden_accuracy")
    if min_ga is not None and (isinstance(min_ga, bool) or not isinstance(min_ga, (int, float)) or not 0.0 <= float(min_ga) <= 1.0):
        errors.append(f"{where}.payload.context.reading.min_golden_accuracy must be between 0.0 and 1.0.")
    ext_goal = reading.get("extraction_goal")
    if ext_goal is not None and (not isinstance(ext_goal, str) or not ext_goal.strip() or len(ext_goal) > 500):
        errors.append(f"{where}.payload.context.reading.extraction_goal must be a non-empty string (<= 500 chars).")
    for list_key in ("required_fields", "numeric_fields"):
        val = reading.get(list_key)
        if val is not None:
            if not isinstance(val, list) or len(val) > 20 or any(not isinstance(x, str) or not x.strip() for x in val):
                errors.append(f"{where}.payload.context.reading.{list_key} must be a list of up to 20 non-empty field names.")
    spawn_cc = reading.get("spawn_cross_check")
    if spawn_cc is not None and not isinstance(spawn_cc, bool):
        errors.append(f"{where}.payload.context.reading.spawn_cross_check must be a boolean.")


def _validate_s1_context(ctx: Any, where: str, errors: list[str]) -> None:
    if not isinstance(ctx, dict) or not isinstance(ctx.get("discovery"), dict):
        errors.append(f"{where}.payload.context.discovery is required for {SWARM_DISCOVERY_METHODOLOGY} tasks.")
        return
    disc = ctx["discovery"]
    question = str(disc.get("audit_question") or "").strip()
    if len(question) < 10 or len(question) > 600:
        errors.append(f"{where}.payload.context.discovery.audit_question must be 10..600 characters.")
    seed_urls = disc.get("seed_urls")
    if not isinstance(seed_urls, list) or not (1 <= len(seed_urls) <= 10):
        errors.append(f"{where}.payload.context.discovery.seed_urls must be a list of 1..10 public https:// URLs.")
    else:
        for idx, su in enumerate(seed_urls):
            if not _is_https(su):
                errors.append(f"{where}.payload.context.discovery.seed_urls[{idx}] must be a public https:// link.")
            else:
                clean_err = _validate_url_clean(su)
                if clean_err:
                    errors.append(f"{where}.payload.context.discovery.seed_urls[{idx}] {clean_err}")
    allowed_doms = disc.get("allowed_domains")
    if allowed_doms is not None:
        if not isinstance(allowed_doms, list) or len(allowed_doms) > 20 or any(not isinstance(d, str) or not d.strip() for d in allowed_doms):
            errors.append(f"{where}.payload.context.discovery.allowed_domains must be a list of up to 20 domain strings.")
    max_src = disc.get("max_sources")
    if max_src is not None and (isinstance(max_src, bool) or not isinstance(max_src, int) or not 1 <= max_src <= 25):
        errors.append(f"{where}.payload.context.discovery.max_sources must be an integer between 1 and 25.")
    ext_schema = disc.get("extraction_schema")
    if ext_schema is not None:
        if not isinstance(ext_schema, dict):
            errors.append(f"{where}.payload.context.discovery.extraction_schema must be an object.")
        else:
            dt = ext_schema.get("document_type")
            if dt is not None and (not isinstance(dt, str) or not dt.strip() or len(dt) > 64):
                errors.append(f"{where}.payload.context.discovery.extraction_schema.document_type must be <= 64 chars.")
            for lk in ("required_fields", "numeric_fields"):
                lv = ext_schema.get(lk)
                if lv is not None and (not isinstance(lv, list) or len(lv) > 20 or any(not isinstance(x, str) or not x.strip() for x in lv)):
                    errors.append(f"{where}.payload.context.discovery.extraction_schema.{lk} must be a list of up to 20 strings.")


def _validate_x1_context(ctx: Any, where: str, errors: list[str]) -> None:
    if not isinstance(ctx, dict) or not isinstance(ctx.get("cross_check"), dict):
        errors.append(f"{where}.payload.context.cross_check is required for {SWARM_CROSS_CHECK_METHODOLOGY} tasks.")
        return
    cc = ctx["cross_check"]
    question = str(cc.get("audit_question") or "").strip()
    if question and len(question) > 600:
        errors.append(f"{where}.payload.context.cross_check.audit_question must be <= 600 characters.")


def _validate_estimate(item: dict[str, Any], where: str, errors: list[str]) -> None:
    est = item.get("estimated_tokens")
    if isinstance(est, bool) or not isinstance(est, int) or not 1 <= est <= MAX_TOKENS:
        errors.append(f"{where}.estimated_tokens must be a whole number of tokens, at least 1.")
    basis = item.get("estimate_basis")
    if not isinstance(basis, str) or not basis.strip() or len(basis) > 200:
        errors.append(f"{where}.estimate_basis must say how the estimate was made (200 characters at most).")


def validate_project(data: Any, *, filename_stem: str | None = None) -> list[str]:
    """Return a list of human-readable problems (empty list means the project is valid)."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["The file must contain one JSON object."]

    for key in REQUIRED_TOP_LEVEL:
        if key not in data or data[key] in (None, "", {}):
            errors.append(f"Missing required field '{key}'.")

    slug = data.get("slug")
    if slug is not None and not isinstance(slug, str):
        errors.append("'slug' must be a string (lowercase words joined by hyphens).")
    elif isinstance(slug, str):
        if not SLUG_RE.match(slug) or len(slug) > 64:
            errors.append("'slug' must be lowercase words joined by hyphens (max 64 characters).")
        if slug in RESERVED_MISSION_SLUGS:
            errors.append(f"'slug' '{slug}' is reserved for a built-in mission; choose a distinct slug.")
        if filename_stem is not None and filename_stem != slug:
            errors.append(f"File name must match the slug: rename it to '{slug}.json'.")

    project_code = data.get("project_code")
    if project_code not in (None, ""):
        if (
            not isinstance(project_code, str)
            or "\n" in project_code
            or "\r" in project_code
            or not PROJECT_CODE_RE.fullmatch(project_code.strip())
        ):
            errors.append("'project_code' must be a sequential project code like P1, P2, P3.")

    formerly = data.get("formerly", [])
    if not isinstance(formerly, list) or len(formerly) > MAX_FORMER_SLUGS:
        errors.append(f"'formerly' must be a list of at most {MAX_FORMER_SLUGS} earlier slugs.")
    else:
        for old in formerly:
            if not isinstance(old, str) or not SLUG_RE.match(old) or len(old) > 64:
                errors.append("'formerly' entries must be slugs (lowercase words joined by hyphens).")
            elif old == slug:
                errors.append("'formerly' must not repeat the project's current slug.")
            elif old in RESERVED_MISSION_SLUGS:
                errors.append(f"'formerly' entry '{old}' is reserved for a built-in mission.")
        if len({x for x in formerly if isinstance(x, str)}) != len(formerly):
            errors.append("'formerly' lists the same slug twice.")

    for key, limit in (("title", 120), ("summary", 600)):
        val = data.get(key)
        if val is not None and (not isinstance(val, str) or len(val.strip()) < 10 or len(val) > limit):
            errors.append(f"'{key}' must be text between 10 and {limit} characters.")

    for key, limit in (("jurisdiction", 120), ("authority", 200)):
        val = data.get(key)
        if val is not None and (not isinstance(val, str) or not val.strip() or len(val) > limit):
            errors.append(f"'{key}' must be text up to {limit} characters.")

    enlisted_pr_url = data.get("enlisted_pr_url")
    if enlisted_pr_url not in (None, ""):
        if (
            not isinstance(enlisted_pr_url, str)
            or "\n" in enlisted_pr_url
            or "\r" in enlisted_pr_url
            or not ENLISTED_PR_URL_RE.match(enlisted_pr_url.strip())
        ):
            errors.append(
                "'enlisted_pr_url' must be an official PR URL (https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/<number>)."
            )

    posted_by = data.get("posted_by")
    if posted_by is not None:
        if not isinstance(posted_by, dict) or not isinstance(posted_by.get("name"), str) or not posted_by["name"].strip():
            errors.append("'posted_by.name' is required.")
        else:
            if len(posted_by["name"]) > 120:
                errors.append("'posted_by.name' must be at most 120 characters.")
            url = posted_by.get("url")
            if url not in (None, "") and not _is_https(url):
                errors.append("'posted_by.url' must be a public https:// link.")
            handle = posted_by.get("handle")
            if handle not in (None, "") and (not isinstance(handle, str) or len(handle) > 40):
                errors.append("'posted_by.handle' must be a short handle such as '@copwatchIN'.")

    pillar = data.get("pillar")
    if pillar is not None and pillar not in VALID_PILLARS:
        errors.append(f"'pillar' must be one of: {', '.join(sorted(VALID_PILLARS))}.")

    priority = data.get("priority", DEFAULT_PRIORITY)
    if isinstance(priority, bool) or not isinstance(priority, int) or not 1 <= priority <= 10:
        errors.append("'priority' must be a whole number from 1 (first) to 10 (last).")

    status = data.get("status", "active")
    if status not in VALID_STATUSES:
        errors.append(f"'status' must be one of: {', '.join(sorted(VALID_STATUSES))}.")

    for key in ("scope", "out_of_scope", "statutory_anchors"):
        val = data.get(key, [])
        if not isinstance(val, list) or len(val) > 30 or not all(isinstance(x, str) and x.strip() and len(x) <= 300 for x in val):
            errors.append(f"'{key}' must be a list of short text items.")

    sources = data.get("sources", [])
    if not isinstance(sources, list) or not sources or len(sources) > 30:
        errors.append("'sources' must list at least one official public source (name, publisher, url).")
    else:
        for i, src in enumerate(sources):
            if not isinstance(src, dict) or not str(src.get("name", "")).strip() or not _is_https(src.get("url")):
                errors.append(f"sources[{i}] needs a 'name' and a public https:// 'url'.")

    methodology = data.get("methodology_code")
    known = _known_methodologies()
    tasks = data.get("tasks", [])
    if not isinstance(tasks, list):
        errors.append("'tasks' must be a list (it can be empty while data is still being found).")
        tasks = []
    planned = data.get("planned_tasks", [])
    if not isinstance(planned, list):
        errors.append("'planned_tasks' must be a list.")
        planned = []
    is_website = slug == "gov-in-public-information" and methodology == "W1"
    if (slug == "gov-in-public-information" or methodology == "W1") and not is_website:
        errors.append("Methodology W1 is reserved for gov-in-public-information.")
    if len(tasks) + len(planned) > MAX_PROJECT_TASKS:
        errors.append(
            f"A project can list at most {MAX_PROJECT_TASKS:,} tasks ('tasks' and 'planned_tasks' together)."
        )
    if is_website and len(tasks) + len(planned) > MAX_WEBSITE_PROJECT_TASKS:
        errors.append(
            f"A website audit project can list at most {MAX_WEBSITE_PROJECT_TASKS} tasks ('tasks' and 'planned_tasks' together)."
        )
    if not tasks and not planned:
        errors.append("'planned_tasks' must list at least one task with a type and estimated_tokens.")
    for i, item in enumerate(planned):
        where = f"planned_tasks[{i}]"
        if not isinstance(item, dict):
            errors.append(f"{where} must be an object.")
            continue
        title = item.get("title")
        if not isinstance(title, str) or not 10 <= len(title.strip()) or len(title) > 160:
            errors.append(f"{where}.title must be text between 10 and 160 characters.")
        if item.get("type") not in WORK_TYPES:
            errors.append(f"{where}.type must be one of: {', '.join(WORK_TYPES)}.")
        _validate_estimate(item, where, errors)
    if tasks and methodology not in known:
        errors.append(f"'methodology_code' must be one of {sorted(known)} when tasks are included.")
    if not tasks and status == "active":
        errors.append("A project with no tasks yet must use \"status\": \"needs_data\".")

    seen_task_ids: set[str] = set()
    seen_p9_case_keys: set[str] = set()
    for i, task in enumerate(tasks):
        where = f"tasks[{i}]"
        if not isinstance(task, dict):
            errors.append(f"{where} must be an object.")
            continue
        tid = task.get("id")
        if not isinstance(tid, str) or not TASK_ID_RE.match(tid) or len(tid) > 60:
            errors.append(f"{where}.id must be lowercase words joined by hyphens.")
        elif tid in seen_task_ids:
            errors.append(f"{where}.id '{tid}' is used twice.")
        else:
            seen_task_ids.add(tid)
        for key in ("title", "instructions", "dataset_key", "financial_quantity_type"):
            if not isinstance(task.get(key), str) or not str(task.get(key, "")).strip():
                errors.append(f"{where}.{key} is required.")
        if task.get("financial_quantity_type") not in (None, "") and task.get(
            "financial_quantity_type"
        ) not in VALID_QUANTITY_TYPES:
            errors.append(f"{where}.financial_quantity_type must be one of {sorted(VALID_QUANTITY_TYPES)}.")
        if task.get("type", DEFAULT_WORK_TYPE) not in WORK_TYPES:
            errors.append(f"{where}.type must be one of: {', '.join(WORK_TYPES)}.")
        _validate_estimate(task, where, errors)
        code = task.get("methodology_code", methodology)
        if code not in known:
            errors.append(f"{where}.methodology_code must be one of {sorted(known)}.")
        if (code == "W1") != is_website or (is_website and task.get("financial_quantity_type") != "public_website_information"):
            errors.append(f"{where} must use the website audit project, methodology and quantity type together.")
        if code == UNION_BUDGET_METHODOLOGY and task.get("financial_quantity_type") != "budget_and_treasury_expenditure":
            errors.append(f"{where} must use the budget_and_treasury_expenditure quantity type with {UNION_BUDGET_METHODOLOGY}.")
        if code == ONE_ROAD_TWO_BILLS_METHODOLOGY and task.get("financial_quantity_type") != "cag_report_monetary_figures":
            errors.append(
                f"{where} must use the cag_report_monetary_figures quantity type with {ONE_ROAD_TWO_BILLS_METHODOLOGY}."
            )
        if code == ONE_TEACHER_FIVE_GRADES_METHODOLOGY and task.get("financial_quantity_type") != "school_staffing_and_enrolment":
            errors.append(
                f"{where} must use the school_staffing_and_enrolment quantity type with {ONE_TEACHER_FIVE_GRADES_METHODOLOGY}."
            )
        if code == PARLIAMENTS_TO_DO_LIST_METHODOLOGY and task.get("financial_quantity_type") != "parliamentary_assurances":
            errors.append(
                f"{where} must use the parliamentary_assurances quantity type with {PARLIAMENTS_TO_DO_LIST_METHODOLOGY}."
            )
        if code == ONLY_ONE_BID_METHODOLOGY:
            if task.get("financial_quantity_type") not in {"awarded_contract_values", "tender_estimates"}:
                errors.append(
                    f"{where} must use awarded_contract_values or tender_estimates with {ONLY_ONE_BID_METHODOLOGY}."
                )
            from aiwatchdogs.engines.only_one_bid import P7_TASK_ID_RE

            if isinstance(tid, str) and not P7_TASK_ID_RE.fullmatch(tid):
                errors.append(
                    f"{where}.id must match 'p7-(sb|rw|bo)-YYYY-NNNNN' for {ONLY_ONE_BID_METHODOLOGY} tasks."
                )
        if code == SOVEREIGN_LIES_METHODOLOGY:
            if task.get("financial_quantity_type") != "scheme_promises_and_revisions":
                errors.append(
                    f"{where} must use the scheme_promises_and_revisions quantity type with {SOVEREIGN_LIES_METHODOLOGY}."
                )
            from aiwatchdogs.engines.sovereign_lies import P8_TASK_ID_RE

            if isinstance(tid, str) and not P8_TASK_ID_RE.fullmatch(tid):
                errors.append(
                    f"{where}.id must match 'p8-(union|state|ut)-<slug>-NNNN' for {SOVEREIGN_LIES_METHODOLOGY} tasks."
                )
        if code == AUDITING_GOVERNMENT_EXAMS_METHODOLOGY:
            if task.get("financial_quantity_type") != "public_examination_conduct":
                errors.append(
                    f"{where} must use the public_examination_conduct quantity type with {AUDITING_GOVERNMENT_EXAMS_METHODOLOGY}."
                )
            from aiwatchdogs.engines.auditing_government_exams import P9_TASK_ID_RE

            if isinstance(tid, str) and not P9_TASK_ID_RE.fullmatch(tid):
                errors.append(
                    f"{where}.id must match 'p9-(union|state|ut)-<slug>-NNNN' for {AUDITING_GOVERNMENT_EXAMS_METHODOLOGY} tasks."
                )
        if code == INNOCENT_BUT_LOCKED_UP_METHODOLOGY:
            if task.get("financial_quantity_type") != "custody_overrun_and_contempt":
                errors.append(
                    f"{where} must use the custody_overrun_and_contempt quantity type with {INNOCENT_BUT_LOCKED_UP_METHODOLOGY}."
                )
            from aiwatchdogs.engines.innocent_but_locked_up import P10_TASK_ID_RE

            if isinstance(tid, str) and not P10_TASK_ID_RE.fullmatch(tid):
                errors.append(
                    f"{where}.id must match 'p10-(court|prison|police|nhrc|nalsa|parl|govt|cag)-YYYY-<slug>-NNNN' "
                    f"for {INNOCENT_BUT_LOCKED_UP_METHODOLOGY} tasks."
                )
        if "depends_on" in task:
            errors.append(f"{where}.depends_on is not supported: every task must stand on its own.")
        payload = task.get("payload")
        if not isinstance(payload, dict):
            errors.append(f"{where}.payload is required.")
            continue
        url = payload.get("retrieval_url")
        requires_pinned_file = code not in {SWARM_DISCOVERY_METHODOLOGY, SWARM_CROSS_CHECK_METHODOLOGY}
        if requires_pinned_file or url not in (None, ""):
            if not _is_https(url):
                errors.append(f"{where}.payload.retrieval_url must be a public https:// link to the exact file.")
            else:
                clean_err = _validate_url_clean(url)
                if clean_err:
                    errors.append(f"{where}.payload.retrieval_url {clean_err}")
                gh_err = _validate_github_immutability(url)
                if gh_err:
                    errors.append(f"{where}.payload.retrieval_url {gh_err}")
        for extra_url_key in ("dataset_url", "source_url"):
            extra_val = payload.get(extra_url_key)
            if extra_val not in (None, ""):
                if not _is_https(extra_val):
                    errors.append(f"{where}.payload.{extra_url_key} must be a public https:// link.")
                else:
                    clean_err = _validate_url_clean(extra_val, allow_fragment=(extra_url_key == "source_url"))
                    if clean_err:
                        errors.append(f"{where}.payload.{extra_url_key} {clean_err}")
                    gh_err = _validate_github_immutability(extra_val)
                    if gh_err:
                        errors.append(f"{where}.payload.{extra_url_key} {gh_err}")
        sec_url = payload.get("secondary_url")
        if sec_url not in (None, ""):
            if not _is_https(sec_url):
                errors.append(f"{where}.payload.secondary_url must be a public https:// link.")
            else:
                clean_err = _validate_url_clean(sec_url)
                if clean_err:
                    errors.append(f"{where}.payload.secondary_url {clean_err}")
                gh_err = _validate_github_immutability(sec_url)
                if gh_err:
                    errors.append(f"{where}.payload.secondary_url {gh_err}")
            sec_sha = payload.get("secondary_expected_sha256")
            if not isinstance(sec_sha, str) or not SHA256_RE.match(sec_sha):
                errors.append(
                    f"{where}.payload.secondary_expected_sha256 must be a 64-character lowercase SHA-256 when secondary_url is set."
                )
        sha = payload.get("expected_sha256")
        if requires_pinned_file or sha not in (None, ""):
            if not isinstance(sha, str) or not SHA256_RE.match(sha):
                errors.append(f"{where}.payload.expected_sha256 must be the 64-character lowercase SHA-256 of the file.")
        if not str(payload.get("official_publisher", "")).strip():
            errors.append(f"{where}.payload.official_publisher is required.")
        if not _is_https(payload.get("source_landing_page")):
            errors.append(f"{where}.payload.source_landing_page must be a public https:// link.")
        ctx = payload.get("context")
        if ctx is not None:
            if not isinstance(ctx, dict):
                errors.append(f"{where}.payload.context must be an object.")
            else:
                forbidden_present = sorted(FORBIDDEN_CONTEXT_KEYS.intersection(ctx.keys()))
                if forbidden_present:
                    errors.append(
                        f"{where}.payload.context must not override loader controls: {', '.join(forbidden_present)}."
                    )
                # Validate and enforce SHA-256 pinning for context URL/digest overrides across ALL methodologies.
                ctx_sec_url = ctx.get("secondary_url")
                if ctx_sec_url not in (None, ""):
                    if not _is_https(ctx_sec_url):
                        errors.append(f"{where}.payload.context.secondary_url must be a public https:// link.")
                    else:
                        clean_err = _validate_url_clean(ctx_sec_url)
                        if clean_err:
                            errors.append(f"{where}.payload.context.secondary_url {clean_err}")
                        gh_err = _validate_github_immutability(ctx_sec_url)
                        if gh_err:
                            errors.append(f"{where}.payload.context.secondary_url {gh_err}")
                    if sec_url not in (None, "") and ctx_sec_url != sec_url:
                        errors.append(
                            f"{where}.payload.context.secondary_url must match payload.secondary_url when both are set."
                        )
                    ctx_sec_sha_val = ctx.get("secondary_expected_sha256")
                    pl_sec_sha_val = payload.get("secondary_expected_sha256")
                    eff_sec_sha = (
                        ctx_sec_sha_val
                        if ctx_sec_sha_val not in (None, "")
                        else pl_sec_sha_val
                    )
                    if not isinstance(eff_sec_sha, str) or not SHA256_RE.match(eff_sec_sha):
                        errors.append(
                            f"{where}.payload.context.secondary_expected_sha256 must be a 64-character lowercase SHA-256 when secondary_url is set."
                        )
                ctx_sec_sha_only = ctx.get("secondary_expected_sha256")
                if ctx_sec_sha_only not in (None, ""):
                    if not isinstance(ctx_sec_sha_only, str) or not SHA256_RE.match(ctx_sec_sha_only):
                        errors.append(
                            f"{where}.payload.context.secondary_expected_sha256 must be a 64-character lowercase SHA-256."
                        )
                    elif (
                        payload.get("secondary_expected_sha256") not in (None, "")
                        and ctx_sec_sha_only != payload.get("secondary_expected_sha256")
                    ):
                        errors.append(
                            f"{where}.payload.context.secondary_expected_sha256 must match payload.secondary_expected_sha256."
                        )
                ctx_exp_sha = ctx.get("expected_sha256")
                if ctx_exp_sha not in (None, ""):
                    if not isinstance(ctx_exp_sha, str) or not SHA256_RE.match(ctx_exp_sha):
                        errors.append(
                            f"{where}.payload.context.expected_sha256 must be a 64-character lowercase SHA-256."
                        )
                    elif sha not in (None, "") and ctx_exp_sha != sha:
                        errors.append(
                            f"{where}.payload.context.expected_sha256 must match payload.expected_sha256."
                        )
                ctx_ret_url = ctx.get("retrieval_url")
                if ctx_ret_url not in (None, ""):
                    if not _is_https(ctx_ret_url):
                        errors.append(f"{where}.payload.context.retrieval_url must be a public https:// link.")
                    else:
                        clean_err = _validate_url_clean(ctx_ret_url)
                        if clean_err:
                            errors.append(f"{where}.payload.context.retrieval_url {clean_err}")
                        gh_err = _validate_github_immutability(ctx_ret_url)
                        if gh_err:
                            errors.append(f"{where}.payload.context.retrieval_url {gh_err}")
                    if url not in (None, "") and ctx_ret_url != url:
                        errors.append(
                            f"{where}.payload.context.retrieval_url must match payload.retrieval_url."
                        )
                ctx_landing = ctx.get("source_landing_page")
                if ctx_landing not in (None, "") and not _is_https(ctx_landing):
                    errors.append(f"{where}.payload.context.source_landing_page must be a public https:// link.")
                if code == "P1":
                    _validate_p1_context(ctx, where, errors)
                # Reading a second PDF page by page is how UB1 compares two budgets; no other check does.
                reads_two = ctx.get("secondary_document")
                if reads_two is not None and (code != UNION_BUDGET_METHODOLOGY or reads_two != "pages"):
                    errors.append(f"{where}.payload.context.secondary_document is only 'pages', and only for {UNION_BUDGET_METHODOLOGY}.")
                if code == UNION_BUDGET_METHODOLOGY and (reads_two == "pages") != (sec_url not in (None, "")):
                    errors.append(
                        f"{where} must set payload.secondary_url and context.secondary_document 'pages' together."
                    )
        if code == UNION_BUDGET_METHODOLOGY:
            from aiwatchdogs.engines.union_budget import validate_context

            errors.extend(validate_context(ctx, where))
            spec = ctx.get("union_budget") if isinstance(ctx, dict) else None
            if isinstance(spec, dict) and (spec.get("actuals_document") is not None) != (sec_url not in (None, "")):
                errors.append(f"{where} must pin the actuals statement as payload.secondary_url exactly when it names one.")
        if code == READING_EXTRACTION_METHODOLOGY:
            _validate_r1_context(ctx, where, errors)
        if code == SWARM_DISCOVERY_METHODOLOGY:
            _validate_s1_context(ctx, where, errors)
        if code == SWARM_CROSS_CHECK_METHODOLOGY:
            _validate_x1_context(ctx, where, errors)
        if code == ONE_ROAD_TWO_BILLS_METHODOLOGY:
            from aiwatchdogs.engines.one_road_two_bills import validate_context as validate_or1_context

            errors.extend(validate_or1_context(ctx, where))
        if code == ONE_TEACHER_FIVE_GRADES_METHODOLOGY:
            from aiwatchdogs.engines.one_teacher_five_grades import validate_context as validate_p5_context

            errors.extend(validate_p5_context(ctx, where))
        if code == PARLIAMENTS_TO_DO_LIST_METHODOLOGY:
            from aiwatchdogs.engines.parliaments_to_do_list import validate_context as validate_p6_context

            errors.extend(validate_p6_context(ctx, where))
        if code == ONLY_ONE_BID_METHODOLOGY:
            from aiwatchdogs.engines.only_one_bid import validate_context as validate_p7_context

            errors.extend(validate_p7_context(ctx, where))
        if code == SOVEREIGN_LIES_METHODOLOGY:
            from aiwatchdogs.engines.sovereign_lies import P8_TASK_ID_RE, validate_context as validate_p8_context

            errors.extend(validate_p8_context(ctx, where))
            p8_spec = ctx.get("sovereign_lies") if isinstance(ctx, dict) else None
            if isinstance(tid, str) and isinstance(p8_spec, dict):
                id_match = P8_TASK_ID_RE.fullmatch(tid)
                jlevel = p8_spec.get("jurisdiction_level")
                if id_match and jlevel in {"union", "state", "ut"} and id_match.group(1) != jlevel:
                    errors.append(
                        f"{where}.id tier '{id_match.group(1)}' does not match payload.context.sovereign_lies.jurisdiction_level '{jlevel}'."
                    )
            if isinstance(p8_spec, dict):
                sec_role = str(p8_spec.get("secondary_role") or "").strip()
                if sec_role and sec_url in (None, ""):
                    errors.append(
                        f"{where}.payload.secondary_url is required when payload.context.sovereign_lies.secondary_role is '{sec_role}'."
                    )
        if code == AUDITING_GOVERNMENT_EXAMS_METHODOLOGY:
            from aiwatchdogs.engines.auditing_government_exams import (
                P9_TASK_ID_RE,
                validate_context as validate_p9_context,
            )

            errors.extend(validate_p9_context(ctx, where))
            p9_spec = ctx.get("auditing_government_exams") if isinstance(ctx, dict) else None
            ctx_sec_url = ctx.get("secondary_url") if isinstance(ctx, dict) else None
            effective_sec_url = sec_url if sec_url not in (None, "") else ctx_sec_url
            if isinstance(tid, str) and isinstance(p9_spec, dict):
                id_match = P9_TASK_ID_RE.fullmatch(tid)
                jlevel = p9_spec.get("jurisdiction_level")
                if id_match and jlevel in {"union", "state", "ut"} and id_match.group(1) != jlevel:
                    errors.append(
                        f"{where}.id tier '{id_match.group(1)}' does not match payload.context.auditing_government_exams.jurisdiction_level '{jlevel}'."
                    )
            if isinstance(p9_spec, dict):
                p9_ckey = p9_spec.get("case_key")
                if isinstance(p9_ckey, str) and p9_ckey.strip():
                    norm_ckey = p9_ckey.strip()
                    if norm_ckey in seen_p9_case_keys:
                        errors.append(
                            f"{where}.payload.context.auditing_government_exams.case_key '{norm_ckey}' is used twice."
                        )
                    else:
                        seen_p9_case_keys.add(norm_ckey)
                sec_role = str(p9_spec.get("secondary_role") or "").strip()
                if sec_role and effective_sec_url in (None, ""):
                    errors.append(
                        f"{where}.payload.secondary_url is required when payload.context.auditing_government_exams.secondary_role is '{sec_role}'."
                    )
        if code == INNOCENT_BUT_LOCKED_UP_METHODOLOGY:
            from aiwatchdogs.engines.innocent_but_locked_up import (
                P10_TASK_ID_RE,
                PORTAL_CATEGORY_ID_CODES,
                validate_context as validate_p10_context,
            )

            errors.extend(validate_p10_context(ctx, where))
            p10_spec = ctx.get("innocent_but_locked_up") if isinstance(ctx, dict) else None
            if isinstance(tid, str) and isinstance(p10_spec, dict):
                id_match = P10_TASK_ID_RE.fullmatch(tid)
                pcat = p10_spec.get("portal_category")
                expected_code = PORTAL_CATEGORY_ID_CODES.get(str(pcat or ""))
                if id_match and expected_code and id_match.group(1) != expected_code:
                    errors.append(
                        f"{where}.id portal code '{id_match.group(1)}' does not match "
                        f"payload.context.innocent_but_locked_up.portal_category '{pcat}' (expected '{expected_code}')."
                    )
                yr = p10_spec.get("year")
                if id_match and isinstance(yr, int) and not isinstance(yr, bool) and int(id_match.group(2)) != yr:
                    errors.append(
                        f"{where}.id year '{id_match.group(2)}' does not match "
                        f"payload.context.innocent_but_locked_up.year {yr}."
                    )
            if isinstance(p10_spec, dict):
                sec_role = str(p10_spec.get("secondary_role") or "").strip()
                if sec_role and sec_url in (None, ""):
                    errors.append(
                        f"{where}.payload.secondary_url is required when payload.context.innocent_but_locked_up.secondary_role is '{sec_role}'."
                    )

    # Neutral framing (BNS Sec 356) and no personal data, across all human-written text.
    text_blobs: list[tuple[str, Any]] = [
        ("title", data.get("title", "")),
        ("summary", data.get("summary", "")),
        ("authority", data.get("authority", "")),
        ("scope", " ".join(x for x in data.get("scope", []) if isinstance(x, str))),
        ("out_of_scope", " ".join(x for x in data.get("out_of_scope", []) if isinstance(x, str))),
    ]
    if isinstance(posted_by, dict):
        text_blobs.append(("posted_by.name", posted_by.get("name", "")))
        text_blobs.append(("posted_by.handle", posted_by.get("handle", "")))
    if isinstance(sources, list):
        for i, src in enumerate(sources):
            if isinstance(src, dict):
                for sk, sv in src.items():
                    if sk != "url" and isinstance(sv, str) and sv.strip():
                        text_blobs.append((f"sources[{i}].{sk}", sv))

    _URL_LIKE_CTX_KEYS = frozenset(
        {"url", "retrieval_url", "dataset_url", "source_url", "source_landing_page", "secondary_url", "seed_urls"}
    )

    def _collect_context_blobs(
        obj: Any,
        prefix: str,
        *,
        in_ub_printed_matcher: bool = False,
        depth: int = 0,
    ) -> None:
        if depth > 24:
            return
        if isinstance(obj, str):
            if obj.strip():
                text_blobs.append((prefix, obj))
        elif isinstance(obj, dict):
            for ck, cv in obj.items():
                if not isinstance(ck, str) or ck in _URL_LIKE_CTX_KEYS:
                    continue
                # Verbatim official printed Union Budget head names under union_budget.lines[*].estimates/actuals
                # must match the Ministry of Finance PDF text verbatim (e.g. "Losses due to Frauds",
                # "International Corruption Hunters Alliance").
                if in_ub_printed_matcher and ck == "name":
                    continue
                child_ub = in_ub_printed_matcher or (
                    ck in {"estimates", "actuals"} and ".union_budget.lines[" in prefix
                )
                _collect_context_blobs(cv, f"{prefix}.{ck}", in_ub_printed_matcher=child_ub, depth=depth + 1)
        elif isinstance(obj, list):
            for idx_item, item_v in enumerate(obj):
                _collect_context_blobs(
                    item_v,
                    f"{prefix}[{idx_item}]",
                    in_ub_printed_matcher=in_ub_printed_matcher,
                    depth=depth + 1,
                )

    for i, task in enumerate(tasks):
        if isinstance(task, dict):
            text_blobs.append((f"tasks[{i}].title", task.get("title", "")))
            text_blobs.append((f"tasks[{i}].instructions", task.get("instructions", "")))
            text_blobs.append((f"tasks[{i}].estimate_basis", task.get("estimate_basis", "")))
            t_payload = task.get("payload")
            if isinstance(t_payload, dict) and isinstance(t_payload.get("context"), dict):
                _collect_context_blobs(t_payload["context"], f"tasks[{i}].payload.context")
    for i, item in enumerate(planned):
        if isinstance(item, dict):
            text_blobs.append((f"planned_tasks[{i}].title", item.get("title", "")))
            text_blobs.append((f"planned_tasks[{i}].estimate_basis", item.get("estimate_basis", "")))
    for where, text in text_blobs:
        if not isinstance(text, str):
            continue
        for term in _scan_terms(text):
            errors.append(
                f"{where} uses the accusatory term '{term}'. Describe what to check, not who to blame."
            )
    # Scan all fields including posted_by (only allow benign github/org handles, never phone/email/PAN/Aadhaar).
    pii_payload = dict(data)
    if isinstance(posted_by, dict):
        pii_payload["posted_by"] = {k: v for k, v in posted_by.items() if k != "url"}
    has_pii, tags = _has_personal_data(pii_payload)
    if has_pii:
        errors.append(f"Remove personal data from the project ({', '.join(sorted(set(tags)))}).")

    return errors


def _project_paths(root: Path) -> list[Path]:
    return [path for path in sorted(root.glob("*.json")) if not path.name.startswith("_")]


def _validation_code_digest() -> str:
    """A digest of the code that decides whether a project file is valid."""
    from aiwatchdogs.core import safety, usage
    from aiwatchdogs.engines import (
        auditing_government_exams,
        innocent_but_locked_up,
        one_road_two_bills,
        one_teacher_five_grades,
        only_one_bid,
        parliaments_to_do_list,
        registry,
        sovereign_lies,
        union_budget,
    )

    digest = hashlib.sha256()
    for module in (
        inspect.getmodule(validate_project),
        safety,
        usage,
        registry,
        union_budget,
        one_road_two_bills,
        one_teacher_five_grades,
        parliaments_to_do_list,
        only_one_bid,
        sovereign_lies,
        auditing_government_exams,
        innocent_but_locked_up,
    ):
        source = inspect.getsourcefile(module) if module is not None else None
        if source and Path(source).exists():
            digest.update(Path(source).read_bytes())
    return digest.hexdigest()


# Cache SHA-256 digests of large (>=100 KiB) project files by stat signature so cold starts
# calling sync_projects + slug_aliases + project_codes_by_slug don't re-hash 22+ MB five times.
_LARGE_FILE_HASH_THRESHOLD = 100 * 1024
_FILE_DIGEST_CACHE: dict[tuple[str, int, int, int, int], bytes] = {}


def _file_digest(path: Path) -> tuple[int, bytes]:
    try:
        st = path.stat()
    except OSError:
        return 0, hashlib.sha256(b"").digest()
    if st.st_size >= _LARGE_FILE_HASH_THRESHOLD:
        cache_key = (str(path.resolve()), st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
        cached = _FILE_DIGEST_CACHE.get(cache_key)
        if cached is not None:
            return st.st_size, cached
        try:
            raw = path.read_bytes()
        except OSError:
            return 0, hashlib.sha256(b"").digest()
        h = hashlib.sha256(raw).digest()
        if len(_FILE_DIGEST_CACHE) > 64:
            _FILE_DIGEST_CACHE.clear()
        _FILE_DIGEST_CACHE[cache_key] = h
        return len(raw), h
    try:
        raw = path.read_bytes()
    except OSError:
        return 0, hashlib.sha256(b"").digest()
    return len(raw), hashlib.sha256(raw).digest()


def files_fingerprint(directory: Path | None = None) -> str:
    """A digest of the project files as they are on disk, and of the code that validates them.

    Reading and hashing the files is cheap; validating ten thousand tasks is not. The same bytes
    under the same code always validate and sync the same way, so a match means there is no work.
    """
    root = directory or default_projects_dir()
    digest = hashlib.sha256()
    digest.update(f"files-v2:sync-v{SYNC_LOGIC_VERSION}:{_validation_code_digest()}:".encode())
    if root.is_dir():
        for path in _project_paths(root):
            size, file_hash = _file_digest(path)
            digest.update(path.name.encode())
            digest.update(size.to_bytes(8, "big"))
            digest.update(file_hash)
    return digest.hexdigest()


def _fingerprint_int(hex_digest: str) -> int:
    # seed_state.version is a 32-bit INTEGER; keep the fingerprint inside that range.
    return int(hex_digest[:7], 16)


# One validated load per process and per state of the files. Callers must not change the result.
_LOADED: dict[str, tuple[str, list[ProjectFile]]] = {}


def load_project_files(directory: Path | None = None) -> list[ProjectFile]:
    """Load every ``*.json`` project (files starting with ``_`` are templates and are skipped).

    The validated result is kept for the life of the process and reused while the files are
    unchanged. Treat it as read-only.
    """
    root = directory or default_projects_dir()
    if not root.is_dir():
        return []
    key = str(root.resolve())
    state = files_fingerprint(root)
    cached = _LOADED.get(key)
    if cached is not None and cached[0] == state:
        return cached[1]
    files = _load_and_validate(root)
    _LOADED[key] = (state, files)
    return files


def _load_and_validate(root: Path) -> list[ProjectFile]:
    files: list[ProjectFile] = []
    for path in _project_paths(root):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            files.append(ProjectFile(path=path, data={}, errors=[f"Invalid JSON: {exc}"]))
            continue
        errs = validate_project(data, filename_stem=path.stem)
        stored_data = data if isinstance(data, dict) else {}
        files.append(ProjectFile(path=path, data=stored_data, errors=errs))

    # Validate each file individually BEFORE reserving global slugs, project_codes, formerly,
    # and task IDs so an invalid manifest can NEVER disqualify a valid project, and report BOTH
    # owners whenever two individually valid projects conflict.
    valid_files = [pf for pf in files if not pf.errors and isinstance(pf.data, dict)]
    invalid_files = [pf for pf in files if pf.errors]

    slug_owners: dict[str, list[ProjectFile]] = {}
    code_owners: dict[str, list[ProjectFile]] = {}
    former_owners: dict[str, list[ProjectFile]] = {}
    task_id_owners: dict[str, list[ProjectFile]] = {}

    for pf in valid_files:
        if pf.slug:
            slug_owners.setdefault(pf.slug, []).append(pf)
        pcode = pf.data.get("project_code")
        if isinstance(pcode, str) and pcode.strip():
            code_owners.setdefault(pcode.strip(), []).append(pf)
        for old in former_slugs(pf.data):
            former_owners.setdefault(old, []).append(pf)
        tasks_list = pf.data.get("tasks", [])
        if isinstance(tasks_list, list):
            seen_in_file: set[str] = set()
            for task in tasks_list:
                tid = task.get("id") if isinstance(task, dict) else None
                if isinstance(tid, str) and tid and tid not in seen_in_file:
                    seen_in_file.add(tid)
                    task_id_owners.setdefault(tid, []).append(pf)

    for slug_val, owners in slug_owners.items():
        if len(owners) > 1:
            for pf in owners:
                others = ", ".join(o.path.name for o in owners if o.path != pf.path)
                pf.errors.append(f"Slug '{slug_val}' is already used by {others}.")

    for code_val, owners in code_owners.items():
        if len(owners) > 1:
            for pf in owners:
                others = ", ".join(o.path.name for o in owners if o.path != pf.path)
                pf.errors.append(f"project_code '{code_val}' is already used by {others}.")

    for old_slug, owners in former_owners.items():
        if old_slug in slug_owners:
            current_owners = slug_owners[old_slug]
            for pf in owners:
                others = ", ".join(o.path.name for o in current_owners if o.path != pf.path)
                if others:
                    pf.errors.append(f"'formerly' entry '{old_slug}' is the current slug of {others}.")
        if len(owners) > 1:
            for pf in owners:
                others = ", ".join(o.path.name for o in owners if o.path != pf.path)
                pf.errors.append(f"'formerly' entry '{old_slug}' is also claimed by {others}.")

    for tid, owners in task_id_owners.items():
        if len(owners) > 1:
            for pf in owners:
                others = ", ".join(o.path.name for o in owners if o.path != pf.path)
                pf.errors.append(f"Task id '{tid}' is already used by {others}.")

    # Report collisions with valid projects on invalid files ONLY (never tainting valid projects).
    for pf in invalid_files:
        if not isinstance(pf.data, dict) or not pf.data:
            continue
        if pf.slug and pf.slug in slug_owners:
            others = ", ".join(o.path.name for o in slug_owners[pf.slug] if o.path != pf.path)
            if others:
                pf.errors.append(f"Slug '{pf.slug}' is already used by {others}.")
        pcode = pf.data.get("project_code")
        if isinstance(pcode, str) and pcode.strip() and pcode.strip() in code_owners:
            others = ", ".join(o.path.name for o in code_owners[pcode.strip()] if o.path != pf.path)
            if others:
                pf.errors.append(f"project_code '{pcode.strip()}' is already used by {others}.")
        tasks_list = pf.data.get("tasks", [])
        if isinstance(tasks_list, list):
            for task in tasks_list:
                tid = task.get("id") if isinstance(task, dict) else None
                if isinstance(tid, str) and tid in task_id_owners:
                    others = ", ".join(o.path.name for o in task_id_owners[tid] if o.path != pf.path)
                    if others:
                        pf.errors.append(f"Task id '{tid}' is already used by {others}.")
    return files


def project_mission_id(slug: str) -> str:
    return f"{PROJECT_ID_PREFIX}{slug}"


def former_slugs(data: Any) -> list[str]:
    """Earlier slugs of a project, as listed under ``formerly`` (invalid entries are ignored)."""
    raw = data.get("formerly") if isinstance(data, dict) else None
    if not isinstance(raw, list):
        return []
    return [x for x in raw if isinstance(x, str) and SLUG_RE.match(x) and len(x) <= 64]


def files_already_accepted(db: Any, directory: Path | None = None) -> bool:
    """Has a sync already accepted every project file exactly as it is on disk now?"""
    root = directory or default_projects_dir()
    if not root.is_dir():
        return False
    state = _fingerprint_int(files_fingerprint(root))
    try:
        with db.read() as conn:
            row = conn.execute("SELECT version FROM seed_state WHERE key = ?", (FILES_STATE_KEY,)).fetchone()
    except Exception:  # an unreadable state table only costs a full validation
        return False
    return row is not None and int(row["version"]) == state


_HEADERS: dict[str, tuple[str, list[dict[str, Any]]]] = {}


_HEADER_KEYS = ("slug", "formerly", "project_code", "title", "status", "methodology_code")


def _read_header_fields(path: Path) -> dict[str, Any]:
    """Read top-level header metadata without parsing 19 MB ``tasks`` arrays.

    Handles metadata keys placed either before or after ``"tasks"`` by inspecting
    both the file head and a bounded tail window, falling back to full JSON parsing
    whenever header completeness cannot be proved.
    """
    try:
        size = path.stat().st_size
    except OSError:
        return {}
    if size >= _LARGE_FILE_HASH_THRESHOLD:
        try:
            with path.open("r", encoding="utf-8") as fh:
                head = fh.read(16384)
            marker = re.search(r'(?:,|\{)\s*"tasks"\s*:\s*\[', head)
            if marker is not None:
                if head[marker.start()] == "{":
                    prefix_dict: dict[str, Any] = {}
                else:
                    prefix = head[: marker.start()].rstrip() + "\n}"
                    parsed_prefix = json.loads(prefix)
                    if not isinstance(parsed_prefix, dict):
                        raise ValueError("prefix is not a JSON object")
                    prefix_dict = parsed_prefix

                tail_window = 65536
                with path.open("rb") as bfh:
                    seek_pos = max(0, size - tail_window)
                    bfh.seek(seek_pos)
                    raw_tail = bfh.read(tail_window)
                # Advance past any split UTF-8 continuation bytes at the window boundary.
                trim = 0
                while trim < len(raw_tail) and (raw_tail[trim] & 0xC0) == 0x80:
                    trim += 1
                tail = raw_tail[trim:].decode("utf-8", errors="ignore")

                core_keys = {"slug", "title", "status", "methodology_code"}
                suffix_dict: dict[str, Any] | None = None
                found_truncated_suffix = False
                for m in re.finditer(r"\]\s*,", tail):
                    try:
                        cand = json.loads("{" + tail[m.end() :])
                    except ValueError:
                        continue
                    if isinstance(cand, dict):
                        # If the match starts very near the beginning of a truncated tail,
                        # earlier top-level keys after "tasks" may lie before the window.
                        if seek_pos > 0 and m.start() < 4096:
                            found_truncated_suffix = True
                            suffix_dict = None
                        else:
                            suffix_dict = cand
                        break
                if (
                    suffix_dict is None
                    and not found_truncated_suffix
                    and core_keys.issubset(prefix_dict)
                    and re.search(r"\]\s*\}\s*$", tail)
                ):
                    suffix_dict = {}

                if suffix_dict is not None:
                    merged = {**prefix_dict, **suffix_dict}
                    if core_keys.issubset(merged):
                        return {k: merged.get(k) for k in _HEADER_KEYS}
        except (OSError, ValueError):
            pass
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: data.get(k) for k in _HEADER_KEYS} if isinstance(data, dict) else {}


def list_active_project_headers(directory: Path | None = None) -> list[dict[str, Any]]:
    """Return lightweight header dicts for all active enlisted projects sorted by sequential code (P1, P2, ...)."""
    root = directory or default_projects_dir()
    headers = _accepted_headers(root)
    active = [
        h
        for h in headers
        if isinstance(h, dict)
        and str(h.get("slug") or "").strip()
        and str(h.get("status") or "active").strip().lower() == "active"
    ]

    def _sort_key(item: dict[str, Any]) -> tuple[int, int, str]:
        raw_code = str(item.get("project_code") or "").strip().upper()
        m = PROJECT_CODE_RE.fullmatch(raw_code)
        if m:
            return (0, int(raw_code[1:]), str(item.get("slug") or ""))
        return (1, 999_999, str(item.get("slug") or ""))

    return sorted(active, key=_sort_key)


def _accepted_headers(root: Path) -> list[dict[str, Any]]:
    """The slug, earlier slugs and project code of every file, read without validating again."""
    key = str(root.resolve())
    state = files_fingerprint(root)
    cached = _HEADERS.get(key)
    if cached is not None and cached[0] == state:
        return cached[1]
    headers = [_read_header_fields(path) for path in _project_paths(root)]
    _HEADERS[key] = (state, headers)
    return headers


def _valid_headers(directory: Path | None, db: Any | None) -> list[dict[str, Any]]:
    root = directory or default_projects_dir()
    if db is not None and files_already_accepted(db, root):
        return _accepted_headers(root)
    return [pf.data for pf in load_project_files(root) if not pf.errors and pf.slug]


def slug_aliases(directory: Path | None = None, *, db: Any | None = None) -> dict[str, str]:
    """Map every earlier slug to the project's current slug, so old links keep working.

    With ``db``, files the hub has already accepted are read without being validated again.
    """
    out: dict[str, str] = {}
    for data in _valid_headers(directory, db):
        slug = data.get("slug")
        if not isinstance(slug, str) or not slug:
            continue
        for old in former_slugs(data):
            out.setdefault(old, slug)
    return out


def project_codes_by_slug(directory: Path | None = None, *, db: Any | None = None) -> dict[str, str]:
    """Map every project slug to its sequential public project code (P1, P2, P3, ...)."""
    out = dict(CANONICAL_PROJECT_CODES)
    for data in _valid_headers(directory, db):
        slug, code = data.get("slug"), data.get("project_code")
        if isinstance(slug, str) and slug and isinstance(code, str) and PROJECT_CODE_RE.fullmatch(code.strip()):
            out[slug] = code.strip()
    return out


def _rename_project(conn: Any, old_slug: str, new_slug: str) -> bool:
    """Move a project's record from ``old_slug`` to ``new_slug``, keeping its tasks and findings.

    ``missions.id`` is referenced by tasks, findings and evidence artifacts, so the row is copied
    under the new key, the children are repointed (including ``project_slug``/``mission_slug``
    inside ``tasks.payload_json`` so active leases are not reset on sync), and the old row is
    removed, all inside the caller's transaction.

    The column list comes from the row itself. A catalogue lookup would depend on which schema
    the tables sit in (on PostgreSQL they need not be in ``current_schema()``), and this runs
    once, on the live database, at deploy.
    """
    from aiwatchdogs.hub.database import dumps_json

    old_id, new_id = project_mission_id(old_slug), project_mission_id(new_slug)
    old_row = conn.execute("SELECT * FROM missions WHERE id = ?", (old_id,)).fetchone()
    if old_row is None:
        return False
    if conn.execute("SELECT id FROM missions WHERE id = ? OR slug = ?", (new_id, new_slug)).fetchone() is not None:
        return False  # the new project already exists; never merge two records
    copied = [str(c) for c in old_row.keys() if c not in ("id", "slug")]
    if not copied or not all(_COLUMN_NAME_RE.fullmatch(c) for c in copied):
        # Fail the whole sync (its transaction rolls back) rather than leave a project half moved.
        raise RuntimeError(f"Cannot rename project '{old_slug}': unexpected columns in its record.")
    col_sql = ", ".join(copied)
    conn.execute(
        f"INSERT INTO missions (id, slug, {col_sql}) SELECT ?, ?, {col_sql} FROM missions WHERE id = ?",
        (new_id, new_slug, old_id),
    )
    for table in ("tasks", "findings"):
        conn.execute(
            f"UPDATE {table} SET mission_id = ?, mission_slug = ? WHERE mission_id = ?",
            (new_id, new_slug, old_id),
        )
    # Keep project_slug / mission_slug inside tasks.payload_json aligned with new_slug so the
    # sync pass right after rename does not see a spurious payload diff and reset active leases.
    task_payload_rows = conn.execute(
        "SELECT id, payload_json FROM tasks WHERE mission_id = ?",
        (new_id,),
    ).fetchall()
    payload_updates: list[tuple[str, str]] = []
    for trow in task_payload_rows:
        raw_pj = trow["payload_json"]
        if not isinstance(raw_pj, str) or not raw_pj.strip():
            continue
        try:
            pobj = json.loads(raw_pj)
        except (ValueError, TypeError):
            continue
        if not isinstance(pobj, dict):
            continue
        changed = False
        if pobj.get("project_slug") == old_slug:
            pobj["project_slug"] = new_slug
            changed = True
        if pobj.get("mission_slug") == old_slug:
            pobj["mission_slug"] = new_slug
            changed = True
        if changed:
            payload_updates.append((dumps_json(pobj), str(trow["id"])))
    if payload_updates:
        conn.executemany(
            "UPDATE tasks SET payload_json = ? WHERE id = ?",
            payload_updates,
        )
    conn.execute("UPDATE evidence_artifacts SET mission_id = ? WHERE mission_id = ?", (new_id, old_id))
    conn.execute("UPDATE whispers SET mission_slug = ? WHERE mission_slug = ?", (new_slug, old_slug))
    conn.execute("DELETE FROM missions WHERE id = ?", (old_id,))
    return True


def project_task_id(task_id: str) -> str:
    return f"prj-{task_id}"


SYNC_LOGIC_VERSION = 3


def _fingerprint(
    files: list[ProjectFile],
    *,
    invalid_present_ids: set[str] | None = None,
) -> int:
    digest = hashlib.sha256()
    digest.update(f"sync-v{SYNC_LOGIC_VERSION}:".encode())
    for pf in files:
        digest.update(pf.path.name.encode())
        digest.update(json.dumps(pf.data, sort_keys=True).encode())
    if invalid_present_ids:
        digest.update(b":invalid-present:")
        for mid in sorted(invalid_present_ids):
            digest.update(mid.encode())
            digest.update(b"\x00")
    return _fingerprint_int(digest.hexdigest())


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _ub_line_stage(ub: dict[str, Any], line: dict[str, Any]) -> str:
    """Distinguish BE-vs-RE (``revised_vs_budget_estimate``) from Actuals-vs-BE (``actual_vs_budget_estimate``)."""
    explicit = str(line.get("stage") or ub.get("stage") or ub.get("comparison") or "").strip().lower()
    if explicit:
        return explicit
    if ub.get("actuals_document") is not None and line.get("actuals") is not None:
        return "actual_vs_budget_estimate"
    return "revised_vs_budget_estimate"


def _ub_line_keys(payload_obj: Any) -> set[tuple[str, str, str, str]]:
    """Extract canonical ``(financial_year, demand_no, line_key, stage)`` tuples from a UB1 payload."""
    if not isinstance(payload_obj, dict):
        return set()
    ctx = payload_obj.get("context")
    if not isinstance(ctx, dict):
        return set()
    ub = ctx.get("union_budget")
    if not isinstance(ub, dict):
        return set()
    fy = str(ub.get("financial_year") or "").strip()
    est_doc = ub.get("estimates_document")
    demand = str(est_doc.get("demand_no") if isinstance(est_doc, dict) else "").strip()
    lines = ub.get("lines")
    if not isinstance(lines, list):
        return set()
    keys: set[tuple[str, str, str, str]] = set()
    for line in lines:
        if not isinstance(line, dict):
            continue
        lkey = str(line.get("key") or "").strip()
        if lkey:
            keys.add((fy, demand, lkey, _ub_line_stage(ub, line)))
    return keys


def _filter_completed_ub_payload(
    payload: dict[str, Any],
    completed_ub_keys: set[tuple[str, str, str, str]],
) -> tuple[dict[str, Any], bool]:
    """Remove UB1 budget lines already completed at the same comparison stage.

    Returns ``(updated_payload, has_remaining_lines)``.
    """
    if not completed_ub_keys:
        return payload, True
    new_keys = _ub_line_keys(payload)
    if not new_keys or not (new_keys & completed_ub_keys):
        return payload, True
    ub_ctx = payload["context"]["union_budget"]
    fy = str(ub_ctx.get("financial_year") or "").strip()
    est_doc = ub_ctx.get("estimates_document")
    demand = str(est_doc.get("demand_no") if isinstance(est_doc, dict) else "").strip()
    remaining_lines = [
        line
        for line in ub_ctx.get("lines", [])
        if not isinstance(line, dict)
        or not str(line.get("key") or "").strip()
        or (fy, demand, str(line.get("key") or "").strip(), _ub_line_stage(ub_ctx, line)) not in completed_ub_keys
    ]
    if not remaining_lines:
        return payload, False
    updated = dict(payload)
    updated["context"] = dict(
        payload["context"],
        union_budget=dict(ub_ctx, lines=remaining_lines),
    )
    return updated, True


def _invalid_present_mission_ids(files: list[ProjectFile]) -> set[str]:
    """Return mission IDs for project files present on disk that failed validation (never archive them)."""
    ids: set[str] = set()
    for pf in files:
        if not pf.errors:
            continue
        stem = pf.path.stem
        if stem and SLUG_RE.match(stem):
            ids.add(project_mission_id(stem))
        if isinstance(pf.data, dict):
            slug_val = pf.data.get("slug")
            if isinstance(slug_val, str) and SLUG_RE.match(slug_val):
                ids.add(project_mission_id(slug_val))
            for old in former_slugs(pf.data):
                ids.add(project_mission_id(old))
    return ids


def _recount_mission_tasks(conn: Any, mid: str) -> None:
    cnt = conn.execute(
        "SELECT COUNT(*) AS c FROM tasks WHERE mission_id = ? "
        "AND task_type != 'peer_verify' AND status != 'retired'",
        (mid,),
    ).fetchone()
    done_cnt = conn.execute(
        "SELECT COUNT(*) AS c FROM tasks WHERE mission_id = ? "
        "AND task_type != 'peer_verify' AND status = 'completed'",
        (mid,),
    ).fetchone()
    conn.execute(
        "UPDATE missions SET total_tasks = ?, completed_tasks = ? WHERE id = ?",
        (int(cnt["c"]), int(done_cnt["c"]), mid),
    )


def _run_sync_in_tx(
    conn: Any,
    *,
    db: Any,
    valid: list[ProjectFile],
    skipped: list[dict[str, Any]],
    fingerprint: int,
    allow_archive_all: bool,
    files_state: int | None = None,
    invalid_present_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Apply all curated project upserts using bulk reads + batched executemany writes."""
    from aiwatchdogs.hub.database import dumps_json

    # Re-check fingerprint after acquiring advisory lock to prevent redundant cold-start writes.
    locked_row = conn.execute("SELECT version FROM seed_state WHERE key = ?", (SYNC_STATE_KEY,)).fetchone()
    if locked_row is not None and int(locked_row["version"]) == fingerprint:
        _record_files_state(conn, files_state if not skipped else None, _utc_now_iso())
        return {"synced": 0, "skipped": skipped, "changed": False}

    now = _utc_now_iso()
    is_pg = bool(getattr(db, "is_postgres", False))

    # Phase 1: Rename legacy slugs and upsert all mission headers BEFORE inspecting task ownership
    # across missions (so renames and cross-project task moves are order-independent).
    active_valid_mids: set[str] = set()
    manifest_owner_by_tid: dict[str, str] = {}
    for pf in valid:
        d = pf.data
        priority = d.get("priority", DEFAULT_PRIORITY)
        for old_slug in former_slugs(d):
            _rename_project(conn, old_slug, d["slug"])
        mid = project_mission_id(d["slug"])
        active_valid_mids.add(mid)
        posted = d["posted_by"]
        tasks = d.get("tasks", [])
        for t in tasks:
            manifest_owner_by_tid[project_task_id(t["id"])] = mid
        methodology = str(d.get("methodology_code") or (tasks[0].get("methodology_code") if tasks else "") or "")
        qty = str(tasks[0].get("financial_quantity_type", "")) if tasks else ""
        status = d.get("status", "active")
        conn.execute(
            """
            INSERT INTO missions (
                id, slug, title, description, pillar, methodology_code,
                jurisdiction, ministry_or_authority, statutory_anchors_json,
                source_ids_json, sample_dataset_path, data_mode, status,
                priority, total_tasks, completed_tasks, verified_findings_count,
                cleared_count, cleared_findings_count, unevaluable_count,
                monetary_audited_inr, monetary_unit, financial_quantity_type, created_at,
                posted_by_name, posted_by_handle, posted_by_url, project_sources_json,
                project_scope_json, enlisted_pr_url, planned_tasks_json, is_community_project
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', '', 'live_public', ?, ?, ?, 0, 0, 0, 0, 0, 0.0,
                      'inr', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            ON CONFLICT(id) DO UPDATE SET
                title = excluded.title,
                description = excluded.description,
                pillar = excluded.pillar,
                methodology_code = excluded.methodology_code,
                jurisdiction = excluded.jurisdiction,
                ministry_or_authority = excluded.ministry_or_authority,
                statutory_anchors_json = excluded.statutory_anchors_json,
                status = excluded.status,
                priority = excluded.priority,
                financial_quantity_type = excluded.financial_quantity_type,
                posted_by_name = excluded.posted_by_name,
                posted_by_handle = excluded.posted_by_handle,
                posted_by_url = excluded.posted_by_url,
                project_sources_json = excluded.project_sources_json,
                project_scope_json = excluded.project_scope_json,
                enlisted_pr_url = excluded.enlisted_pr_url,
                planned_tasks_json = excluded.planned_tasks_json,
                is_community_project = 1
            """,
            (
                mid,
                d["slug"],
                d["title"].strip(),
                d["summary"].strip(),
                d["pillar"],
                methodology,
                d["jurisdiction"],
                d["authority"],
                dumps_json(d.get("statutory_anchors", [])),
                status,
                priority,
                len(tasks),
                qty,
                now,
                str(posted.get("name", "")).strip(),
                str(posted.get("handle", "") or "").strip(),
                str(posted.get("url", "") or "").strip(),
                dumps_json(d.get("sources", [])),
                dumps_json({"scope": d.get("scope", []), "out_of_scope": d.get("out_of_scope", [])}),
                str(d.get("enlisted_pr_url", "") or ""),
                dumps_json(
                    [
                        {k: p[k] for k in ("title", "type", "estimated_tokens", "estimate_basis")}
                        for p in d.get("planned_tasks", [])
                    ]
                ),
            ),
        )

    # Detect existing task ID owners across ALL missions (chunked to stay well under SQLite's 999-var limit).
    global_existing_by_tid: dict[str, dict[str, Any]] = {}
    all_manifest_tids = list(manifest_owner_by_tid.keys())
    for idx in range(0, len(all_manifest_tids), 200):
        chunk = all_manifest_tids[idx : idx + 200]
        ph = ",".join("?" for _ in chunk)
        lock_clause = " FOR UPDATE" if is_pg else ""
        rows_global = conn.execute(
            f"SELECT id, mission_id, mission_slug, status, task_type, payload_json "
            f"FROM tasks WHERE id IN ({ph}){lock_clause}",
            tuple(chunk),
        ).fetchall()
        for grow in rows_global:
            global_existing_by_tid[str(grow["id"])] = {
                "id": str(grow["id"]),
                "mission_id": str(grow["mission_id"]),
                "mission_slug": str(grow["mission_slug"] or ""),
                "status": str(grow["status"] or ""),
                "task_type": str(grow["task_type"] or ""),
                "payload_json": grow["payload_json"],
            }

    recount_extra_mids: set[str] = set()
    task_conflicts: list[dict[str, Any]] = []

    # Phase 2: Lock and sync each project's tasks.
    for pf in valid:
        d = pf.data
        mid = project_mission_id(d["slug"])
        tasks = d.get("tasks", [])
        methodology = str(d.get("methodology_code") or (tasks[0].get("methodology_code") if tasks else "") or "")

        # Acquire row locks BEFORE any task reads/mutations on Postgres.
        if is_pg:
            conn.execute("SELECT id FROM missions WHERE id = ? FOR UPDATE", (mid,))
            conn.execute("SELECT id FROM tasks WHERE mission_id = ? FOR UPDATE", (mid,))

        # Bulk-load existing tasks for this mission in 1 query instead of N per-task SELECTs.
        existing_rows = conn.execute(
            """
            SELECT id, status, task_type, title, instructions, payload_json, methodology_code,
                   dataset_key, financial_quantity_type, work_type, estimated_tokens, estimate_basis
            FROM tasks WHERE mission_id = ?
            """,
            (mid,),
        ).fetchall()
        existing_by_id: dict[str, Any] = {}
        existing_pv_by_key: dict[str, list[tuple[Any, Any]]] = {}
        completed_ub_keys: set[tuple[str, str, str, str]] = set()
        for erow in existing_rows:
            if erow["task_type"] == "peer_verify":
                dkey = str(erow["dataset_key"] or "")
                existing_pv_by_key.setdefault(dkey, []).append(
                    (erow["estimated_tokens"], erow["estimate_basis"])
                )
            elif _is_hub_spawned_task(str(erow["id"]), erow["payload_json"]):
                continue
            else:
                existing_by_id[str(erow["id"])] = erow
                if erow["status"] == "completed" and str(erow["methodology_code"] or "") == "UB1":
                    try:
                        existing_payload = json.loads(str(erow["payload_json"] or "{}"))
                    except (ValueError, TypeError):
                        existing_payload = None
                    completed_ub_keys.update(_ub_line_keys(existing_payload))

        to_insert: list[tuple[Any, ...]] = []
        to_update_queued: list[tuple[Any, ...]] = []
        to_reset_claimed: list[tuple[Any, ...]] = []
        reset_claimed_ids: list[str] = []
        to_update_leased_metadata: list[tuple[Any, ...]] = []
        to_update_estimates: list[tuple[Any, ...]] = []
        to_update_pv: list[tuple[Any, ...]] = []
        seen_pv_keys: set[str] = set()
        keep_ids: set[str] = set()

        for task in tasks:
            tid = project_task_id(task["id"])
            code = task.get("methodology_code", methodology)
            task_type = "anomaly_scan"
            default_wt = (
                "find_sources"
                if code == SWARM_DISCOVERY_METHODOLOGY
                else "extract_data"
                if code == READING_EXTRACTION_METHODOLOGY
                else "cross_check"
                if code == SWARM_CROSS_CHECK_METHODOLOGY
                else DEFAULT_WORK_TYPE
            )
            work_type = task.get("type", default_wt)
            est_tokens = task["estimated_tokens"]
            est_basis = task["estimate_basis"]
            payload = dict(task["payload"])
            payload.setdefault("methodology_code", code)
            payload.setdefault("dataset_key", task["dataset_key"])
            payload.setdefault("financial_quantity_type", task["financial_quantity_type"])
            payload.setdefault(
                "dataset_url",
                payload.get("retrieval_url") or payload.get("source_landing_page", ""),
            )
            payload.setdefault("source_url", payload.get("source_landing_page", ""))
            payload.setdefault("is_demo_sample", False)
            payload["project_slug"] = d["slug"]
            payload_str = dumps_json(payload)

            existing = existing_by_id.get(tid)

            # Detect tasks moved between project files (existing under another mission in DB).
            if existing is None and tid in global_existing_by_tid and global_existing_by_tid[tid]["mission_id"] != mid:
                foreign = global_existing_by_tid[tid]
                owner_mid = foreign["mission_id"]
                owner_slug = foreign["mission_slug"]
                owner_status = foreign["status"]
                owner_is_inactive = owner_mid not in active_valid_mids
                eligible_transfer = (owner_status in ("queued", "retired")) or owner_is_inactive
                if eligible_transfer:
                    if owner_status == "completed":
                        # Preserve completed audit history when adopting a task from an archived/removed project.
                        conn.execute(
                            "UPDATE tasks SET mission_id = ?, mission_slug = ?, work_type = ?, "
                            "estimated_tokens = ?, estimate_basis = ?, updated_at = ? WHERE id = ?",
                            (mid, d["slug"], work_type, est_tokens, est_basis, now, tid),
                        )
                        conn.execute(
                            "UPDATE findings SET mission_id = ?, mission_slug = ? WHERE task_id = ?",
                            (mid, d["slug"], tid),
                        )
                    else:
                        if code == "UB1" and completed_ub_keys:
                            filtered_pl, has_rem = _filter_completed_ub_payload(payload, completed_ub_keys)
                            if not has_rem:
                                continue
                            payload = filtered_pl
                            payload_str = dumps_json(payload)
                        conn.execute("UPDATE agents SET current_task_id = NULL WHERE current_task_id = ?", (tid,))
                        conn.execute(
                            """
                            UPDATE tasks SET mission_id = ?, mission_slug = ?, methodology_code = ?,
                                task_type = ?, title = ?, instructions = ?, payload_json = ?,
                                dataset_key = ?, financial_quantity_type = ?, work_type = ?,
                                estimated_tokens = ?, estimate_basis = ?, status = 'queued',
                                claimed_by_agent_id = NULL, claimed_by_handle = NULL, lease_id = NULL,
                                claim_request_id = NULL, lease_started_at = NULL, lease_expires_at = NULL,
                                available_at = NULL, retry_count = 0, progress_pct = 0,
                                output_json = NULL, settlement_idempotency_key = NULL,
                                settlement_response_json = NULL, updated_at = ?
                            WHERE id = ?
                            """,
                            (
                                mid,
                                d["slug"],
                                code,
                                task_type,
                                task["title"],
                                task["instructions"],
                                payload_str,
                                task["dataset_key"],
                                task["financial_quantity_type"],
                                work_type,
                                est_tokens,
                                est_basis,
                                now,
                                tid,
                            ),
                        )
                    foreign["mission_id"] = mid
                    foreign["mission_slug"] = d["slug"]
                    recount_extra_mids.add(owner_mid)
                    keep_ids.add(tid)
                else:
                    msg = (
                        f"Task '{tid}' listed in project '{d['slug']}' is already owned by active "
                        f"project '{owner_slug}' with status '{owner_status}' and was not transferred."
                    )
                    logger.warning(msg)
                    task_conflicts.append(
                        {
                            "task_id": tid,
                            "target_project": d["slug"],
                            "owner_project": owner_slug,
                            "owner_status": owner_status,
                            "message": msg,
                        }
                    )
                dkey = str(task["dataset_key"])
                if dkey not in seen_pv_keys and dkey in existing_pv_by_key:
                    seen_pv_keys.add(dkey)
                    if any(tok != est_tokens or basis != PEER_ESTIMATE_BASIS for tok, basis in existing_pv_by_key[dkey]):
                        to_update_pv.append((est_tokens, PEER_ESTIMATE_BASIS, mid, dkey))
                continue

            # Filter already-completed UB1 lines (at matching comparison stage) for BOTH new inserts
            # AND queued/unfinished updates so sync never restores an already-audited budget line.
            if (
                code == "UB1"
                and completed_ub_keys
                and (existing is None or existing["status"] not in ("completed", "retired"))
            ):
                filtered_pl, has_remaining = _filter_completed_ub_payload(payload, completed_ub_keys)
                if not has_remaining:
                    # Omit from keep_ids so any existing queued copy whose lines are all completed is retired.
                    continue
                payload = filtered_pl
                payload_str = dumps_json(payload)

            keep_ids.add(tid)

            if existing is None:
                to_insert.append(
                    (
                        tid,
                        mid,
                        d["slug"],
                        code,
                        task_type,
                        task["title"],
                        task["instructions"],
                        payload_str,
                        task["dataset_key"],
                        task["financial_quantity_type"],
                        work_type,
                        est_tokens,
                        est_basis,
                        now,
                        now,
                    )
                )
            elif existing["status"] == "queued":
                if (
                    existing["title"] != task["title"]
                    or existing["instructions"] != task["instructions"]
                    or existing["payload_json"] != payload_str
                    or existing["methodology_code"] != code
                    or existing["task_type"] != task_type
                    or existing["dataset_key"] != task["dataset_key"]
                    or existing["financial_quantity_type"] != task["financial_quantity_type"]
                    or existing["work_type"] != work_type
                    or existing["estimated_tokens"] != est_tokens
                    or existing["estimate_basis"] != est_basis
                ):
                    to_update_queued.append(
                        (
                            task["title"],
                            task["instructions"],
                            payload_str,
                            code,
                            task_type,
                            task["dataset_key"],
                            task["financial_quantity_type"],
                            work_type,
                            est_tokens,
                            est_basis,
                            now,
                            tid,
                        )
                    )
            elif existing["status"] in ("completed", "retired"):
                if (
                    existing["work_type"] != work_type
                    or existing["estimated_tokens"] != est_tokens
                    or existing["estimate_basis"] != est_basis
                ):
                    to_update_estimates.append((work_type, est_tokens, est_basis, tid))
            else:
                # Active claimed / parked task: reset lease on payload or execution-contract change;
                # otherwise update instructions/title/estimates in place without breaking active lease integrity.
                if (
                    existing["payload_json"] != payload_str
                    or existing["methodology_code"] != code
                    or existing["task_type"] != task_type
                    or existing["dataset_key"] != task["dataset_key"]
                    or existing["financial_quantity_type"] != task["financial_quantity_type"]
                ):
                    reset_claimed_ids.append(tid)
                    to_reset_claimed.append(
                        (
                            task["title"],
                            task["instructions"],
                            payload_str,
                            code,
                            task_type,
                            task["dataset_key"],
                            task["financial_quantity_type"],
                            work_type,
                            est_tokens,
                            est_basis,
                            now,
                            tid,
                        )
                    )
                elif (
                    existing["title"] != task["title"]
                    or existing["instructions"] != task["instructions"]
                    or existing["work_type"] != work_type
                    or existing["estimated_tokens"] != est_tokens
                    or existing["estimate_basis"] != est_basis
                ):
                    to_update_leased_metadata.append(
                        (
                            task["title"],
                            task["instructions"],
                            work_type,
                            est_tokens,
                            est_basis,
                            now,
                            tid,
                        )
                    )

            dkey = str(task["dataset_key"])
            if dkey not in seen_pv_keys and dkey in existing_pv_by_key:
                seen_pv_keys.add(dkey)
                if any(tok != est_tokens or basis != PEER_ESTIMATE_BASIS for tok, basis in existing_pv_by_key[dkey]):
                    to_update_pv.append((est_tokens, PEER_ESTIMATE_BASIS, mid, dkey))

        if to_insert:
            conn.executemany(
                """
                INSERT INTO tasks (
                    id, mission_id, mission_slug, methodology_code, task_type,
                    title, instructions, payload_json, target_finding_id,
                    excluded_handles_json, status, dataset_key, financial_quantity_type,
                    work_type, estimated_tokens, estimate_basis, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, '[]', 'queued', ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO NOTHING
                """,
                to_insert,
            )
        if to_update_queued:
            conn.executemany(
                """
                UPDATE tasks SET title = ?, instructions = ?, payload_json = ?, methodology_code = ?, task_type = ?,
                    dataset_key = ?, financial_quantity_type = ?, work_type = ?, estimated_tokens = ?,
                    estimate_basis = ?, available_at = NULL, retry_count = 0, updated_at = ?
                WHERE id = ? AND status = 'queued'
                """,
                to_update_queued,
            )
        if to_reset_claimed:
            for idx in range(0, len(reset_claimed_ids), 200):
                chunk = reset_claimed_ids[idx : idx + 200]
                ph = ",".join("?" for _ in chunk)
                conn.execute(
                    f"UPDATE agents SET current_task_id = NULL WHERE current_task_id IN ({ph})",
                    tuple(chunk),
                )
            conn.executemany(
                """
                UPDATE tasks SET title = ?, instructions = ?, payload_json = ?, methodology_code = ?, task_type = ?,
                    dataset_key = ?, financial_quantity_type = ?, work_type = ?, estimated_tokens = ?,
                    estimate_basis = ?, status = 'queued', claimed_by_agent_id = NULL,
                    claimed_by_handle = NULL, lease_id = NULL, claim_request_id = NULL, lease_started_at = NULL,
                    lease_expires_at = NULL, available_at = NULL, retry_count = 0, progress_pct = 0,
                    output_json = NULL, settlement_idempotency_key = NULL, settlement_response_json = NULL,
                    updated_at = ?
                WHERE id = ? AND status NOT IN ('completed', 'retired')
                """,
                to_reset_claimed,
            )
        if to_update_leased_metadata:
            conn.executemany(
                """
                UPDATE tasks SET title = ?, instructions = ?, work_type = ?, estimated_tokens = ?,
                    estimate_basis = ?, updated_at = ?
                WHERE id = ? AND status NOT IN ('completed', 'retired')
                """,
                to_update_leased_metadata,
            )
        if to_update_estimates:
            conn.executemany(
                "UPDATE tasks SET work_type = ?, estimated_tokens = ?, estimate_basis = ? WHERE id = ?",
                to_update_estimates,
            )
        if to_update_pv:
            conn.executemany(
                "UPDATE tasks SET estimated_tokens = ?, estimate_basis = ? "
                "WHERE mission_id = ? AND dataset_key = ? AND task_type = 'peer_verify'",
                to_update_pv,
            )

        # Retire all superseded non-completed primary tasks (including active claimed/parked leases
        # whose underlying manifests were removed/replaced), while strictly preserving completed
        # work, peer_verify history, Hub-spawned tasks, tasks claimed by another active manifest,
        # and any task referenced by findings.
        existing_unfinished = conn.execute(
            "SELECT id, payload_json FROM tasks WHERE mission_id = ? AND status != 'completed' "
            "AND status != 'retired' AND completed_at IS NULL AND task_type != 'peer_verify'",
            (mid,),
        ).fetchall()
        obsolete_ids = [
            str(r["id"])
            for r in existing_unfinished
            if str(r["id"]) not in keep_ids
            and not _is_hub_spawned_task(str(r["id"]), r["payload_json"])
            and manifest_owner_by_tid.get(str(r["id"])) in (None, mid)
        ]
        for idx in range(0, len(obsolete_ids), 200):
            chunk = obsolete_ids[idx : idx + 200]
            ph = ",".join("?" for _ in chunk)
            # Unblock any volunteer agent currently holding a superseded lease.
            conn.execute(
                f"UPDATE agents SET current_task_id = NULL WHERE current_task_id IN ({ph})",
                tuple(chunk),
            )
            # Preserve tasks referenced by findings as 'retired' so FK constraints never fail
            # and expired/released leases can never return to the live queue.
            referenced = {
                str(r["task_id"])
                for r in conn.execute(
                    f"SELECT DISTINCT task_id FROM findings WHERE task_id IN ({ph})",
                    tuple(chunk),
                ).fetchall()
                if r["task_id"] is not None
            }
            retire_only = [tid for tid in chunk if tid in referenced]
            deletable = [tid for tid in chunk if tid not in referenced]
            if retire_only:
                rph = ",".join("?" for _ in retire_only)
                conn.execute(
                    f"UPDATE tasks SET status = 'retired', claimed_by_agent_id = NULL, "
                    f"claimed_by_handle = NULL, lease_id = NULL, claim_request_id = NULL, lease_started_at = NULL, "
                    f"lease_expires_at = NULL, available_at = NULL, updated_at = ? "
                    f"WHERE mission_id = ? AND status != 'completed' AND completed_at IS NULL "
                    f"AND task_type != 'peer_verify' AND id IN ({rph})",
                    (now, mid, *retire_only),
                )
            if deletable:
                dph = ",".join("?" for _ in deletable)
                conn.execute(
                    f"DELETE FROM tasks WHERE mission_id = ? AND status != 'completed' "
                    f"AND completed_at IS NULL AND task_type != 'peer_verify' "
                    f"AND id IN ({dph})",
                    (mid, *deletable),
                )
        _recount_mission_tasks(conn, mid)

    for extra_mid in sorted(recount_extra_mids - active_valid_mids):
        _recount_mission_tasks(conn, extra_mid)

    # A project whose file was genuinely REMOVED from the repository is archived (its record stays).
    # Files that exist on disk but failed validation are NEVER archived, preserving their last working copy.
    preserved_ids = set(active_valid_mids) | set(invalid_present_ids or ())
    if preserved_ids:
        existing_live_mids = [
            str(r["id"])
            for r in conn.execute(
                "SELECT id FROM missions WHERE is_community_project = 1 AND status != 'archived'"
            ).fetchall()
        ]
        to_archive = [m_id for m_id in existing_live_mids if m_id not in preserved_ids]
        for idx in range(0, len(to_archive), 200):
            chunk = to_archive[idx : idx + 200]
            ph = ",".join("?" for _ in chunk)
            conn.execute(
                f"UPDATE missions SET status = 'archived' "
                f"WHERE is_community_project = 1 AND id IN ({ph})",
                tuple(chunk),
            )
    elif allow_archive_all:
        conn.execute("UPDATE missions SET status = 'archived' WHERE is_community_project = 1")

    conn.execute(
        """
        INSERT INTO seed_state (key, version, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET version = excluded.version, updated_at = excluded.updated_at
        """,
        (SYNC_STATE_KEY, fingerprint, now),
    )
    _record_files_state(conn, files_state if not skipped else None, now)
    result: dict[str, Any] = {"synced": len(valid), "skipped": skipped, "changed": True}
    if task_conflicts:
        result["task_conflicts"] = task_conflicts
        result["warning"] = "; ".join(c["message"] for c in task_conflicts)
    return result


def _record_files_state(conn: Any, files_state: int | None, now: str) -> None:
    """Remember that these exact files were all accepted (or forget it when one was skipped)."""
    if files_state is None:
        conn.execute("DELETE FROM seed_state WHERE key = ?", (FILES_STATE_KEY,))
        return
    conn.execute(
        """
        INSERT INTO seed_state (key, version, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET version = excluded.version, updated_at = excluded.updated_at
        """,
        (FILES_STATE_KEY, files_state, now),
    )


def _acquire_pg_sync_lock(conn: Any, lock_key: int) -> bool:
    lock_row = conn.execute(f"SELECT pg_try_advisory_xact_lock({lock_key}) AS acquired").fetchone()
    if isinstance(lock_row, dict):
        return bool(lock_row.get("acquired"))
    if lock_row is not None:
        return bool(lock_row[0])
    return False


def sync_projects(
    db: Any,
    directory: Path | None = None,
    *,
    allow_archive_all: bool = False,
    lock_wait_seconds: float = 15.0,
) -> dict[str, Any]:
    """Upsert valid project files into ``missions``/``tasks``. Invalid files are skipped, never half-loaded.

    Runs on every hub start; it is a no-op when the project files are unchanged.
    Existing task execution history is preserved: only queued tasks are refreshed.
    Fails closed (does not archive live projects) if the projects directory is missing or yields
    zero valid files when community projects already exist unless ``allow_archive_all=True``.
    """
    from aiwatchdogs.hub.database import PG_PROJECT_SYNC_ADVISORY_LOCK_KEY

    root = directory or default_projects_dir()
    if not root.is_dir():
        return {"synced": 0, "skipped": [], "changed": False, "warning": f"Projects directory not found: {root}"}

    # Nothing on disk has changed since a sync accepted every file: no parsing, no validation.
    if files_already_accepted(db, root):
        return {"synced": 0, "skipped": [], "changed": False}
    files_state = _fingerprint_int(files_fingerprint(root))

    files = load_project_files(root)
    valid = [pf for pf in files if not pf.errors]
    skipped = [{"file": pf.path.name, "errors": pf.errors} for pf in files if pf.errors]
    invalid_present_ids = _invalid_present_mission_ids(files)
    fingerprint = _fingerprint(valid, invalid_present_ids=invalid_present_ids)
    is_pg = bool(getattr(db, "is_postgres", False))

    with db.read() as conn:
        row = conn.execute("SELECT version FROM seed_state WHERE key = ?", (SYNC_STATE_KEY,)).fetchone()
        unchanged = row is not None and int(row["version"]) == fingerprint
    if unchanged:
        if not skipped:
            # Record files_state strictly inside the advisory lock on Postgres to avoid racing another sync.
            with db.transaction(statement_timeout_ms=30_000, lock_timeout_ms=15_000) as conn:
                if not is_pg or _acquire_pg_sync_lock(conn, PG_PROJECT_SYNC_ADVISORY_LOCK_KEY):
                    locked_row = conn.execute(
                        "SELECT version FROM seed_state WHERE key = ?",
                        (SYNC_STATE_KEY,),
                    ).fetchone()
                    if locked_row is not None and int(locked_row["version"]) == fingerprint:
                        _record_files_state(conn, files_state, _utc_now_iso())
        return {"synced": 0, "skipped": skipped, "changed": False}

    with db.read() as conn:
        if not valid and not allow_archive_all:
            existing_active = conn.execute(
                "SELECT COUNT(*) AS c FROM missions WHERE is_community_project = 1 AND status != 'archived'"
            ).fetchone()
            if existing_active is not None and int(existing_active["c"]) > 0:
                return {
                    "synced": 0,
                    "skipped": skipped,
                    "changed": False,
                    "warning": "Refusing to archive active community projects when 0 valid project files were loaded.",
                }

    deadline = time.monotonic() + max(0.0, float(lock_wait_seconds))
    while True:
        with db.transaction(statement_timeout_ms=30_000, lock_timeout_ms=15_000) as conn:
            if is_pg:
                if _acquire_pg_sync_lock(conn, PG_PROJECT_SYNC_ADVISORY_LOCK_KEY):
                    return _run_sync_in_tx(
                        conn,
                        db=db,
                        valid=valid,
                        skipped=skipped,
                        fingerprint=fingerprint,
                        allow_archive_all=allow_archive_all,
                        files_state=files_state,
                        invalid_present_ids=invalid_present_ids,
                    )
            else:
                return _run_sync_in_tx(
                    conn,
                    db=db,
                    valid=valid,
                    skipped=skipped,
                    fingerprint=fingerprint,
                    allow_archive_all=allow_archive_all,
                    files_state=files_state,
                    invalid_present_ids=invalid_present_ids,
                )

        # Another cold-start instance currently holds the sync lock; wait outside any transaction.
        with db.read() as rconn:
            row = rconn.execute("SELECT version FROM seed_state WHERE key = ?", (SYNC_STATE_KEY,)).fetchone()
            if row is not None and int(row["version"]) == fingerprint:
                return {"synced": 0, "skipped": skipped, "changed": False}
            if time.monotonic() >= deadline:
                existing_active = rconn.execute(
                    "SELECT COUNT(*) AS c FROM missions WHERE is_community_project = 1 AND status != 'archived'"
                ).fetchone()
                if existing_active is not None and int(existing_active["c"]) > 0:
                    logger.warning(
                        "Project sync lock still held by another instance after %.1fs; serving existing live projects.",
                        lock_wait_seconds,
                    )
                    return {
                        "synced": 0,
                        "skipped": skipped,
                        "changed": False,
                        "warning": "Another instance is actively syncing projects.",
                    }
                raise RuntimeError("Timed out waiting for project sync advisory lock on an uninitialized database.")
        time.sleep(0.25)
