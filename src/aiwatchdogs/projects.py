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
from urllib.parse import urlsplit

from aiwatchdogs.core.safety import contains_pii, scan_forbidden_terms, validate_safe_http_url
from aiwatchdogs.core.usage import DEFAULT_WORK_TYPE, MAX_TOKENS, PEER_ESTIMATE_BASIS, WORK_TYPES

logger = logging.getLogger(__name__)

PROJECT_ID_PREFIX = "project-"
SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
PROJECT_CODE_RE = re.compile(r"^P[1-9][0-9]*$")
TASK_ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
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
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PINNED_GITHUB_RAW_PATH_RE = re.compile(r"^/[^/]+/[^/]+/[0-9a-f]{40}/.+$")
ENLISTED_PR_URL_RE = re.compile(r"^https://github\.com/aiwatchdogsindia/aiwatchdogs\.in/pull/[1-9][0-9]*$")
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
        "max_download_bytes",
        "max_decompressed_bytes",
        "max_compression_ratio",
        "max_zip_members",
        "max_parse_rows",
        "max_pdf_pages",
    }
)
# Heuristic guard against catastrophic-backtracking regex patterns in P1 context.
_UNSAFE_REGEX_RE = re.compile(r"(\([^)]*[+*][^)]*\)[+*?{]|\\[1-9])")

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
_COLUMN_NAME_RE = re.compile(r"[a-z_][a-z0-9_]*")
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
        return str(self.data.get("slug", ""))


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
    """Return True for tasks spawned dynamically by the Hub (2nd-model -r2 checks, swarm Stage 2/3 tasks)."""
    tid = str(task_id or "")
    return tid.startswith("tsk-sw-") or tid.endswith("-r2")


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


def _validate_github_immutability(url: str) -> str | None:
    """Return an error string if a GitHub raw URL is not pinned to a 40-char commit SHA."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    if ".." in path.split("/"):
        return "must not contain '..' path segments."
    if host == "raw.github.com":
        return "must use raw.githubusercontent.com pinned to a 40-character commit SHA."
    if host == "raw.githubusercontent.com":
        if not PINNED_GITHUB_RAW_PATH_RE.match(path):
            return "must pin a full 40-character commit SHA (lowercase hex), not a branch name."
    if host in {"github.com", "www.github.com"} and "/raw/" in path.lower():
        parts = [p for p in path.split("/") if p]
        if len(parts) < 5 or not re.fullmatch(r"[0-9a-f]{40}", parts[3]):
            return "must pin a full 40-character commit SHA (lowercase hex), not a mutable GitHub branch."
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
                elif _UNSAFE_REGEX_RE.search(pattern):
                    errors.append(f"{pwhere}.pattern uses nested quantifiers or backreferences (ReDoS risk).")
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
        if not isinstance(pt_path, str) or not pt_path.strip() or ".." in pt_path or pt_path.startswith("/"):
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
        if not isinstance(project_code, str) or not PROJECT_CODE_RE.fullmatch(project_code.strip()):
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
        if not isinstance(enlisted_pr_url, str) or not ENLISTED_PR_URL_RE.match(enlisted_pr_url.strip()):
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
            if ctx_sec_url not in (None, "") and sec_url in (None, ""):
                if not _is_https(ctx_sec_url):
                    errors.append(f"{where}.payload.context.secondary_url must be a public https:// link.")
                else:
                    clean_err = _validate_url_clean(ctx_sec_url)
                    if clean_err:
                        errors.append(f"{where}.payload.context.secondary_url {clean_err}")
                    gh_err = _validate_github_immutability(ctx_sec_url)
                    if gh_err:
                        errors.append(f"{where}.payload.context.secondary_url {gh_err}")
                ctx_sec_sha = (
                    ctx.get("secondary_expected_sha256")
                    if isinstance(ctx, dict) and ctx.get("secondary_expected_sha256") not in (None, "")
                    else payload.get("secondary_expected_sha256")
                )
                if not isinstance(ctx_sec_sha, str) or not SHA256_RE.match(ctx_sec_sha):
                    errors.append(
                        f"{where}.payload.context.secondary_expected_sha256 must be a 64-character lowercase SHA-256 when secondary_url is set."
                    )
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
    text_blobs = [
        ("title", data.get("title", "")),
        ("summary", data.get("summary", "")),
        ("authority", data.get("authority", "")),
        ("scope", " ".join(x for x in data.get("scope", []) if isinstance(x, str))),
        ("out_of_scope", " ".join(x for x in data.get("out_of_scope", []) if isinstance(x, str))),
    ]
    if isinstance(posted_by, dict):
        text_blobs.append(("posted_by.name", posted_by.get("name", "")))
    for i, task in enumerate(tasks):
        if isinstance(task, dict):
            text_blobs.append((f"tasks[{i}].title", task.get("title", "")))
            text_blobs.append((f"tasks[{i}].instructions", task.get("instructions", "")))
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
    from aiwatchdogs.core import safety
    from aiwatchdogs.engines import (
        auditing_government_exams,
        innocent_but_locked_up,
        one_road_two_bills,
        one_teacher_five_grades,
        only_one_bid,
        parliaments_to_do_list,
        sovereign_lies,
        union_budget,
    )

    digest = hashlib.sha256()
    for module in (
        inspect.getmodule(validate_project),
        safety,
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
        files.append(ProjectFile(path=path, data=data, errors=validate_project(data, filename_stem=path.stem)))
    slugs: dict[str, Path] = {}
    project_codes: dict[str, Path] = {}
    task_ids: dict[str, Path] = {}
    for pf in files:
        if pf.slug in slugs:
            pf.errors.append(f"Slug '{pf.slug}' is already used by {slugs[pf.slug].name}.")
        else:
            slugs[pf.slug] = pf.path
        pcode = pf.data.get("project_code") if isinstance(pf.data, dict) else None
        if isinstance(pcode, str) and pcode.strip():
            code_clean = pcode.strip()
            if code_clean in project_codes and project_codes[code_clean] != pf.path:
                pf.errors.append(f"project_code '{code_clean}' is already used by {project_codes[code_clean].name}.")
            else:
                project_codes[code_clean] = pf.path
    former: dict[str, Path] = {}
    for pf in files:
        for old in former_slugs(pf.data):
            if old in slugs and slugs[old] != pf.path:
                pf.errors.append(f"'formerly' entry '{old}' is the current slug of {slugs[old].name}.")
            elif old in former and former[old] != pf.path:
                pf.errors.append(f"'formerly' entry '{old}' is also claimed by {former[old].name}.")
            else:
                former[old] = pf.path
    for pf in files:
        for task in pf.data.get("tasks", []) if isinstance(pf.data.get("tasks"), list) else []:
            tid = task.get("id") if isinstance(task, dict) else None
            if isinstance(tid, str):
                if tid in task_ids and task_ids[tid] != pf.path:
                    pf.errors.append(f"Task id '{tid}' is already used by {task_ids[tid].name}.")
                task_ids.setdefault(tid, pf.path)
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
    """Read top-level header metadata without parsing 19 MB ``tasks`` arrays."""
    try:
        size = path.stat().st_size
    except OSError:
        return {}
    if size >= _LARGE_FILE_HASH_THRESHOLD:
        try:
            with path.open("r", encoding="utf-8") as fh:
                head = fh.read(16384)
            # Only fast-parse when the header sits cleanly before the top-level `"tasks"` array.
            marker = re.search(r',\s*"tasks"\s*:\s*\[', head)
            if marker is not None:
                prefix = head[: marker.start()].rstrip() + "\n}"
                parsed = json.loads(prefix)
                if isinstance(parsed, dict) and "slug" in parsed:
                    return {k: parsed.get(k) for k in _HEADER_KEYS}
        except (OSError, ValueError):
            pass
    data = json.loads(path.read_text(encoding="utf-8"))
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
        and str(h.get("status") or "active").strip().lower() not in {"archived", "needs_data"}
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
    under the new key, the children are repointed, and the old row is removed, all inside the
    caller's transaction.

    The column list comes from the row itself. A catalogue lookup would depend on which schema
    the tables sit in (on PostgreSQL they need not be in ``current_schema()``), and this runs
    once, on the live database, at deploy.
    """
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
    conn.execute("UPDATE evidence_artifacts SET mission_id = ? WHERE mission_id = ?", (new_id, old_id))
    conn.execute("UPDATE whispers SET mission_slug = ? WHERE mission_slug = ?", (new_slug, old_slug))
    conn.execute("DELETE FROM missions WHERE id = ?", (old_id,))
    return True


def project_task_id(task_id: str) -> str:
    return f"prj-{task_id}"


SYNC_LOGIC_VERSION = 2


def _fingerprint(files: list[ProjectFile]) -> int:
    digest = hashlib.sha256()
    digest.update(f"sync-v{SYNC_LOGIC_VERSION}:".encode())
    for pf in files:
        digest.update(pf.path.name.encode())
        digest.update(json.dumps(pf.data, sort_keys=True).encode())
    return _fingerprint_int(digest.hexdigest())


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _ub_line_keys(payload_obj: Any) -> set[tuple[str, str, str]]:
    """Extract canonical (financial_year, demand_no, line_key) tuples from a UB1 payload."""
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
    keys: set[tuple[str, str, str]] = set()
    for line in lines:
        if not isinstance(line, dict):
            continue
        lkey = str(line.get("key") or "").strip()
        if lkey:
            keys.add((fy, demand, lkey))
    return keys


def _run_sync_in_tx(
    conn: Any,
    *,
    db: Any,
    valid: list[ProjectFile],
    skipped: list[dict[str, Any]],
    fingerprint: int,
    allow_archive_all: bool,
    files_state: int | None = None,
) -> dict[str, Any]:
    """Apply all curated project upserts using bulk reads + batched executemany writes."""
    from aiwatchdogs.hub.database import dumps_json

    # Re-check fingerprint after acquiring advisory lock to prevent redundant cold-start writes.
    locked_row = conn.execute("SELECT version FROM seed_state WHERE key = ?", (SYNC_STATE_KEY,)).fetchone()
    if locked_row is not None and int(locked_row["version"]) == fingerprint:
        _record_files_state(conn, files_state if not skipped else None, _utc_now_iso())
        return {"synced": 0, "skipped": skipped, "changed": False}

    now = _utc_now_iso()
    for pf in valid:
        d = pf.data
        priority = d.get("priority", DEFAULT_PRIORITY)
        for old_slug in former_slugs(d):
            _rename_project(conn, old_slug, d["slug"])
        mid = project_mission_id(d["slug"])
        posted = d["posted_by"]
        tasks = d.get("tasks", [])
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
        completed_ub_keys: set[tuple[str, str, str]] = set()
        for erow in existing_rows:
            if erow["task_type"] == "peer_verify":
                dkey = str(erow["dataset_key"] or "")
                existing_pv_by_key.setdefault(dkey, []).append(
                    (erow["estimated_tokens"], erow["estimate_basis"])
                )
            elif _is_hub_spawned_task_id(str(erow["id"])):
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
        to_update_estimates: list[tuple[Any, ...]] = []
        to_update_pv: list[tuple[Any, ...]] = []
        seen_pv_keys: set[str] = set()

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
            if existing is None:
                if code == "UB1" and completed_ub_keys:
                    new_keys = _ub_line_keys(payload)
                    if new_keys and (new_keys & completed_ub_keys):
                        ub_ctx = payload["context"]["union_budget"]
                        fy = str(ub_ctx.get("financial_year") or "").strip()
                        est_doc = ub_ctx.get("estimates_document")
                        demand = str(est_doc.get("demand_no") if isinstance(est_doc, dict) else "").strip()
                        remaining_lines = [
                            line
                            for line in ub_ctx.get("lines", [])
                            if not isinstance(line, dict)
                            or not str(line.get("key") or "").strip()
                            or (fy, demand, str(line.get("key") or "").strip()) not in completed_ub_keys
                        ]
                        if not remaining_lines:
                            continue
                        payload["context"] = dict(
                            payload["context"],
                            union_budget=dict(ub_ctx, lines=remaining_lines),
                        )
                        payload_str = dumps_json(payload)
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
                if existing["payload_json"] != payload_str:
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
                    existing["work_type"] != work_type
                    or existing["estimated_tokens"] != est_tokens
                    or existing["estimate_basis"] != est_basis
                ):
                    to_update_estimates.append((work_type, est_tokens, est_basis, tid))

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
                    lease_expires_at = NULL, available_at = NULL, updated_at = ?
                WHERE id = ? AND status NOT IN ('completed', 'retired')
                """,
                to_reset_claimed,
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

        if getattr(db, "is_postgres", False):
            conn.execute("SELECT id FROM missions WHERE id = ? FOR UPDATE", (mid,))
        # Retire all superseded non-completed primary tasks (including active claimed/parked leases
        # whose underlying manifests were removed/replaced), while strictly preserving completed
        # work, peer_verify history, and any task referenced by findings.
        current_task_ids = [project_task_id(t["id"]) for t in tasks]
        if current_task_ids:
            existing_unfinished = conn.execute(
                "SELECT id FROM tasks WHERE mission_id = ? AND status != 'completed' "
                "AND status != 'retired' AND completed_at IS NULL AND task_type != 'peer_verify'",
                (mid,),
            ).fetchall()
            keep_ids = set(current_task_ids)
            obsolete_ids = [
                str(r["id"])
                for r in existing_unfinished
                if str(r["id"]) not in keep_ids and not _is_hub_spawned_task_id(str(r["id"]))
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

    # A project whose file was removed from the repository is archived (its record stays).
    active_ids = [project_mission_id(pf.data["slug"]) for pf in valid]
    if active_ids:
        placeholders = ",".join("?" for _ in active_ids)
        conn.execute(
            f"UPDATE missions SET status = 'archived' "
            f"WHERE is_community_project = 1 AND id NOT IN ({placeholders})",
            active_ids,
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
    return {"synced": len(valid), "skipped": skipped, "changed": True}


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
    fingerprint = _fingerprint(valid)

    with db.read() as conn:
        row = conn.execute("SELECT version FROM seed_state WHERE key = ?", (SYNC_STATE_KEY,)).fetchone()
        unchanged = row is not None and int(row["version"]) == fingerprint
    if unchanged:
        if not skipped:
            with db.transaction() as conn:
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

    is_pg = bool(getattr(db, "is_postgres", False))
    deadline = time.monotonic() + max(0.0, float(lock_wait_seconds))
    while True:
        with db.transaction(statement_timeout_ms=30_000, lock_timeout_ms=15_000) as conn:
            if is_pg:
                lock_row = conn.execute(
                    f"SELECT pg_try_advisory_xact_lock({PG_PROJECT_SYNC_ADVISORY_LOCK_KEY}) AS acquired"
                ).fetchone()
                if isinstance(lock_row, dict):
                    acquired = bool(lock_row.get("acquired"))
                elif lock_row is not None:
                    acquired = bool(lock_row[0])
                else:
                    acquired = False
                if acquired:
                    return _run_sync_in_tx(
                        conn,
                        db=db,
                        valid=valid,
                        skipped=skipped,
                        fingerprint=fingerprint,
                        allow_archive_all=allow_archive_all,
                        files_state=files_state,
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
