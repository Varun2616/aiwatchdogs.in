"""Deterministic verifiers for the 3-stage AI Swarm Civic Audit Pipeline (S1 -> R1 -> X1).

Stage 1 (S1 — Source Discovery / ``find_sources``):
    Volunteer AI scouts locate official public-record documents (PDFs, CSVs, JSON, HTML)
    starting from a project's seed portals, compute exact SHA-256 fingerprints, and submit
    candidate sources. ``verify_source_discovery()`` deterministically enforces SSRF safety,
    official public-record domain allowlists, byte/MIME bounds, deduplication, DPDP Act 2023
    privacy scrubbing, and BNS Sec 356 neutral wording.

Stage 2 (R1 — Generalized Document Reading / ``extract_data``):
    ``verify_generalized_reading_agreement()`` checks whether two independent AI models agree
    on an extracted document (supporting both numeric budget tables via ``column_sums`` and
    generalized non-budget documents via row-count bounds, normalized label/quote overlap,
    and shared numeric totals).

Stage 3 (X1 — Swarm Cross-Check / ``cross_check``):
    Volunteer AI auditors compare verified Stage 2 extractions against the project's scope and
    statutory anchors and submit either ``cleared`` or grounded neutral ``finding`` leads.
    ``verify_cross_check_submission()`` deterministically verifies that every cited quote and
    SHA-256 digest matches a real verified Stage 2 extraction in the same mission, enforces
    >= 2 benign explanations, BNS Sec 356 neutrality, and DPDP PII scrubbing.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from aiwatchdogs.core.safety import (
    scan_forbidden_terms,
    scrub_pii,
    scrub_pii_in_obj,
    validate_safe_http_url,
)
from aiwatchdogs.hub.database import strip_nul_chars
from aiwatchdogs.engines.reading_verifier import (
    DEFAULT_ABS_TOLERANCE,
    DEFAULT_REL_TOLERANCE,
    _norm_text,
    _to_float,
    _within_tol,
    unit_to_inr_multiplier,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_HTML_ENTITY_IN_URL_RE = re.compile(r"&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);")
_PINNED_GITHUB_RAW_PATH_RE = re.compile(r"^/[^/]+/[^/]+/(?:raw/)?[0-9a-f]{40}/.+")

MAX_SWARM_DISCOVERY_SOURCES = 25
MIN_SOURCE_BYTES = 100
MAX_SOURCE_BYTES = 100 * 1024 * 1024  # 100 MiB

ALLOWED_SOURCE_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "application/pdf",
        "text/csv",
        "application/csv",
        "application/json",
        "text/plain",
        "text/html",
        "application/vnd.ms-excel",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/octet-stream",
    }
)

# Built-in Indian official government public-record domain suffixes & exact statutory hosts.
# Non-government academic/research domains must be explicitly approved in project sources/allowed_domains.
OFFICIAL_PUBLIC_RECORD_SUFFIXES: tuple[str, ...] = (
    ".gov.in",
    ".nic.in",
    ".parliament.in",
    ".sansad.in",
)

OFFICIAL_PUBLIC_RECORD_HOSTS: frozenset[str] = frozenset(
    {
        "sansad.in",
        "www.sansad.in",
        "loksabha.nic.in",
        "rajyasabha.nic.in",
        "bucketapi.rajyasabha.digital",
        "cag.gov.in",
        "www.cag.gov.in",
        "rbi.org.in",
        "www.rbi.org.in",
        "sebi.gov.in",
        "www.sebi.gov.in",
        "eci.gov.in",
        "www.eci.gov.in",
        "sci.gov.in",
        "www.sci.gov.in",
        "indiabudget.gov.in",
        "www.indiabudget.gov.in",
        "data.gov.in",
        "www.data.gov.in",
        "pib.gov.in",
        "www.pib.gov.in",
        "static.pib.gov.in",
        "prsindia.org",
        "www.prsindia.org",
        "nsearchives.nseindia.com",
        "nta.ac.in",
        "www.ibps.in",
        "ibps.in",
    }
)

VALID_FINDING_SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})


def normalize_domain(raw: str) -> str:
    """Extract a normalized lowercase hostname from a domain or URL string."""
    s = str(raw or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        parsed = urlsplit(s)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    else:
        host = s.split("/", 1)[0].split(":", 1)[0].strip().lower().rstrip(".")
    return host


def extract_allowed_domains(
    *,
    seed_urls: list[str] | None = None,
    project_sources: list[dict[str, Any]] | None = None,
    explicit_domains: list[str] | None = None,
) -> set[str]:
    """Build the maintainer-approved extra domain allowlist for a project's S1 discovery."""
    out: set[str] = set()
    for url in seed_urls or []:
        host = normalize_domain(url)
        if host:
            out.add(host)
    for src in project_sources or []:
        if isinstance(src, dict):
            host = normalize_domain(str(src.get("url") or ""))
            if host:
                out.add(host)
    for dom in explicit_domains or []:
        host = normalize_domain(dom)
        if host:
            out.add(host)
    return out


def is_official_public_record_url(
    url: str,
    *,
    extra_allowed_domains: set[str] | None = None,
) -> tuple[bool, str]:
    """Validate that ``url`` is an SSRF-safe public HTTPS official public-record URL.

    Returns ``(ok, reason)`` where ``reason`` explains any rejection.
    """
    raw = str(url or "").strip()
    if not raw:
        return False, "URL is required."
    if _HTML_ENTITY_IN_URL_RE.search(raw):
        return False, "URL contains unescaped HTML entities."
    if "#" in raw:
        return False, "URL must not include a '#' fragment."
    try:
        validate_safe_http_url(raw, require_https=True, allow_private=False)
    except ValueError as exc:
        return False, str(exc)

    parsed = urlsplit(raw)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    path = parsed.path or ""

    if ".." in path.split("/"):
        return False, "URL path must not contain '..' segments."
    if host == "raw.github.com":
        return False, "Use immutable commit-pinned raw.githubusercontent.com URLs, not raw.github.com."
    if host == "raw.githubusercontent.com" or (host == "github.com" and "/raw/" in path):
        if not _PINNED_GITHUB_RAW_PATH_RE.match(path):
            return False, "GitHub raw URLs must pin an immutable 40-character lowercase commit SHA."

    if host in OFFICIAL_PUBLIC_RECORD_HOSTS or any(host.endswith(suf) for suf in OFFICIAL_PUBLIC_RECORD_SUFFIXES):
        return True, ""

    allowed = {normalize_domain(d) for d in (extra_allowed_domains or set()) if normalize_domain(d)}
    for dom in allowed:
        if host == dom or host.endswith(f".{dom}") or (dom.startswith("www.") and host == dom[4:]):
            return True, ""

    return (
        False,
        f"Host '{host}' is not an official Indian public-record domain (.gov.in/.nic.in/sansad.in/cag.gov.in) "
        "and is not listed in this project's approved sources/allowed_domains.",
    )


def _normalize_content_type(raw: str) -> str:
    return str(raw or "").split(";", 1)[0].strip().lower()


VALID_SEED_OUTCOME_STATUSES = frozenset(
    {"sources_found", "checked_no_qualifying_report", "unreachable_or_error", "unchecked"}
)


@dataclass
class SourceDiscoveryVerificationResult:
    accepted: bool
    verified_sources: list[dict[str, Any]] = field(default_factory=list)
    skipped_duplicates: list[str] = field(default_factory=list)
    seed_coverage: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    checks: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "verified_count": len(self.verified_sources),
            "skipped_duplicates": self.skipped_duplicates,
            "seed_coverage": self.seed_coverage,
            "errors": self.errors,
            "checks": self.checks,
        }


def verify_source_discovery(
    discovered_sources: list[dict[str, Any]],
    *,
    allowed_domains: set[str] | None = None,
    max_sources: int = 10,
    existing_urls: set[str] | None = None,
    existing_sha256s: set[str] | None = None,
    seed_urls: list[str] | None = None,
    seed_outcomes: list[dict[str, Any]] | None = None,
) -> SourceDiscoveryVerificationResult:
    """Deterministically verify a Stage 1 (S1) scout submission of official public-record files."""
    checks: dict[str, str] = {
        "official_domains": "unrecorded",
        "sha256_fingerprints": "unrecorded",
        "content_bounds": "unrecorded",
        "neutrality_privacy": "unrecorded",
        "deduplication": "unrecorded",
    }
    errors: list[str] = []
    cap = max(1, min(int(max_sources or 10), MAX_SWARM_DISCOVERY_SOURCES))

    if not isinstance(discovered_sources, list) or not discovered_sources:
        return SourceDiscoveryVerificationResult(
            accepted=False,
            errors=["discovered_sources must be a non-empty list of verified official document objects."],
            checks=checks,
        )
    if len(discovered_sources) > cap:
        return SourceDiscoveryVerificationResult(
            accepted=False,
            errors=[f"discovered_sources exceeds this task's cap of {cap} source(s) (got {len(discovered_sources)})."],
            checks=checks,
        )

    known_urls = {str(u).strip() for u in (existing_urls or set()) if str(u).strip()}
    known_shas = {str(s).strip().lower() for s in (existing_sha256s or set()) if str(s).strip()}
    seen_urls: set[str] = set()
    seen_shas: set[str] = set()
    verified: list[dict[str, Any]] = []
    skipped_dups: list[str] = []

    domain_failed = False
    sha_failed = False
    bounds_failed = False
    safety_failed = False

    for idx, item in enumerate(discovered_sources):
        where = f"discovered_sources[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{where} must be a JSON object.")
            continue

        # Strip NUL characters BEFORE privacy/safety checks so split digits/terms cannot bypass DPDP/BNS lint
        item = strip_nul_chars(item)

        # Privacy & neutrality check
        _, pii_cats = scrub_pii_in_obj(item)
        if pii_cats:
            safety_failed = True
            errors.append(f"{where} contains personal data (DPDP Act 2023): {', '.join(sorted(set(pii_cats)))}.")
            continue

        url = str(item.get("url") or "").strip()
        ok_url, url_reason = is_official_public_record_url(url, extra_allowed_domains=allowed_domains)
        if not ok_url:
            domain_failed = True
            errors.append(f"{where}.url rejected: {url_reason}")
            continue

        sha = str(item.get("sha256") or "").strip().lower()
        if not _SHA256_RE.match(sha):
            sha_failed = True
            errors.append(f"{where}.sha256 must be a valid 64-character lowercase hex SHA-256.")
            continue

        byte_len = item.get("byte_length")
        if isinstance(byte_len, bool) or not isinstance(byte_len, int) or byte_len < MIN_SOURCE_BYTES or byte_len > MAX_SOURCE_BYTES:
            bounds_failed = True
            errors.append(f"{where}.byte_length must be an integer between {MIN_SOURCE_BYTES} and {MAX_SOURCE_BYTES}.")
            continue

        ctype = _normalize_content_type(str(item.get("content_type") or ""))
        if ctype not in ALLOWED_SOURCE_CONTENT_TYPES:
            bounds_failed = True
            errors.append(
                f"{where}.content_type '{ctype or '<missing>'}' is not an auditable document MIME type "
                "(e.g. application/pdf, text/csv, application/json, text/html)."
            )
            continue

        title = str(item.get("title") or "").replace("\x00", "").strip()
        if len(title) < 6 or len(title) > 220:
            errors.append(f"{where}.title must be 6..220 characters.")
            continue
        publisher = str(item.get("official_publisher") or "").replace("\x00", "").strip()
        if len(publisher) < 2 or len(publisher) > 200:
            errors.append(f"{where}.official_publisher must be 2..200 characters.")
            continue
        rel_quote = str(item.get("relevance_quote") or "").replace("\x00", "").strip()
        if len(_norm_text(rel_quote)) < 10 or len(rel_quote) > 600:
            errors.append(f"{where}.relevance_quote must be a non-empty excerpt (10..600 chars) from the document.")
            continue

        bad_terms = scan_forbidden_terms(title) + scan_forbidden_terms(publisher)
        if bad_terms:
            safety_failed = True
            errors.append(
                f"{where} violates neutral wording (BNS Sec 356): {', '.join(sorted(set(bad_terms))[:5])}."
            )
            continue

        landing = str(item.get("source_landing_page") or "").strip()
        if landing:
            ok_land, land_reason = is_official_public_record_url(landing, extra_allowed_domains=allowed_domains)
            if not ok_land:
                domain_failed = True
                errors.append(f"{where}.source_landing_page rejected: {land_reason}")
                continue
        else:
            parsed = urlsplit(url)
            landing = f"{parsed.scheme}://{parsed.netloc}/"

        doc_type = str(item.get("document_type") or "public_record").strip().lower() or "public_record"
        if len(doc_type) > 64:
            errors.append(f"{where}.document_type must be <= 64 characters.")
            continue

        page_count = item.get("page_count")
        if page_count is not None:
            if isinstance(page_count, bool) or not isinstance(page_count, int) or page_count < 1 or page_count > 5000:
                bounds_failed = True
                errors.append(f"{where}.page_count must be an integer between 1 and 5000.")
                continue

        table_pages = item.get("table_pages")
        if table_pages is not None:
            if (
                not isinstance(table_pages, list)
                or len(table_pages) != 2
                or any(isinstance(x, bool) or not isinstance(x, int) or x < 1 for x in table_pages)
                or table_pages[0] > table_pages[1]
            ):
                errors.append(f"{where}.table_pages must be [start_page, end_page] with 1 <= start <= end.")
                continue

        extraction_goal = str(item.get("extraction_goal") or "").strip()
        if extraction_goal:
            if len(extraction_goal) > 500:
                errors.append(f"{where}.extraction_goal must be <= 500 characters.")
                continue
            goal_terms = scan_forbidden_terms(extraction_goal)
            if goal_terms:
                safety_failed = True
                errors.append(f"{where}.extraction_goal violates neutral wording: {', '.join(sorted(set(goal_terms))[:3])}.")
                continue

        req_fields_clean: list[str] = []
        raw_rf = item.get("required_fields")
        if raw_rf is not None:
            if not isinstance(raw_rf, list) or len(raw_rf) > 20:
                errors.append(f"{where}.required_fields must be a list of up to 20 field names.")
                continue
            req_fields_clean = [str(f).strip() for f in raw_rf if isinstance(f, str) and str(f).strip()]

        exp_gt_clean: dict[str, float] | None = None
        raw_gt = item.get("expected_grand_total")
        if raw_gt is not None:
            if not isinstance(raw_gt, dict) or not raw_gt:
                errors.append(f"{where}.expected_grand_total must be a non-empty numeric map when provided.")
                continue
            exp_gt_clean = {}
            bad_gt = False
            for k, v in raw_gt.items():
                col = str(k).strip()
                num = _to_float(v)
                if not col or num is None:
                    errors.append(f"{where}.expected_grand_total['{col}'] must be a finite number.")
                    bad_gt = True
                    break
                exp_gt_clean[col] = num
            if bad_gt:
                continue

        # Dedup check (within submission and against existing mission tasks)
        if url in seen_urls or sha in seen_shas or url in known_urls or sha in known_shas:
            skipped_dups.append(url)
            continue
        seen_urls.add(url)
        seen_shas.add(sha)

        clean_entry: dict[str, Any] = {
            "url": url,
            "sha256": sha,
            "byte_length": byte_len,
            "content_type": ctype,
            "title": title,
            "official_publisher": publisher,
            "source_landing_page": landing,
            "relevance_quote": rel_quote,
            "document_type": doc_type,
        }
        if page_count is not None:
            clean_entry["page_count"] = page_count
        if table_pages is not None:
            clean_entry["table_pages"] = table_pages
        if extraction_goal:
            clean_entry["extraction_goal"] = extraction_goal
        if req_fields_clean:
            clean_entry["required_fields"] = req_fields_clean
        if exp_gt_clean is not None:
            clean_entry["expected_grand_total"] = exp_gt_clean
        verified.append(clean_entry)

    checks["official_domains"] = "fail" if domain_failed else "pass"
    checks["sha256_fingerprints"] = "fail" if sha_failed else "pass"
    checks["content_bounds"] = "fail" if bounds_failed else "pass"
    checks["neutrality_privacy"] = "fail" if safety_failed else "pass"

    if not errors and not verified:
        checks["deduplication"] = "fail"
        errors.append("All submitted sources are duplicates of documents already registered for this mission.")
    else:
        checks["deduplication"] = "pass"

    # Record explicit per-seed archive coverage so multi-state/multi-portal S1 tasks keep unreviewed
    # archives visibly marked 'unchecked' instead of silently implying every archive was searched.
    reported_outcomes: dict[str, dict[str, Any]] = {}
    if isinstance(seed_outcomes, list):
        for o_idx, o_entry in enumerate(seed_outcomes[:30]):
            if not isinstance(o_entry, dict):
                continue
            s_url = str(o_entry.get("seed_url") or o_entry.get("url") or "").strip()
            s_status = str(o_entry.get("status") or "").strip().lower()
            s_notes = str(o_entry.get("notes") or "").strip()[:300]
            if not s_url or ("<" in s_url and ">" in s_url):
                continue
            if s_status not in VALID_SEED_OUTCOME_STATUSES:
                s_status = "unchecked"
            if s_notes:
                _, pii_note = scrub_pii(s_notes)
                if pii_note:
                    safety_failed = True
                    errors.append(f"seed_outcomes[{o_idx}] contains personal data (DPDP Act 2023).")
                    continue
                if scan_forbidden_terms(s_notes):
                    safety_failed = True
                    errors.append(f"seed_outcomes[{o_idx}] violates neutral wording (BNS Sec 356).")
                    continue
            reported_outcomes[s_url] = {"seed_url": s_url, "status": s_status, "notes": s_notes}

    seed_coverage: list[dict[str, Any]] = []
    for raw_seed in (seed_urls or []):
        s_url = str(raw_seed or "").strip()
        if not s_url:
            continue
        matched_cnt = sum(
            1
            for src in verified
            if str(src.get("source_landing_page") or "").strip() == s_url
            or str(src.get("url") or "").strip() == s_url
        )
        rep = reported_outcomes.get(s_url)
        if matched_cnt > 0:
            seed_coverage.append(
                {
                    "seed_url": s_url,
                    "status": "sources_found",
                    "sources_count": matched_cnt,
                    "notes": rep["notes"] if rep and rep.get("notes") else "",
                }
            )
        elif rep is not None:
            seed_coverage.append(
                {
                    "seed_url": s_url,
                    "status": rep["status"],
                    "sources_count": 0,
                    "notes": rep.get("notes") or "",
                }
            )
        else:
            seed_coverage.append(
                {
                    "seed_url": s_url,
                    "status": "unchecked",
                    "sources_count": 0,
                    "notes": "",
                }
            )

    if safety_failed:
        checks["neutrality_privacy"] = "fail"

    return SourceDiscoveryVerificationResult(
        accepted=len(errors) == 0 and len(verified) > 0,
        verified_sources=verified,
        skipped_duplicates=skipped_dups,
        seed_coverage=seed_coverage,
        errors=errors,
        checks=checks,
    )


def verify_generalized_reading_agreement(
    first_submission: dict[str, Any],
    second_submission: dict[str, Any],
    *,
    document_type: str = "public_record",
    first_column_sums: dict[str, float] | None = None,
    second_column_sums: dict[str, float] | None = None,
    abs_tolerance: float = DEFAULT_ABS_TOLERANCE,
    rel_tolerance: float = DEFAULT_REL_TOLERANCE,
) -> tuple[bool, dict[str, Any]]:
    """Compare two independent AI models' extractions for a Stage 2 R1 task.

    Always verifies:
    1. Exact numeric column sets and column-sum totals within tolerance, AND
    2. Whenever both extractions supply ``rows``, row-by-row matching and per-row numeric/text
       field agreement — even when ``printed_grand_total`` is present — so swapping figures
       between two entities on a balanced ledger is caught as a disagreement.
    """
    clean_type = str(document_type or "public_record").strip().lower()
    sums_1 = {str(k): float(v) for k, v in (first_column_sums or {}).items() if _to_float(v) is not None}
    sums_2 = {str(k): float(v) for k, v in (second_column_sums or {}).items() if _to_float(v) is not None}
    both_have_gt = bool(
        isinstance(first_submission.get("printed_grand_total"), dict)
        and first_submission.get("printed_grand_total")
        and isinstance(second_submission.get("printed_grand_total"), dict)
        and second_submission.get("printed_grand_total")
    )
    is_budget_totals_mode = clean_type == "union_budget_sbe" or both_have_gt

    rows_1 = [r for r in (first_submission.get("rows") or []) if isinstance(r, dict)]
    rows_2 = [r for r in (second_submission.get("rows") or []) if isinstance(r, dict)]
    n1, n2 = len(rows_1), len(rows_2)
    mismatches: list[str] = []

    # 1. Column-set and column-sum agreement
    first_cols = set(sums_1.keys())
    second_cols = set(sums_2.keys())
    missing_cols = sorted(first_cols - second_cols)
    extra_cols = sorted(second_cols - first_cols)
    if missing_cols:
        mismatches.append(f"missing column(s) vs first reader: {', '.join(missing_cols)}")
    if extra_cols:
        mismatches.append(f"extra column(s) vs first reader: {', '.join(extra_cols)}")

    shared_num_cols = sorted(first_cols & second_cols)
    if is_budget_totals_mode and not shared_num_cols:
        mismatches.append("no overlapping numeric columns with first reader")

    num_rel_tol = rel_tolerance if is_budget_totals_mode else max(rel_tolerance, 0.01)
    for col in shared_num_cols:
        v1 = sums_1[col]
        v2 = sums_2[col]
        if not _within_tol(v2, v1, abs_tol=abs_tolerance, rel_tol=num_rel_tol):
            mismatches.append(f"{col}: reader1={v1:.2f} vs reader2={v2:.2f}")

    # Legacy budget-only synthetic payloads without rows fall back to column_sums result
    if is_budget_totals_mode and (n1 == 0 or n2 == 0):
        return len(mismatches) == 0, {"mode": "column_sums", "mismatches": mismatches}

    if n1 == 0 or n2 == 0:
        return False, {"mode": "generalized", "mismatches": [f"empty rows: {n1} vs {n2}"]}

    if min(n1, n2) < max(1, int(0.75 * max(n1, n2))):
        mismatches.append(f"row counts diverge: {n1} vs {n2}")

    # 2. Row-level matching and per-row field comparison (runs even when printed_grand_total exists!)
    _meta_skip = frozenset(
        {"page", "line_number", "label", "verbatim_quote", "year", "fy", "financial_year", "id", "serial_no", "s_no"}
    )

    def _row_key(row: dict[str, Any]) -> tuple[str, str]:
        return (_norm_text(str(row.get("label") or "")), _norm_text(str(row.get("verbatim_quote") or "")))

    def _row_nums(row: dict[str, Any]) -> dict[str, float]:
        out: dict[str, float] = {}
        for k, v in row.items():
            if k in _meta_skip:
                continue
            if k in first_cols or k in second_cols or (isinstance(v, (int, float)) and not isinstance(v, bool)):
                fv = _to_float(v)
                if fv is not None:
                    out[str(k)] = fv
        # Mirror reading_verifier.py's deterministic unit-to-INR derivation so rows agree when
        # one reader provides explicit amount_inr and the other relies on amount_printed + unit.
        if "amount_inr" not in out and "amount_printed" in out:
            raw_unit = row.get("unit")
            if raw_unit is not None and str(raw_unit).strip():
                u_mult = unit_to_inr_multiplier(raw_unit)
                if u_mult is not None:
                    out["amount_inr"] = round(out["amount_printed"] * u_mult, 2)
        return out

    used_r2: set[int] = set()
    matched_rows = 0
    consistent_rows = 0
    corroborated_rows: list[dict[str, Any]] = []
    uncorroborated_rows_r1: list[dict[str, Any]] = []
    row_field_mismatches: list[str] = []

    for r1 in rows_1:
        lbl1, q1 = _row_key(r1)
        match_idx: int | None = None
        # Exact normalized label match first, then substring label/quote match
        for i2, r2 in enumerate(rows_2):
            if i2 in used_r2:
                continue
            lbl2, _ = _row_key(r2)
            if lbl1 and lbl2 and lbl1 == lbl2:
                match_idx = i2
                break
        if match_idx is None:
            for i2, r2 in enumerate(rows_2):
                if i2 in used_r2:
                    continue
                lbl2, q2 = _row_key(r2)
                lbl_match = bool(lbl1 and lbl2 and min(len(lbl1), len(lbl2)) >= 6 and (lbl1 in lbl2 or lbl2 in lbl1))
                q_match = bool(q1 and q2 and min(len(q1), len(q2)) >= 8 and (q1 in q2 or q2 in q1))
                if lbl_match or q_match:
                    match_idx = i2
                    break
        if match_idx is None:
            uncorroborated_rows_r1.append(r1)
            continue
        used_r2.add(match_idx)
        matched_rows += 1
        r2 = rows_2[match_idx]
        nums1 = _row_nums(r1)
        nums2 = _row_nums(r2)
        row_ok = True
        all_row_num_keys = sorted(set(nums1.keys()) | set(nums2.keys()))
        for nk in all_row_num_keys:
            if nk not in nums1 or nk not in nums2:
                row_ok = False
                row_field_mismatches.append(f"row '{lbl1[:30]}' missing numeric field '{nk}' on one reader")
            elif not _within_tol(nums1[nk], nums2[nk], abs_tol=abs_tolerance, rel_tol=num_rel_tol):
                row_ok = False
                row_field_mismatches.append(
                    f"row '{lbl1[:30]}'.{nk}: reader1={nums1[nk]:.2f} vs reader2={nums2[nk]:.2f}"
                )
        # Compare non-empty string fields present on both rows
        for sk in sorted(set(r1.keys()) & set(r2.keys())):
            if sk in _meta_skip or sk in nums1 or sk in nums2:
                continue
            if isinstance(r1.get(sk), str) and isinstance(r2.get(sk), str):
                s1 = _norm_text(r1[sk])
                s2 = _norm_text(r2[sk])
                if s1 and s2 and s1 != s2 and not (min(len(s1), len(s2)) >= 4 and (s1 in s2 or s2 in s1)):
                    row_ok = False
                    row_field_mismatches.append(f"row '{lbl1[:30]}'.{sk} text diverges")
        if row_ok:
            consistent_rows += 1
            corroborated_rows.append(r1)
        else:
            uncorroborated_rows_r1.append(r1)

    uncorroborated_rows_r2 = [r2 for i2, r2 in enumerate(rows_2) if i2 not in used_r2]

    match_ratio = matched_rows / max(n1, n2)
    consistent_ratio = consistent_rows / max(n1, n2)
    if row_field_mismatches:
        mismatches.extend(row_field_mismatches[:5])
    if consistent_ratio < 0.75:
        mismatches.append(
            f"per-row verified agreement too low ({consistent_rows}/{max(n1, n2)} = {consistent_ratio:.2f}, required>=0.75)"
        )

    partial_corroboration = bool(corroborated_rows and (uncorroborated_rows_r1 or uncorroborated_rows_r2))
    return len(mismatches) == 0, {
        "mode": "column_sums_and_rows" if is_budget_totals_mode else "generalized",
        "row_counts": [n1, n2],
        "matched_rows": matched_rows,
        "consistent_rows": consistent_rows,
        "corroborated_rows": corroborated_rows,
        "uncorroborated_rows_r1": uncorroborated_rows_r1,
        "uncorroborated_rows_r2": uncorroborated_rows_r2,
        "partial_corroboration": partial_corroboration,
        "match_ratio": round(match_ratio, 4),
        "consistent_ratio": round(consistent_ratio, 4),
        "shared_numeric_columns": shared_num_cols,
        "mismatches": mismatches,
    }


@dataclass
class CrossCheckVerificationResult:
    accepted: bool
    outcome: str = "cleared"
    sanitized_findings: list[dict[str, Any]] = field(default_factory=list)
    cited_reading_ids: list[str] = field(default_factory=list)
    primary_sha256: str = ""
    primary_url: str = ""
    secondary_sha256: str = ""
    secondary_url: str = ""
    errors: list[str] = field(default_factory=list)
    checks: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "outcome": self.outcome,
            "findings_count": len(self.sanitized_findings),
            "cited_reading_ids": self.cited_reading_ids,
            "errors": self.errors,
            "checks": self.checks,
        }


_X1_ROW_META_KEYS = frozenset(
    {"page", "line_number", "label", "verbatim_quote", "year", "fy", "financial_year", "id", "serial_no", "s_no"}
)
_X1_METRIC_SKIP_KEYS = frozenset({"page", "pages", "fiscal_year_start", "fiscal_year_end", "year"})
_X1_ALLOWED_FINDING_FIELDS = frozenset(
    {
        "title",
        "summary",
        "severity",
        "entity_name",
        "jurisdiction",
        "fiscal_year",
        "fiscal_year_start",
        "fiscal_year_end",
        "monetary_exposure_inr",
        "suggested_authority",
        "editorial_interpretation",
        "source_locator",
        "rule_triggered",
        "engine_version",
        "ruleset_version",
        "as_of_date",
        "methodology_code",
    }
)


def _reading_rows_by_page(reading_entry: dict[str, Any]) -> dict[int, list[tuple[int, dict[str, Any], str]]]:
    """Index verified Stage 2 reading rows strictly by their page number (never including summary text)."""
    extraction = reading_entry.get("extraction") if isinstance(reading_entry.get("extraction"), dict) else {}
    default_page_raw = extraction.get("page")
    default_page = int(default_page_raw) if isinstance(default_page_raw, int) and not isinstance(default_page_raw, bool) and default_page_raw >= 1 else 1
    rows = extraction.get("rows") if isinstance(extraction.get("rows"), list) else []
    by_page: dict[int, list[tuple[int, dict[str, Any], str]]] = {}
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        rp_raw = row.get("page", default_page)
        rp = int(rp_raw) if isinstance(rp_raw, int) and not isinstance(rp_raw, bool) and rp_raw >= 1 else default_page
        parts = [str(v) for v in row.values() if v is not None and str(v).strip()]
        by_page.setdefault(rp, []).append((idx, row, _norm_text(" ".join(parts))))
    return by_page


_ENTITY_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "ltd",
        "limited",
        "dept",
        "department",
        "ministry",
        "office",
        "govt",
        "government",
        "state",
        "union",
        "india",
        "corp",
        "corporation",
        "company",
        "board",
        "authority",
        "commission",
    }
)
_RECOVERED_POSITIVE_RE = re.compile(r"\b(?:recovered|recovery\s+effected|recoveries\s+effected|realised|realized)\b", re.IGNORECASE)
_OUTSTANDING_SIGNAL_RE = re.compile(
    r"\b(?:unrecovered|not\s+recovered|pending|outstanding|overdue|unspent|unadjusted|short\s+levy|short\s+collection|balance|sanctioned|budget|avoidable|excess\s+expenditure|irregular|loss|recoverable)\b",
    re.IGNORECASE,
)


def _col_name_inr_multiplier(col_key: str) -> float | None:
    ck = str(col_key or "").strip().lower()
    if ck.endswith(("_cr", "_crore", "_crores")):
        return 10_000_000.0
    if ck.endswith(("_lakh", "_lakhs", "_lac", "_lacs")):
        return 100_000.0
    if ck.endswith(("_inr", "_rs", "_rupees")):
        return 1.0
    return None


def _row_is_purely_recovered(row: dict[str, Any]) -> bool:
    """True when a cited row indicates an already-recovered amount with no outstanding/unrecovered balance."""
    text_parts = [
        str(row.get("status_text") or ""),
        str(row.get("label") or ""),
        str(row.get("verbatim_quote") or ""),
    ]
    joined = " ".join(p for p in text_parts if p.strip())
    if not joined:
        return False
    return bool(_RECOVERED_POSITIVE_RE.search(joined)) and not bool(_OUTSTANDING_SIGNAL_RE.search(joined))


def _entity_distinctive_tokens(name: str) -> list[str]:
    norm = _norm_text(name)
    toks = [w for w in norm.split() if len(w) >= 3 and w not in _ENTITY_STOPWORDS]
    return toks if toks else [w for w in norm.split() if len(w) >= 2]


def _entity_initialisms(name: str) -> set[str]:
    words = [w for w in _norm_text(name).split() if w]
    if len(words) < 2:
        return set()
    out = {"".join(w[0] for w in words)}
    content = [w for w in words if w not in {"of", "the", "and", "for", "in", "on", "to"}]
    if len(content) >= 2:
        out.add("".join(w[0] for w in content))
    no_suffix = [w for w in content if w not in {"ltd", "limited", "corp", "corporation", "company"}]
    if len(no_suffix) >= 2:
        out.add("".join(w[0] for w in no_suffix))
    return {x for x in out if len(x) >= 2}


def _single_entity_name_matches(submitted: str, row_entity: str) -> bool:
    norm_sub = _norm_text(submitted)
    norm_row = _norm_text(row_entity)
    if not norm_sub or not norm_row:
        return False
    if norm_sub == norm_row:
        return True
    # Exact initialism/acronym match (e.g. 'SAIL' <-> 'Steel Authority of India Limited')
    sub_compact = norm_sub.replace(" ", "")
    row_compact = norm_row.replace(" ", "")
    if sub_compact in _entity_initialisms(row_entity) or row_compact in _entity_initialisms(submitted):
        return True
    # Substring match only when the shorter normalized name has >= 2 words and >= 8 chars
    if min(len(norm_sub), len(norm_row)) >= 8 and (norm_sub in norm_row or norm_row in norm_sub):
        shorter = norm_sub if len(norm_sub) <= len(norm_row) else norm_row
        if len(shorter.split()) >= 2:
            return True
    sub_toks = set(_entity_distinctive_tokens(submitted))
    row_toks = set(_entity_distinctive_tokens(row_entity))
    if not sub_toks or not row_toks:
        return False
    overlap = sub_toks & row_toks
    # Require EVERY distinctive token of the shorter name to match AND high symmetric overlap,
    # preventing distinct PSUs like 'Indian Oil Corporation' vs 'Oil and Natural Gas Corporation' from matching on 'oil'.
    if sub_toks <= row_toks or row_toks <= sub_toks:
        return len(overlap) >= 2 or (len(sub_toks) == 1 and len(row_toks) == 1)
    return (len(overlap) / len(sub_toks) >= 0.8) and (len(overlap) / len(row_toks) >= 0.8)


def _entity_matches_rows(entity_name: str, matched_rows: list[dict[str, Any]]) -> bool:
    """Verify the finding's audited entity_name matches at least one cited Stage 2 row (not publisher or another PSU)."""
    norm_ent = _norm_text(entity_name)
    if len(norm_ent) < 2:
        return False
    for row in matched_rows:
        row_ent = str(row.get("entity_name") or "").strip()
        if row_ent:
            # When the verified Stage 2 row carries an explicit entity_name, match strictly against it!
            if _single_entity_name_matches(entity_name, row_ent):
                return True
            continue
        # Fallback when legacy rows have no entity_name column: require full distinctive token coverage in row label/quote
        combined = _norm_text(f"{row.get('label') or ''} {row.get('verbatim_quote') or ''}")
        if not combined:
            continue
        if norm_ent in combined:
            return True
        ent_toks = _entity_distinctive_tokens(entity_name)
        if ent_toks and all(tok in combined for tok in ent_toks):
            return True
    return False


def _derive_grounded_metric_pools(matched_rows: list[dict[str, Any]]) -> tuple[list[float], list[float]]:
    """Compute unit-aware grounded numbers and arithmetic derivations from cited verified Stage 2 rows.

    Returns ``(general_pool, inr_pool)`` where ``inr_pool`` derives rupee figures strictly from each
    row's printed ``unit`` (e.g. ``lakh`` -> ``* 1e5``, ``crore`` -> ``* 1e7``) or explicit column
    unit suffix so a ``3.61 lakh`` row never grounds a ``3.61 crore`` claim.
    """
    from aiwatchdogs.engines.reading_verifier import _extract_numeric_tokens, unit_to_inr_multiplier

    general_pool: list[float] = [float(len(matched_rows))]
    inr_pool: list[float] = []
    col_sums: dict[str, float] = {}
    col_inr_sums: dict[str, float] = {}
    row_num_lists: list[list[float]] = []
    row_inr_totals: list[float] = []
    amount_printed_units: set[float] = set()
    any_unitless_row = False

    for row in matched_rows:
        r_vals: list[float] = []
        r_inr_vals: list[float] = []
        row_unit_mult = unit_to_inr_multiplier(row.get("unit"))
        row_has_unit_info = row_unit_mult is not None
        row_has_printed_with_unit = row_unit_mult is not None and _to_float(row.get("amount_printed")) is not None

        for k, v in row.items():
            if k in _X1_ROW_META_KEYS:
                continue
            fv = _to_float(v)
            if fv is None:
                continue
            # When both amount_printed (+unit) and normalized amount_inr appear on the same row,
            # they represent the SAME single amount — never accumulate both into col_inr_sums["amount_inr"]!
            if k == "amount_inr" and row_has_printed_with_unit:
                general_pool.append(fv)
                inr_pool.append(fv)
                continue
            general_pool.append(fv)
            r_vals.append(fv)

            if k == "amount_printed" and row_unit_mult is not None:
                amount_printed_units.add(row_unit_mult)
                exact_inr = fv * row_unit_mult
                inr_pool.append(exact_inr)
                r_inr_vals.append(exact_inr)
                general_pool.append(exact_inr)
                general_pool.append(exact_inr / 10_000_000.0)
                general_pool.append(exact_inr / 100_000.0)
                col_inr_sums["amount_inr"] = col_inr_sums.get("amount_inr", 0.0) + exact_inr
                col_sums[k] = col_sums.get(k, 0.0) + fv
            else:
                col_mult = _col_name_inr_multiplier(k)
                if col_mult is not None:
                    row_has_unit_info = True
                    exact_inr = fv * col_mult
                    inr_pool.append(exact_inr)
                    r_inr_vals.append(exact_inr)
                    general_pool.append(exact_inr)
                    general_pool.append(exact_inr / 10_000_000.0)
                    general_pool.append(exact_inr / 100_000.0)
                    col_inr_sums[k] = col_inr_sums.get(k, 0.0) + exact_inr
                col_sums[k] = col_sums.get(k, 0.0) + fv

        if not row_has_unit_info and r_vals:
            any_unitless_row = True
        if r_inr_vals:
            row_inr_totals.append(r_inr_vals[0])
        # Also include numeric tokens printed inside the row's verbatim_quote
        for tok in _extract_numeric_tokens(str(row.get("verbatim_quote") or "")):
            general_pool.append(tok)
        if r_vals:
            row_num_lists.append(r_vals)

    # Never sum raw amount_printed across mixed units (e.g. 5 crore + 5 lakh = 10)
    if len(amount_printed_units) > 1:
        col_sums.pop("amount_printed", None)

    sum_vals = list(col_sums.values())
    general_pool.extend(sum_vals)
    inr_sum_vals = list(col_inr_sums.values())
    inr_pool.extend(inr_sum_vals)
    general_pool.extend(inr_sum_vals)
    for sv in inr_sum_vals:
        general_pool.append(sv / 10_000_000.0)
        general_pool.append(sv / 100_000.0)
    if len(row_inr_totals) > 1:
        tot_r_inr = sum(row_inr_totals)
        inr_pool.append(tot_r_inr)
        general_pool.append(tot_r_inr)
        general_pool.append(tot_r_inr / 10_000_000.0)
        general_pool.append(tot_r_inr / 100_000.0)

    # Pairwise arithmetic derivations over column sums, INR sums, and within each cited row
    def _add_pair_derivations(vals: list[float], target_pool: list[float], *, include_ratios: bool = True) -> None:
        capped = vals[:16]
        for i, a in enumerate(capped):
            for j, b in enumerate(capped):
                if i == j:
                    continue
                target_pool.append(a + b)
                target_pool.append(a - b)
                target_pool.append(abs(a - b))
                if include_ratios and abs(a) > 1e-6:
                    target_pool.append(b / a)
                    target_pool.append(100.0 * b / a)
                    target_pool.append(100.0 * (a - b) / a)
                    target_pool.append(100.0 * abs(a - b) / abs(a))

    _add_pair_derivations(sum_vals, general_pool, include_ratios=True)
    _add_pair_derivations(inr_sum_vals, inr_pool, include_ratios=False)
    for iv in list(inr_pool[:120]):
        general_pool.append(iv)
        general_pool.append(iv / 10_000_000.0)
        general_pool.append(iv / 100_000.0)
    for r_vals in row_num_lists:
        _add_pair_derivations(r_vals, general_pool, include_ratios=True)

    # Only fall back to generic crore/lakh conversions if a cited row carried NO explicit unit or unit suffix
    if any_unitless_row and not inr_pool:
        scalable = list(general_pool[:120])
        for v in scalable:
            if 0 < abs(v) < 1e9:
                general_pool.append(v * 1e7)
                general_pool.append(v * 1e5)
            if abs(v) >= 1e5:
                general_pool.append(v / 1e7)
                general_pool.append(v / 1e5)
    return general_pool, inr_pool


def _derive_grounded_metric_pool(matched_rows: list[dict[str, Any]]) -> list[float]:
    general_pool, _ = _derive_grounded_metric_pools(matched_rows)
    return general_pool


def _metric_grounded_in_pool(val: float, pool: list[float]) -> bool:
    for gv in pool:
        if _within_tol(val, gv, abs_tol=0.05, rel_tol=0.01):
            return True
    return False


def verify_cross_check_submission(
    *,
    outcome: str,
    findings_list: list[dict[str, Any]] | None,
    metrics: dict[str, Any] | None,
    verified_readings: dict[str, dict[str, Any]],
    required_reading_id: str | None = None,
) -> CrossCheckVerificationResult:
    """Deterministically verify a Stage 3 (X1) cross-check submission against verified Stage 2 readings."""
    checks: dict[str, str] = {
        "evidence_grounding": "unrecorded",
        "neutrality_privacy": "unrecorded",
        "benign_explanations": "unrecorded",
        "metrics_present": "unrecorded",
    }
    errors: list[str] = []
    clean_outcome = str(outcome or "").strip().lower()

    if not verified_readings:
        return CrossCheckVerificationResult(
            accepted=False,
            outcome=clean_outcome,
            errors=["No verified Stage 2 reading extractions exist in this mission to cross-check."],
            checks=checks,
        )

    rows_by_tid_page = {tid: _reading_rows_by_page(entry) for tid, entry in verified_readings.items()}

    if clean_outcome == "cleared":
        clean_metrics = metrics if isinstance(metrics, dict) else {}
        _, pii_cats = scrub_pii_in_obj(clean_metrics)
        if pii_cats:
            checks["neutrality_privacy"] = "fail"
            return CrossCheckVerificationResult(
                accepted=False,
                outcome="cleared",
                errors=[f"Cleared report contains personal data (DPDP Act 2023): {', '.join(sorted(set(pii_cats)))}."],
                checks=checks,
            )
        summary_str = str(clean_metrics.get("summary") or clean_metrics.get("notes") or "").strip()
        if len(summary_str) < 20 or ("<" in summary_str and ">" in summary_str):
            checks["metrics_present"] = "fail"
            return CrossCheckVerificationResult(
                accepted=False,
                outcome="cleared",
                errors=[
                    "X1 cleared report must include a concrete metrics.summary (>= 20 chars) describing what was checked."
                ],
                checks=checks,
            )
        bad_terms = scan_forbidden_terms(summary_str)
        if bad_terms:
            checks["neutrality_privacy"] = "fail"
            return CrossCheckVerificationResult(
                accepted=False,
                outcome="cleared",
                errors=[f"Cleared report violates neutral wording (BNS Sec 356): {', '.join(sorted(set(bad_terms))[:5])}."],
                checks=checks,
            )
        cited_raw = clean_metrics.get("verified_reading_ids")
        if not isinstance(cited_raw, list) or not cited_raw:
            checks["evidence_grounding"] = "fail"
            return CrossCheckVerificationResult(
                accepted=False,
                outcome="cleared",
                errors=[
                    "X1 cleared report must explicitly list the non-empty metrics.verified_reading_ids examined."
                ],
                checks=checks,
            )
        cited = [str(x).strip() for x in cited_raw if str(x).strip()]
        if not cited:
            checks["evidence_grounding"] = "fail"
            return CrossCheckVerificationResult(
                accepted=False,
                outcome="cleared",
                errors=["metrics.verified_reading_ids must contain at least one valid reading_task_id."],
                checks=checks,
            )
        unknown = [x for x in cited if x not in verified_readings]
        if unknown:
            checks["evidence_grounding"] = "fail"
            return CrossCheckVerificationResult(
                accepted=False,
                outcome="cleared",
                errors=[f"Unknown or unverified reading_task_id(s): {', '.join(unknown[:5])}."],
                checks=checks,
            )
        req_rid = str(required_reading_id or "").strip()
        if req_rid and req_rid not in cited:
            checks["evidence_grounding"] = "fail"
            return CrossCheckVerificationResult(
                accepted=False,
                outcome="cleared",
                errors=[
                    f"X1 cleared report must explicitly examine and list its assigned trigger reading '{req_rid}' "
                    "in metrics.verified_reading_ids."
                ],
                checks=checks,
            )

        first_r = verified_readings[cited[0]]
        checks["evidence_grounding"] = "pass"
        checks["neutrality_privacy"] = "pass"
        checks["benign_explanations"] = "pass"
        checks["metrics_present"] = "pass"
        return CrossCheckVerificationResult(
            accepted=True,
            outcome="cleared",
            cited_reading_ids=cited,
            primary_sha256=str(first_r.get("document_sha256") or ""),
            primary_url=str(first_r.get("source_url") or ""),
            checks=checks,
        )

    if clean_outcome != "finding":
        return CrossCheckVerificationResult(
            accepted=False,
            outcome=clean_outcome,
            errors=[f"X1 cross-check outcome must be 'finding' or 'cleared', got {outcome!r}."],
            checks=checks,
        )

    if not isinstance(findings_list, list) or not findings_list:
        return CrossCheckVerificationResult(
            accepted=False,
            outcome="finding",
            errors=["X1 finding submission must include at least one finding object."],
            checks=checks,
        )
    if len(findings_list) > 10:
        return CrossCheckVerificationResult(
            accepted=False,
            outcome="finding",
            errors=["X1 submission supports at most 10 findings per cross-check task."],
            checks=checks,
        )

    sanitized_findings: list[dict[str, Any]] = []
    all_cited_ids: list[str] = []
    cited_docs: list[tuple[str, str]] = []  # (sha256, url)
    grounding_failed = False
    safety_failed = False
    benign_failed = False
    metrics_failed = False

    for idx, fobj in enumerate(findings_list):
        where = f"findings[{idx}]"
        if not isinstance(fobj, dict):
            errors.append(f"{where} must be a JSON object.")
            continue

        _, pii_cats = scrub_pii_in_obj(fobj)
        if pii_cats:
            safety_failed = True
            errors.append(f"{where} contains personal data (DPDP Act 2023): {', '.join(sorted(set(pii_cats)))}.")
            continue

        title = str(fobj.get("title") or "").strip()
        summary = str(fobj.get("summary") or "").strip()
        severity = str(fobj.get("severity") or "medium").strip().lower()
        if len(title) < 10 or len(title) > 220:
            errors.append(f"{where}.title must be 10..220 characters.")
        if len(summary) < 20 or len(summary) > 3000:
            errors.append(f"{where}.summary must be 20..3000 characters.")
        if severity not in VALID_FINDING_SEVERITIES:
            errors.append(f"{where}.severity must be one of {sorted(VALID_FINDING_SEVERITIES)}.")

        bad_terms = scan_forbidden_terms(title) + scan_forbidden_terms(summary)
        benign_raw = fobj.get("benign_explanations")
        benign_clean: list[str] = []
        if isinstance(benign_raw, list):
            for b in benign_raw:
                bs = str(b or "").strip()
                if len(bs) >= 10:
                    benign_clean.append(bs)
                    bad_terms.extend(scan_forbidden_terms(bs))
        if len(benign_clean) < 2:
            benign_failed = True
            errors.append(
                f"{where}.benign_explanations must include at least 2 concrete non-malicious explanations (>= 10 chars each)."
            )

        if bad_terms:
            safety_failed = True
            errors.append(
                f"{where} violates neutral wording (BNS Sec 356): {', '.join(sorted(set(bad_terms))[:5])}."
            )

        raw_metrics = fobj.get("anomaly_metrics")
        clean_metrics: dict[str, Any] = {}
        has_finite_num = False
        if isinstance(raw_metrics, dict) and raw_metrics:
            for k, v in raw_metrics.items():
                key = str(k).strip()
                if not key:
                    continue
                if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)):
                    clean_metrics[key] = v
                    has_finite_num = True
                elif isinstance(v, (str, bool)) or v is None:
                    clean_metrics[key] = v
        if not clean_metrics or not has_finite_num:
            metrics_failed = True
            errors.append(f"{where}.anomaly_metrics must be a non-empty object containing at least one finite number.")

        raw_quotes = fobj.get("evidence_quotes")
        if not isinstance(raw_quotes, list) or not raw_quotes or len(raw_quotes) > 12:
            grounding_failed = True
            errors.append(f"{where}.evidence_quotes must be a list of 1..12 quotes grounded in verified Stage 2 readings.")
            continue

        clean_quotes: list[dict[str, Any]] = []
        f_doc_pairs: list[tuple[str, str]] = []
        matched_rows_by_key: dict[tuple[str, int], dict[str, Any]] = {}
        for q_idx, qobj in enumerate(raw_quotes):
            q_where = f"{where}.evidence_quotes[{q_idx}]"
            if not isinstance(qobj, dict):
                grounding_failed = True
                errors.append(f"{q_where} must be a JSON object.")
                continue
            rtid = str(qobj.get("reading_task_id") or "").strip()
            if rtid not in verified_readings:
                grounding_failed = True
                errors.append(
                    f"{q_where}.reading_task_id '{rtid or '<missing>'}' is not a verified Stage 2 reading in this mission."
                )
                continue
            r_entry = verified_readings[rtid]
            exp_sha = str(r_entry.get("document_sha256") or "").strip().lower()
            sub_sha = str(qobj.get("document_sha256") or "").strip().lower()
            if not sub_sha or sub_sha != exp_sha:
                grounding_failed = True
                errors.append(
                    f"{q_where}.document_sha256 mismatch for '{rtid}': expected {exp_sha}, got {sub_sha or '<missing>'}."
                )
                continue
            q_page = qobj.get("page")
            if isinstance(q_page, bool) or not isinstance(q_page, int) or q_page < 1:
                grounding_failed = True
                errors.append(f"{q_where}.page must be a positive integer.")
                continue
            vq = str(qobj.get("verbatim_quote") or "").strip()
            norm_vq = _norm_text(vq)
            if len(norm_vq) < 8:
                grounding_failed = True
                errors.append(f"{q_where}.verbatim_quote must be >= 8 normalized characters.")
                continue
            # Page-exact matching strictly against verified rows on q_page (never summary or wrong page!)
            page_rows = rows_by_tid_page.get(rtid, {}).get(q_page, [])
            quote_hits = [(r_idx, r_dict) for r_idx, r_dict, r_norm in page_rows if norm_vq in r_norm]
            if not quote_hits:
                grounding_failed = True
                errors.append(
                    f"{q_where}.verbatim_quote was not found on page {q_page} of verified Stage 2 reading '{rtid}'."
                )
                continue
            for r_idx, r_dict in quote_hits:
                matched_rows_by_key[(rtid, r_idx)] = r_dict
            clean_quotes.append(
                {
                    "reading_task_id": rtid,
                    "document_sha256": exp_sha,
                    "source_url": str(r_entry.get("source_url") or ""),
                    "page": q_page,
                    "verbatim_quote": vq,
                }
            )
            if rtid not in all_cited_ids:
                all_cited_ids.append(rtid)
            doc_pair = (exp_sha, str(r_entry.get("source_url") or ""))
            if doc_pair not in f_doc_pairs:
                f_doc_pairs.append(doc_pair)
            if doc_pair not in cited_docs:
                cited_docs.append(doc_pair)

        # Verify every numeric anomaly_metric, monetary_exposure_inr, entity_name, and fiscal_year against cited rows
        matched_rows_list = list(matched_rows_by_key.values())
        if clean_quotes and matched_rows_list:
            general_pool, inr_pool = _derive_grounded_metric_pools(matched_rows_list)
            if clean_metrics:
                for mk, mv in clean_metrics.items():
                    if mk.lower() in _X1_METRIC_SKIP_KEYS:
                        continue
                    if isinstance(mv, (int, float)) and not isinstance(mv, bool):
                        fval = float(mv)
                        if abs(fval) <= 1e-6:
                            continue
                        mk_mult = _col_name_inr_multiplier(mk)
                        if mk_mult is not None and inr_pool:
                            ok_metric = _metric_grounded_in_pool(fval * mk_mult, inr_pool)
                        else:
                            ok_metric = _metric_grounded_in_pool(fval, general_pool)
                        if not ok_metric:
                            metrics_failed = True
                            errors.append(
                                f"{where}.anomaly_metrics['{mk}']={mv} is not grounded in or unit-consistent "
                                "with the cited verified Stage 2 rows."
                            )

            # Ground monetary_exposure_inr strictly against non-recovered (exposure-eligible) cited rows
            raw_exp = fobj.get("monetary_exposure_inr")
            if raw_exp is not None:
                exp_val = _to_float(raw_exp)
                if exp_val is None or exp_val < 0:
                    metrics_failed = True
                    errors.append(f"{where}.monetary_exposure_inr must be a non-negative finite number.")
                elif exp_val > 1e-6:
                    exposure_eligible_rows = [r for r in matched_rows_list if not _row_is_purely_recovered(r)]
                    if not exposure_eligible_rows:
                        metrics_failed = True
                        errors.append(
                            f"{where}.monetary_exposure_inr must be 0 when all cited rows record already-recovered "
                            "amounts (record recovered money in anomaly_metrics such as recovered_amount_inr; cite "
                            "an unrecovered/outstanding balance row to claim exposure)."
                        )
                    else:
                        exp_general_pool, exp_inr_pool = _derive_grounded_metric_pools(exposure_eligible_rows)
                        exp_pool = exp_inr_pool if exp_inr_pool else exp_general_pool
                        if not _metric_grounded_in_pool(exp_val, exp_pool):
                            metrics_failed = True
                            errors.append(
                                f"{where}.monetary_exposure_inr={exp_val:g} does not match the unit-derived rupee "
                                "amount of the non-recovered (outstanding) cited Stage 2 rows."
                            )

            # Require entity_name to match a cited verified row (blocks misattribution & publisher prefill!)
            raw_entity = str(fobj.get("entity_name") or "").strip()
            rows_carry_entity = any(str(r.get("entity_name") or "").strip() for r in matched_rows_list)
            if raw_entity and ("<" in raw_entity and ">" in raw_entity):
                grounding_failed = True
                errors.append(f"{where}.entity_name contains an unset template placeholder.")
            elif rows_carry_entity and not raw_entity:
                grounding_failed = True
                errors.append(
                    f"{where}.entity_name is required and must match the audited entity printed on the cited row."
                )
            elif raw_entity and not _entity_matches_rows(raw_entity, matched_rows_list):
                grounding_failed = True
                errors.append(
                    f"{where}.entity_name ({raw_entity!r}) does not match the entity printed on the cited Stage 2 row(s)."
                )

        # Reject unset placeholder fiscal_year and never silently fabricate FY2024-25
        raw_fy = str(fobj.get("fiscal_year") or "").strip()
        if raw_fy and ("<" in raw_fy and ">" in raw_fy):
            grounding_failed = True
            errors.append(f"{where}.fiscal_year contains an unset template placeholder.")

        if clean_quotes:
            # Build strictly from allowlisted fields + Hub-verified Stage 2 provenance (never trust client secondary_url or citations!)
            sanitized: dict[str, Any] = {
                k: fobj[k] for k in _X1_ALLOWED_FINDING_FIELDS if k in fobj
            }
            sanitized["title"], _ = scrub_pii(title)
            sanitized["summary"], _ = scrub_pii(summary)
            sanitized["severity"] = severity
            sanitized["fiscal_year"] = raw_fy if raw_fy else "unspecified"
            sanitized["benign_explanations"] = benign_clean
            sanitized["anomaly_metrics"] = clean_metrics
            sanitized["evidence_quotes"] = clean_quotes
            sanitized["citations"] = [
                {
                    "source": q["source_url"],
                    "reading_task_id": q["reading_task_id"],
                    "page": q["page"],
                    "quote": q["verbatim_quote"],
                    "sha256": q["document_sha256"],
                }
                for q in clean_quotes
            ]
            sanitized["artifact_sha256"] = f_doc_pairs[0][0]
            sanitized["source_url"] = f_doc_pairs[0][1]
            sanitized["retrieval_url"] = f_doc_pairs[0][1]
            if len(f_doc_pairs) >= 2:
                sanitized["secondary_sha256"] = f_doc_pairs[1][0]
                sanitized["secondary_url"] = f_doc_pairs[1][1]
            else:
                sanitized["secondary_sha256"] = None
                sanitized["secondary_url"] = None
            sanitized_findings.append(sanitized)

    # Require the assigned trigger reading to be covered (either in finding evidence_quotes or metrics.verified_reading_ids)
    req_rid = str(required_reading_id or "").strip()
    if req_rid:
        examined_in_metrics: list[str] = []
        if isinstance(metrics, dict) and isinstance(metrics.get("verified_reading_ids"), list):
            examined_in_metrics = [str(x).strip() for x in metrics["verified_reading_ids"] if str(x).strip()]
        if req_rid not in all_cited_ids and req_rid not in examined_in_metrics:
            grounding_failed = True
            errors.append(
                f"X1 submission must cover its assigned trigger reading '{req_rid}' in evidence_quotes "
                "or metrics.verified_reading_ids."
            )

    checks["evidence_grounding"] = "fail" if grounding_failed else "pass"
    checks["neutrality_privacy"] = "fail" if safety_failed else "pass"
    checks["benign_explanations"] = "fail" if benign_failed else "pass"
    checks["metrics_present"] = "fail" if metrics_failed else "pass"

    primary_sha, primary_url = cited_docs[0] if cited_docs else ("", "")
    secondary_sha, secondary_url = cited_docs[1] if len(cited_docs) >= 2 else ("", "")

    return CrossCheckVerificationResult(
        accepted=len(errors) == 0 and len(sanitized_findings) > 0,
        outcome="finding",
        sanitized_findings=sanitized_findings,
        cited_reading_ids=all_cited_ids,
        primary_sha256=primary_sha,
        primary_url=primary_url,
        secondary_sha256=secondary_sha,
        secondary_url=secondary_url,
        errors=errors,
        checks=checks,
    )
