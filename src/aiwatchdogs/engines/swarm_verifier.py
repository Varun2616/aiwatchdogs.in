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
from aiwatchdogs.engines.reading_verifier import (
    DEFAULT_ABS_TOLERANCE,
    DEFAULT_REL_TOLERANCE,
    _norm_text,
    _to_float,
    _within_tol,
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


@dataclass
class SourceDiscoveryVerificationResult:
    accepted: bool
    verified_sources: list[dict[str, Any]] = field(default_factory=list)
    skipped_duplicates: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    checks: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "verified_count": len(self.verified_sources),
            "skipped_duplicates": self.skipped_duplicates,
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

        title = str(item.get("title") or "").strip()
        if len(title) < 6 or len(title) > 220:
            errors.append(f"{where}.title must be 6..220 characters.")
            continue
        publisher = str(item.get("official_publisher") or "").strip()
        if len(publisher) < 2 or len(publisher) > 200:
            errors.append(f"{where}.official_publisher must be 2..200 characters.")
            continue
        rel_quote = str(item.get("relevance_quote") or "").strip()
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

    return SourceDiscoveryVerificationResult(
        accepted=len(errors) == 0 and len(verified) > 0,
        verified_sources=verified,
        skipped_duplicates=skipped_dups,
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
        return out

    used_r2: set[int] = set()
    matched_rows = 0
    consistent_rows = 0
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

    match_ratio = matched_rows / max(n1, n2)
    consistent_ratio = consistent_rows / max(n1, n2)
    if row_field_mismatches:
        mismatches.extend(row_field_mismatches[:5])
    if consistent_ratio < 0.75:
        mismatches.append(
            f"per-row verified agreement too low ({consistent_rows}/{max(n1, n2)} = {consistent_ratio:.2f}, required>=0.75)"
        )

    return len(mismatches) == 0, {
        "mode": "column_sums_and_rows" if is_budget_totals_mode else "generalized",
        "row_counts": [n1, n2],
        "matched_rows": matched_rows,
        "consistent_rows": consistent_rows,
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


def _derive_grounded_metric_pool(matched_rows: list[dict[str, Any]]) -> list[float]:
    """Compute all deterministically grounded numbers and standard arithmetic derivations from cited rows."""
    from aiwatchdogs.engines.reading_verifier import _extract_numeric_tokens

    pool: list[float] = [float(len(matched_rows))]
    col_sums: dict[str, float] = {}
    row_num_lists: list[list[float]] = []

    for row in matched_rows:
        r_vals: list[float] = []
        for k, v in row.items():
            if k in _X1_ROW_META_KEYS:
                continue
            fv = _to_float(v)
            if fv is not None:
                pool.append(fv)
                r_vals.append(fv)
                col_sums[k] = col_sums.get(k, 0.0) + fv
        # Also include numeric tokens printed inside the row's verbatim_quote
        for tok in _extract_numeric_tokens(str(row.get("verbatim_quote") or "")):
            pool.append(tok)
        if r_vals:
            row_num_lists.append(r_vals)

    sum_vals = list(col_sums.values())
    pool.extend(sum_vals)

    # Pairwise arithmetic derivations over column sums and within each cited row
    def _add_pair_derivations(vals: list[float]) -> None:
        capped = vals[:16]
        for i, a in enumerate(capped):
            for j, b in enumerate(capped):
                if i == j:
                    continue
                pool.append(a + b)
                pool.append(a - b)
                pool.append(abs(a - b))
                if abs(a) > 1e-6:
                    pool.append(b / a)
                    pool.append(100.0 * b / a)
                    pool.append(100.0 * (a - b) / a)
                    pool.append(100.0 * abs(a - b) / abs(a))

    _add_pair_derivations(sum_vals)
    for r_vals in row_num_lists:
        _add_pair_derivations(r_vals)

    # Include crore/lakh INR scale conversions for base figures, column sums, and direct diffs
    scalable = list(pool[:120])
    for v in scalable:
        if 0 < abs(v) < 1e9:
            pool.append(v * 1e7)  # crore -> INR
            pool.append(v * 1e5)  # lakh -> INR
        if abs(v) >= 1e5:
            pool.append(v / 1e7)  # INR -> crore
            pool.append(v / 1e5)  # INR -> lakh
    return pool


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

        # Verify every numeric anomaly_metric is deterministically grounded in / derivable from matched cited rows
        if clean_quotes and matched_rows_by_key and clean_metrics:
            grounded_pool = _derive_grounded_metric_pool(list(matched_rows_by_key.values()))
            for mk, mv in clean_metrics.items():
                if mk.lower() in _X1_METRIC_SKIP_KEYS:
                    continue
                if isinstance(mv, (int, float)) and not isinstance(mv, bool):
                    if abs(float(mv)) > 1e-6 and not _metric_grounded_in_pool(float(mv), grounded_pool):
                        metrics_failed = True
                        errors.append(
                            f"{where}.anomaly_metrics['{mk}']={mv} is not grounded in or arithmetically derivable "
                            "from the cited verified Stage 2 rows."
                        )

        if clean_quotes:
            # Build strictly from allowlisted fields + Hub-verified Stage 2 provenance (never trust client secondary_url or citations!)
            sanitized: dict[str, Any] = {
                k: fobj[k] for k in _X1_ALLOWED_FINDING_FIELDS if k in fobj
            }
            sanitized["title"], _ = scrub_pii(title)
            sanitized["summary"], _ = scrub_pii(summary)
            sanitized["severity"] = severity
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
