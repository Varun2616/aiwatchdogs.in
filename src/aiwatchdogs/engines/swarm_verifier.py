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
from urllib.parse import parse_qs, unquote, urlsplit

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
_PINNED_RAW_GHUSER_PATH_RE = re.compile(r"^/[^/]+/[^/]+/[0-9a-f]{40}/.+")
_PINNED_GH_BLOB_OR_RAW_PATH_RE = re.compile(r"^/[^/]+/[^/]+/(?:raw|blob)/[0-9a-f]{40}/.+")
_PINNED_GITHUB_RAW_PATH_RE = re.compile(r"^/[^/]+/[^/]+/(?:(?:raw|blob)/)?[0-9a-f]{40}/.+")

MAX_SWARM_DISCOVERY_SOURCES = 25
MAX_EDITORIAL_INTERPRETATION_CHARS = 2000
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


_GITHUB_SCOPED_HOSTS: frozenset[str] = frozenset(
    {"raw.githubusercontent.com", "github.com", "www.github.com"}
)


def _canonical_github_host(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    return "github.com" if h == "www.github.com" else h


def _decode_url_path(path: str) -> str:
    """Iteratively percent-decode a URL path (up to 3 rounds) and normalize backslashes."""
    decoded = str(path or "")
    for _ in range(3):
        unq = unquote(decoded)
        if unq == decoded:
            break
        decoded = unq
    return decoded.replace("\\", "/")


def _extract_github_repo_scope(raw: str) -> tuple[str, str, str] | None:
    """Extract ``(canonical_host, owner, repo)`` from a GitHub / raw.githubusercontent URL or scoped entry."""
    s = str(raw or "").strip()
    if not s:
        return None
    if "://" in s:
        parsed = urlsplit(s)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        path = parsed.path or ""
    else:
        if "/" not in s:
            return None
        host_part, _, rest = s.partition("/")
        host = host_part.split(":", 1)[0].strip().lower().rstrip(".")
        path = "/" + rest
    if host not in _GITHUB_SCOPED_HOSTS:
        return None
    decoded = _decode_url_path(path)
    segs = [seg for seg in decoded.split("/") if seg]
    if len(segs) < 2 or segs[0] in {".", ".."} or segs[1] in {".", ".."}:
        return None
    return _canonical_github_host(host), segs[0].lower(), segs[1].lower()


def _parse_allowed_entry(raw: str) -> tuple[str, tuple[str, str] | None]:
    """Parse an allowlist entry into ``(host, (owner, repo) | None)``."""
    scope = _extract_github_repo_scope(raw)
    if scope is not None:
        canon_host, owner, repo = scope
        return canon_host, (owner, repo)
    return normalize_domain(raw), None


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
    """Build the maintainer-approved extra domain/prefix allowlist for a project's S1 discovery.

    When a seed or project source URL points to ``raw.githubusercontent.com`` or ``github.com``,
    the allowlist is scoped strictly to ``<host>/<owner>/<repo>`` rather than opening the entire
    host to arbitrary third-party repositories.
    """
    out: set[str] = set()

    def _add_url_allowlist(url: str) -> None:
        host = normalize_domain(url)
        if not host:
            return
        if host in _GITHUB_SCOPED_HOSTS:
            scope = _extract_github_repo_scope(url)
            if scope is not None:
                canon_host, owner, repo = scope
                out.add(f"{canon_host}/{owner}/{repo}")
                if canon_host == "github.com":
                    out.add(f"raw.githubusercontent.com/{owner}/{repo}")
            return
        out.add(host)

    for url in seed_urls or []:
        _add_url_allowlist(str(url or ""))
    for src in project_sources or []:
        if isinstance(src, dict):
            _add_url_allowlist(str(src.get("url") or ""))
    for dom in explicit_domains or []:
        raw_dom = str(dom or "").strip()
        if not raw_dom:
            continue
        scope = _extract_github_repo_scope(raw_dom)
        if scope is not None:
            canon_host, owner, repo = scope
            out.add(f"{canon_host}/{owner}/{repo}")
        else:
            host = normalize_domain(raw_dom)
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
    decoded_path = _decode_url_path(path)

    if "\x00" in decoded_path:
        return False, "URL path must not contain NUL bytes."
    if ".." in path.replace("\\", "/").split("/") or ".." in decoded_path.split("/"):
        return False, "URL path must not contain '..' segments."
    if host == "raw.github.com":
        return False, "Use immutable commit-pinned raw.githubusercontent.com URLs, not raw.github.com."
    if host == "raw.githubusercontent.com":
        if not (_PINNED_RAW_GHUSER_PATH_RE.match(path) and _PINNED_RAW_GHUSER_PATH_RE.match(decoded_path)):
            return False, "GitHub raw URLs must pin an immutable 40-character lowercase commit SHA."
    if host in {"github.com", "www.github.com"}:
        query_params = parse_qs(parsed.query, keep_blank_values=True)
        raw_vals = [v.strip().lower() for v in query_params.get("raw", [])]
        is_blob_raw = ("/blob/" in path or "/blob/" in decoded_path) and any(v in {"1", "true", "yes"} for v in raw_vals)
        if "/raw/" in path or "/raw/" in decoded_path or is_blob_raw:
            if not (_PINNED_GH_BLOB_OR_RAW_PATH_RE.match(path) and _PINNED_GH_BLOB_OR_RAW_PATH_RE.match(decoded_path)):
                return False, "GitHub raw URLs must pin an immutable 40-character lowercase commit SHA."

    if host in OFFICIAL_PUBLIC_RECORD_HOSTS or any(host.endswith(suf) for suf in OFFICIAL_PUBLIC_RECORD_SUFFIXES):
        return True, ""

    decoded_segs = [seg for seg in decoded_path.split("/") if seg]
    canon_host = _canonical_github_host(host)
    for raw_entry in extra_allowed_domains or set():
        dom_host, repo_scope = _parse_allowed_entry(str(raw_entry or ""))
        if not dom_host:
            continue
        if repo_scope is not None:
            req_owner, req_repo = repo_scope
            if (
                canon_host == dom_host
                and len(decoded_segs) >= 2
                and decoded_segs[0].lower() == req_owner
                and decoded_segs[1].lower() == req_repo
            ):
                return True, ""
        else:
            if host == dom_host or host.endswith(f".{dom_host}") or (dom_host.startswith("www.") and host == dom_host[4:]):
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
        "metadata_schema": "unrecorded",
        "deduplication": "unrecorded",
    }
    errors: list[str] = []
    cap = max(1, min(int(max_sources or 10), MAX_SWARM_DISCOVERY_SOURCES))

    if not isinstance(discovered_sources, list) or not discovered_sources:
        checks["metadata_schema"] = "fail"
        return SourceDiscoveryVerificationResult(
            accepted=False,
            errors=["discovered_sources must be a non-empty list of verified official document objects."],
            checks=checks,
        )
    if len(discovered_sources) > cap:
        checks["content_bounds"] = "fail"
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

    domain_checked = False
    sha_checked = False
    bounds_checked = False
    safety_checked = False
    schema_checked = False
    domain_failed = False
    sha_failed = False
    bounds_failed = False
    safety_failed = False
    schema_failed = False

    for idx, item in enumerate(discovered_sources):
        where = f"discovered_sources[{idx}]"
        if not isinstance(item, dict):
            schema_checked = True
            schema_failed = True
            errors.append(f"{where} must be a JSON object.")
            continue

        # Strip NUL characters BEFORE privacy/safety checks so split digits/terms cannot bypass DPDP/BNS lint
        item = strip_nul_chars(item)

        # Privacy & neutrality check
        safety_checked = True
        _, pii_cats = scrub_pii_in_obj(item)
        if pii_cats:
            safety_failed = True
            errors.append(f"{where} contains personal data (DPDP Act 2023): {', '.join(sorted(set(pii_cats)))}.")
            continue

        domain_checked = True
        url = str(item.get("url") or "").strip()
        ok_url, url_reason = is_official_public_record_url(url, extra_allowed_domains=allowed_domains)
        if not ok_url:
            domain_failed = True
            errors.append(f"{where}.url rejected: {url_reason}")
            continue

        sha_checked = True
        sha = str(item.get("sha256") or "").strip().lower()
        if not _SHA256_RE.match(sha):
            sha_failed = True
            errors.append(f"{where}.sha256 must be a valid 64-character lowercase hex SHA-256.")
            continue

        bounds_checked = True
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

        schema_checked = True
        title = str(item.get("title") or "").replace("\x00", "").strip()
        if len(title) < 6 or len(title) > 220:
            schema_failed = True
            errors.append(f"{where}.title must be 6..220 characters.")
            continue
        publisher = str(item.get("official_publisher") or "").replace("\x00", "").strip()
        if len(publisher) < 2 or len(publisher) > 200:
            schema_failed = True
            errors.append(f"{where}.official_publisher must be 2..200 characters.")
            continue
        rel_quote = str(item.get("relevance_quote") or "").replace("\x00", "").strip()
        if len(_norm_text(rel_quote)) < 10 or len(rel_quote) > 600:
            schema_failed = True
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
            schema_failed = True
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
                schema_failed = True
                errors.append(f"{where}.table_pages must be [start_page, end_page] with 1 <= start <= end.")
                continue

        extraction_goal = str(item.get("extraction_goal") or "").strip()
        if extraction_goal:
            if len(extraction_goal) > 500:
                schema_failed = True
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
                schema_failed = True
                errors.append(f"{where}.required_fields must be a list of up to 20 field names.")
                continue
            req_fields_clean = [str(f).strip() for f in raw_rf if isinstance(f, str) and str(f).strip()]

        exp_gt_clean: dict[str, float] | None = None
        raw_gt = item.get("expected_grand_total")
        if raw_gt is not None:
            if not isinstance(raw_gt, dict) or not raw_gt:
                schema_failed = True
                errors.append(f"{where}.expected_grand_total must be a non-empty numeric map when provided.")
                continue
            exp_gt_clean = {}
            bad_gt = False
            for k, v in raw_gt.items():
                col = str(k).strip()
                num = _to_float(v)
                if not col or num is None:
                    schema_failed = True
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

    checks["official_domains"] = "fail" if domain_failed else ("pass" if domain_checked else "unrecorded")
    checks["sha256_fingerprints"] = "fail" if sha_failed else ("pass" if sha_checked else "unrecorded")
    checks["content_bounds"] = "fail" if bounds_failed else ("pass" if bounds_checked else "unrecorded")
    checks["neutrality_privacy"] = "fail" if safety_failed else ("pass" if safety_checked else "unrecorded")
    checks["metadata_schema"] = "fail" if schema_failed else ("pass" if schema_checked else "unrecorded")

    if not errors and not verified:
        checks["deduplication"] = "fail"
        errors.append("All submitted sources are duplicates of documents already registered for this mission.")
    elif verified:
        checks["deduplication"] = "pass"
    elif skipped_dups:
        checks["deduplication"] = "fail"
    else:
        checks["deduplication"] = "unrecorded"

    # Record explicit per-seed archive coverage so multi-state/multi-portal S1 tasks keep unreviewed
    # archives visibly marked 'unchecked' instead of silently implying every archive was searched.
    reported_outcomes: dict[str, dict[str, Any]] = {}
    if isinstance(seed_outcomes, list):
        for o_idx, o_entry in enumerate(seed_outcomes[:30]):
            if not isinstance(o_entry, dict):
                continue
            # Strip NUL characters BEFORE DPDP/BNS screening so split PII/terms cannot bypass checks.
            o_entry = strip_nul_chars(o_entry)
            _, pii_entry = scrub_pii_in_obj(o_entry)
            if pii_entry:
                safety_failed = True
                errors.append(
                    f"seed_outcomes[{o_idx}] contains personal data (DPDP Act 2023): {', '.join(sorted(set(pii_entry)))}."
                )
                continue
            s_url = str(o_entry.get("seed_url") or o_entry.get("url") or "").strip()
            s_status = str(o_entry.get("status") or "").strip().lower()
            s_notes = str(o_entry.get("notes") or "").strip()[:300]
            if not s_url or ("<" in s_url and ">" in s_url):
                continue
            if s_status not in VALID_SEED_OUTCOME_STATUSES:
                s_status = "unchecked"
            if s_notes:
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


def _within_symmetric_tol(a: float, b: float, *, abs_tol: float, rel_tol: float) -> bool:
    """Symmetric/commutative numeric agreement check: ``verify(a, b) == verify(b, a)``."""
    return abs(a - b) <= max(abs_tol, rel_tol * max(abs(a), abs(b)))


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
    1. Exact numeric column sets and column-sum totals within symmetric tolerance, AND
    2. Whenever both extractions supply ``rows``, row-by-row matching and per-row numeric/text
       field agreement — even when ``printed_grand_total`` is present — so swapping figures
       between two entities on a balanced ledger is caught as a disagreement.
    """
    clean_type = str(document_type or "public_record").strip().lower()
    sums_1: dict[str, float] = {}
    for k, v in (first_column_sums or {}).items():
        fv = _to_float(v)
        if fv is not None:
            sums_1[str(k)] = fv
    sums_2: dict[str, float] = {}
    for k, v in (second_column_sums or {}).items():
        fv = _to_float(v)
        if fv is not None:
            sums_2[str(k)] = fv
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
        if not _within_symmetric_tol(v1, v2, abs_tol=abs_tolerance, rel_tol=num_rel_tol):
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
            elif isinstance(v, str) and any(ch.isdigit() for ch in v):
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

    _polarity_flip_words = frozenset(
        {
            "not",
            "no",
            "non",
            "never",
            "neither",
            "nor",
            "without",
            "pending",
            "outstanding",
            "overdue",
            "unrecovered",
            "unspent",
            "unpaid",
            "unresolved",
            "unsettled",
            "incomplete",
            "unverified",
            "unapproved",
            "disapproved",
            "partially",
            "partial",
            "partly",
            "part",
            "fully",
            "full",
            "yet",
            "still",
            "remains",
            "remaining",
            "balance",
            "unadjusted",
            "unreconciled",
            "unutilized",
            "unutilised",
            "unrealized",
            "unrealised",
            "uncollected",
            "unclaimed",
            "short",
            "excess",
            "denied",
            "rejected",
            "cancelled",
            "canceled",
            "disputed",
            "failed",
            "nil",
            "none",
            "zero",
        }
    )

    def _is_token_subseq(shorter: list[str], longer: list[str]) -> bool:
        n = len(shorter)
        if n == 0 or n > len(longer):
            return False
        return any(longer[i : i + n] == shorter for i in range(len(longer) - n + 1))

    def _row_strings_agree(key_name: str, raw1: str, raw2: str) -> bool:
        if key_name == "unit":
            m1 = unit_to_inr_multiplier(raw1)
            m2 = unit_to_inr_multiplier(raw2)
            if m1 is not None and m2 is not None:
                return m1 == m2
        s1 = _norm_text(raw1)
        s2 = _norm_text(raw2)
        if s1 == s2:
            return True
        if not s1 or not s2:
            return False
        if min(len(s1), len(s2)) < 4:
            return False
        w1 = s1.split()
        w2 = s2.split()
        if (set(w1) & _polarity_flip_words) != (set(w2) & _polarity_flip_words):
            return False
        return _is_token_subseq(w1, w2) or _is_token_subseq(w2, w1)

    used_r2: set[int] = set()
    matched_rows = 0
    consistent_rows = 0
    corroborated_rows: list[dict[str, Any]] = []
    uncorroborated_rows_r1: list[dict[str, Any]] = []
    uncorroborated_rows_r2_disputed: list[dict[str, Any]] = []
    row_field_mismatches: list[str] = []

    def _row_page(row: dict[str, Any], sub: dict[str, Any]) -> int | None:
        raw = row.get("page", sub.get("page"))
        return raw if isinstance(raw, int) and not isinstance(raw, bool) else None

    for r1 in rows_1:
        lbl1, q1 = _row_key(r1)
        p1 = _row_page(r1, first_submission)
        match_idx: int | None = None
        # Prefer same-page matches so repeated labels across pages in different orders pair cleanly.
        for require_same_page in (True, False):
            if match_idx is not None:
                break
            for i2, r2 in enumerate(rows_2):
                if i2 in used_r2:
                    continue
                if require_same_page:
                    p2 = _row_page(r2, second_submission)
                    if p1 is not None and p2 is not None and p1 != p2:
                        continue
                lbl2, _ = _row_key(r2)
                if lbl1 and lbl2 and lbl1 == lbl2:
                    match_idx = i2
                    break
            if match_idx is not None:
                break
            for i2, r2 in enumerate(rows_2):
                if i2 in used_r2:
                    continue
                if require_same_page:
                    p2 = _row_page(r2, second_submission)
                    if p1 is not None and p2 is not None and p1 != p2:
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
        # Reconcile numeric fields where one reader emitted a number (e.g. 0.0) and the other emitted "-" / "nil"
        for nk in list(set(nums1.keys()) ^ set(nums2.keys())):
            if nk not in nums1 and nk in r1:
                fv = _to_float(r1.get(nk))
                if fv is not None:
                    nums1[nk] = fv
            elif nk not in nums2 and nk in r2:
                fv = _to_float(r2.get(nk))
                if fv is not None:
                    nums2[nk] = fv
        row_ok = True
        p2 = _row_page(r2, second_submission)
        if p1 is not None and p2 is not None and p1 != p2:
            row_ok = False
            row_field_mismatches.append(f"row '{lbl1[:30]}'.page: reader1={p1} vs reader2={p2}")
        all_row_num_keys = sorted(set(nums1.keys()) | set(nums2.keys()))
        for nk in all_row_num_keys:
            if nk not in nums1 or nk not in nums2:
                row_ok = False
                row_field_mismatches.append(f"row '{lbl1[:30]}' missing numeric field '{nk}' on one reader")
            elif not _within_symmetric_tol(nums1[nk], nums2[nk], abs_tol=abs_tolerance, rel_tol=num_rel_tol):
                row_ok = False
                row_field_mismatches.append(
                    f"row '{lbl1[:30]}'.{nk}: reader1={nums1[nk]:.2f} vs reader2={nums2[nk]:.2f}"
                )
        # Compare string fields present on both rows (word-bounded, polarity-safe, and blank-sensitive)
        for sk in sorted(set(r1.keys()) & set(r2.keys())):
            if sk in _meta_skip or sk in nums1 or sk in nums2:
                continue
            v1, v2 = r1.get(sk), r2.get(sk)
            if (isinstance(v1, str) or v1 is None) and (isinstance(v2, str) or v2 is None):
                if v1 is None and v2 is None:
                    continue
                if not _row_strings_agree(sk, v1 or "", v2 or ""):
                    row_ok = False
                    row_field_mismatches.append(f"row '{lbl1[:30]}'.{sk} text diverges")
        if row_ok:
            consistent_rows += 1
            corroborated_rows.append(r1)
        else:
            uncorroborated_rows_r1.append(r1)
            uncorroborated_rows_r2_disputed.append(r2)

    uncorroborated_rows_r2 = uncorroborated_rows_r2_disputed + [
        r2 for i2, r2 in enumerate(rows_2) if i2 not in used_r2
    ]

    match_ratio = matched_rows / max(n1, n2)
    consistent_ratio = consistent_rows / max(n1, n2)
    # In strict budget-totals mode (printed Grand Total closure), ANY row field mismatch fails.
    # In generalized partial-corroboration mode, divergent rows are quarantined out of
    # corroborated_rows and fail the whole extraction only when consistent_ratio drops below 0.75.
    if is_budget_totals_mode and row_field_mismatches:
        mismatches.extend(row_field_mismatches[:5])
    if consistent_ratio < 0.75:
        if row_field_mismatches and not is_budget_totals_mode:
            mismatches.extend(row_field_mismatches[:5])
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
        "row_field_mismatches": row_field_mismatches[:5],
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


_DIGIT_COMMA_RE = re.compile(r"(?<=\d),(?=\d)")


def _norm_text_for_quote(text: str) -> str:
    """Normalize text for quote grounding while keeping comma-grouped numbers as single tokens."""
    return _norm_text(_DIGIT_COMMA_RE.sub("", str(text or "")))


def _norm_quote_matches_row(norm_quote: str, norm_row: str) -> bool:
    """Match a quote normalized via ``_norm_text_for_quote`` on token/decimal/sign boundaries.

    Prevents partial-number, comma-split, or sign-stripped substring false matches such as
    ``"1,25,000 outstanding"``, ``"25,000 outstanding"``, ``"000 outstanding"``, ``"11,25"``
    matching ``"11,25,000 outstanding"``, or ``"50.25 crore"`` matching ``"-50.25 crore"``.
    """
    if not norm_quote or not norm_row or norm_quote not in norm_row:
        return False
    first = norm_quote[0]
    last = norm_quote[-1]
    if first.isdigit():
        left_guard = r"(?<!\w)(?<!\d\.)(?<!-)"
    elif first.isalnum() or first == "_":
        left_guard = r"(?<!\w)(?<!\d\.)"
    elif first == ".":
        left_guard = r"(?<!\d)"
    else:
        left_guard = ""
    if last.isalnum() or last == "_":
        right_guard = r"(?!\w)(?!\.\d)"
    elif last == ".":
        right_guard = r"(?!\d)"
    else:
        right_guard = ""
    return re.search(f"{left_guard}{re.escape(norm_quote)}{right_guard}", norm_row) is not None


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
        by_page.setdefault(rp, []).append((idx, row, _norm_text_for_quote(" ".join(parts))))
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
_NEGATED_RECOVERY_RE = re.compile(
    r"\b(?:"
    r"(?:not|never|yet|still|remains?|remaining|failed|unable|cannot|could\s+not|did\s+not|has\s+not|have\s+not|had\s+not|was\s+not|were\s+not|is\s+not|are\s+not)"
    r"(?:\s+(?:yet|been|be|to\s+be|fully|completely)){0,3}"
    r"\s+(?:recovered|realised|realized|effected|collected)"
    r"|to\s+be\s+(?:recovered|realised|realized)"
    r"|(?:partially|partly)\s+(?:recovered|realised|realized)"
    r"|(?:non[\s-]+recovery|no\s+recovery|short\s+recovery|less\s+recovery|pending\s+recovery)"
    r")\b",
    re.IGNORECASE,
)


def _col_name_inr_multiplier(col_key: str) -> float | None:
    ck = str(col_key or "").strip().lower()
    if ck.endswith(("_bn", "_billion", "_billions")):
        return 1_000_000_000.0
    if ck.endswith(("_cr", "_crore", "_crores")):
        return 10_000_000.0
    if ck.endswith(("_mn", "_million", "_millions")):
        return 1_000_000.0
    if ck.endswith(("_lakh", "_lakhs", "_lac", "_lacs")):
        return 100_000.0
    if ck.endswith(("_thousand", "_thousands")):
        return 1_000.0
    if ck.endswith(("_inr", "_rs", "_rupees")):
        return 1.0
    return None


def _row_is_purely_recovered(row: dict[str, Any]) -> bool:
    """True when a cited row indicates an already-recovered amount with no outstanding/unrecovered balance."""
    text_parts = [
        str(row.get("status_text") or ""),
        str(row.get("status") or ""),
        str(row.get("label") or ""),
        str(row.get("verbatim_quote") or ""),
    ]
    joined = " ".join(p for p in text_parts if p.strip())
    if not joined:
        return False
    return (
        bool(_RECOVERED_POSITIVE_RE.search(joined))
        and not bool(_OUTSTANDING_SIGNAL_RE.search(joined))
        and not bool(_NEGATED_RECOVERY_RE.search(joined))
    )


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


_X1_QUOTE_SKIP_KEYS = frozenset({"evidence_quotes", "citations", "verbatim_quote"})


def _scan_forbidden_terms_in_obj(
    obj: Any,
    *,
    skip_keys: frozenset[str] = _X1_QUOTE_SKIP_KEYS,
    max_depth: int = 16,
) -> list[str]:
    """Recursively scan all non-quote string fields/keys for BNS Sec 356 forbidden accusatory terms."""
    hits: list[str] = []

    def _walk(val: Any, depth: int) -> None:
        if depth > max_depth:
            return
        if isinstance(val, str):
            if val.strip():
                hits.extend(scan_forbidden_terms(val))
        elif isinstance(val, dict):
            for k, v in val.items():
                if isinstance(k, str) and k in skip_keys:
                    continue
                if isinstance(k, str) and k.strip():
                    hits.extend(scan_forbidden_terms(k))
                _walk(v, depth + 1)
        elif isinstance(val, (list, tuple)):
            for item in val:
                _walk(item, depth + 1)

    _walk(obj, 0)
    return hits


def _row_matches_entity(entity_name: str, row: dict[str, Any]) -> bool:
    """Return True if a single verified Stage 2 row matches ``entity_name``."""
    norm_ent = _norm_text(entity_name)
    if len(norm_ent) < 2:
        return False
    row_ent = str(row.get("entity_name") or "").strip()
    if row_ent:
        # When the verified Stage 2 row carries an explicit entity_name, match strictly against it!
        return _single_entity_name_matches(entity_name, row_ent)
    # Fallback when legacy rows have no entity_name column: require full distinctive token coverage in row label/quote
    combined = _norm_text(f"{row.get('label') or ''} {row.get('verbatim_quote') or ''}")
    if not combined:
        return False
    if norm_ent in combined:
        return True
    ent_toks = _entity_distinctive_tokens(entity_name)
    return bool(ent_toks and all(tok in combined for tok in ent_toks))


def _entity_matches_rows(entity_name: str, matched_rows: list[dict[str, Any]]) -> bool:
    """Verify the finding's audited entity_name matches at least one cited Stage 2 row (not publisher or another PSU)."""
    return any(_row_matches_entity(entity_name, row) for row in matched_rows)


_NON_MONETARY_COL_EXACT = frozenset(
    {
        "pct",
        "percent",
        "percentage",
        "ratio",
        "rate",
        "count",
        "days",
        "months",
        "years",
        "age",
        "score",
        "index",
        "rank",
        "qty",
        "quantity",
        "unit",
        "units",
        "status",
        "status_text",
        "remarks",
        "notes",
        "entity",
        "entity_name",
        "category",
        "scheme",
        "department",
        "ministry",
        "district",
        "state",
        "jurisdiction",
        "major_head",
        "demand_no",
        "ptr",
    }
)
_NON_MONETARY_COL_SUFFIXES = (
    "_pct",
    "_percent",
    "_percentage",
    "_ratio",
    "_rate",
    "_count",
    "_days",
    "_months",
    "_years",
    "_age",
    "_score",
    "_index",
    "_rank",
    "_no",
    "_number",
    "_qty",
    "_quantity",
    "_km",
    "_schools",
    "_teachers",
    "_students",
    "_bids",
    "_bidders",
    "_ptr",
    "_share",
)


def _is_non_monetary_col(col_key: str) -> bool:
    ck = str(col_key or "").strip().lower()
    if not ck or ck in _NON_MONETARY_COL_EXACT:
        return True
    return ck.endswith(_NON_MONETARY_COL_SUFFIXES)


def _strict_numeric_value(val: Any) -> float | None:
    """Parse genuine numeric values for grounding pools, excluding bare dashes/blanks/nil placeholders."""
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) else None
    if isinstance(val, str):
        s = val.strip()
        if not s or not any(ch.isdigit() for ch in s):
            return None
        return _to_float(s)
    return None


def _strict_exposure_value(val: Any) -> float | None:
    """Strictly parse ``monetary_exposure_inr`` as a finite non-negative float (rejecting dashes/unit text)."""
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) and f >= 0 else None
    if isinstance(val, str):
        s = val.strip()
        if not s or not any(ch.isdigit() for ch in s):
            return None
        cleaned = s.replace(",", "").strip()
        try:
            f = float(cleaned)
        except ValueError:
            return None
        return f if math.isfinite(f) and f >= 0 else None
    return None


def _pick_primary_row_inr(row_inr_by_key: dict[str, float]) -> float | None:
    """Select one representative INR figure per row deterministically (independent of dict insertion order)."""
    if not row_inr_by_key:
        return None
    if "amount_inr" in row_inr_by_key:
        return row_inr_by_key["amount_inr"]
    if "amount_printed" in row_inr_by_key:
        return row_inr_by_key["amount_printed"]
    priority_groups = (
        ("exposure", "unspent", "shortfall", "outstanding", "unrecovered", "pending", "loss", "excess", "variance", "gap", "balance", "cut"),
        ("actual", "expenditure", "spent", "disbursed", "recovered", "recovery", "amount"),
        ("sanctioned", "budget", "be", "allocation", "re", "revised", "total"),
    )
    keys_sorted = sorted(row_inr_by_key.keys())
    for tokens in priority_groups:
        for k in keys_sorted:
            kl = k.lower()
            if any(tok in kl for tok in tokens):
                return row_inr_by_key[k]
    return row_inr_by_key[keys_sorted[0]]


def _derive_grounded_metric_pools(matched_rows: list[dict[str, Any]]) -> tuple[list[float], list[float]]:
    """Compute unit-aware grounded numbers and arithmetic derivations from cited verified Stage 2 rows.

    Returns ``(general_pool, inr_pool)`` where ``inr_pool`` derives rupee figures strictly from each
    row's printed ``unit`` (e.g. ``lakh`` -> ``* 1e5``, ``crore`` -> ``* 1e7``, ``million`` -> ``* 1e6``,
    ``billion`` -> ``* 1e9``) or explicit column unit suffix so a ``3.61 lakh`` row never grounds a
    ``3.61 crore`` claim, and standard budget columns (``be``, ``re``, ``actual``, ``sanctioned``,
    ``spent``, etc.) on unit-tagged rows scale cleanly into ``inr_pool``.
    """
    from aiwatchdogs.engines.reading_verifier import _extract_numeric_tokens, unit_to_inr_multiplier

    general_pool: list[float] = [float(len(matched_rows))]
    inr_pool: list[float] = []
    col_sums: dict[str, float] = {}
    col_units: dict[str, set[float]] = {}
    col_inr_sums: dict[str, float] = {}
    row_num_lists: list[list[float]] = []
    row_inr_lists: list[list[float]] = []
    row_inr_totals: list[float] = []
    any_unitless_row = False

    for row in matched_rows:
        r_vals: list[float] = []
        r_inr_vals: list[float] = []
        row_inr_by_key: dict[str, float] = {}
        row_unit_mult = unit_to_inr_multiplier(row.get("unit"))
        row_has_unit_info = row_unit_mult is not None
        row_has_printed_with_unit = (
            row_unit_mult is not None and _strict_numeric_value(row.get("amount_printed")) is not None
        )

        # Iterate keys in sorted order for 100% deterministic pool construction
        for k in sorted(row.keys()):
            if k in _X1_ROW_META_KEYS:
                continue
            fv = _strict_numeric_value(row[k])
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
                col_units.setdefault(k, set()).add(row_unit_mult)
                exact_inr = fv * row_unit_mult
                inr_pool.append(exact_inr)
                r_inr_vals.append(exact_inr)
                row_inr_by_key[k] = exact_inr
                general_pool.append(exact_inr)
                general_pool.append(exact_inr / 10_000_000.0)
                general_pool.append(exact_inr / 100_000.0)
                col_inr_sums["amount_inr"] = col_inr_sums.get("amount_inr", 0.0) + exact_inr
                col_sums[k] = col_sums.get(k, 0.0) + fv
            else:
                col_mult = _col_name_inr_multiplier(k)
                if col_mult is not None:
                    row_has_unit_info = True
                    col_units.setdefault(k, set()).add(col_mult)
                    exact_inr = fv * col_mult
                    inr_pool.append(exact_inr)
                    r_inr_vals.append(exact_inr)
                    row_inr_by_key[k] = exact_inr
                    general_pool.append(exact_inr)
                    general_pool.append(exact_inr / 10_000_000.0)
                    general_pool.append(exact_inr / 100_000.0)
                    col_inr_sums[k] = col_inr_sums.get(k, 0.0) + exact_inr
                elif row_unit_mult is not None and not _is_non_monetary_col(k):
                    col_units.setdefault(k, set()).add(row_unit_mult)
                    exact_inr = fv * row_unit_mult
                    inr_pool.append(exact_inr)
                    r_inr_vals.append(exact_inr)
                    row_inr_by_key[k] = exact_inr
                    general_pool.append(exact_inr)
                    general_pool.append(exact_inr / 10_000_000.0)
                    general_pool.append(exact_inr / 100_000.0)
                    col_inr_sums[k] = col_inr_sums.get(k, 0.0) + exact_inr
                col_sums[k] = col_sums.get(k, 0.0) + fv

        if not row_has_unit_info and r_vals:
            any_unitless_row = True
        primary_inr = _pick_primary_row_inr(row_inr_by_key)
        if primary_inr is not None:
            row_inr_totals.append(primary_inr)
        # Also include numeric tokens printed inside the row's verbatim_quote
        for tok in sorted(_extract_numeric_tokens(str(row.get("verbatim_quote") or ""))):
            general_pool.append(tok)
        if r_vals:
            row_num_lists.append(r_vals)
        if r_inr_vals:
            row_inr_lists.append(r_inr_vals)

    # Never sum raw values across mixed units (e.g. 5 crore + 5 lakh = 10)
    for col_k, unit_set in col_units.items():
        if len(unit_set) > 1:
            col_sums.pop(col_k, None)

    sum_vals = [col_sums[k] for k in sorted(col_sums.keys())]
    general_pool.extend(sum_vals)
    inr_sum_vals = [col_inr_sums[k] for k in sorted(col_inr_sums.keys())]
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
    for r_inr_vals in row_inr_lists:
        _add_pair_derivations(r_inr_vals, inr_pool, include_ratios=False)
    for iv in list(inr_pool[:160]):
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
        clean_metrics = strip_nul_chars(metrics) if isinstance(metrics, dict) else {}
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
        bad_terms = _scan_forbidden_terms_in_obj(clean_metrics)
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
    schema_failed = False

    if isinstance(metrics, dict) and metrics:
        clean_outer_metrics = strip_nul_chars(metrics)
        _, outer_pii = scrub_pii_in_obj(clean_outer_metrics)
        if outer_pii:
            safety_failed = True
            errors.append(
                f"metrics contains personal data (DPDP Act 2023): {', '.join(sorted(set(outer_pii)))}."
            )
        outer_bad_terms = _scan_forbidden_terms_in_obj(clean_outer_metrics)
        if outer_bad_terms:
            safety_failed = True
            errors.append(
                f"metrics violates neutral wording (BNS Sec 356): {', '.join(sorted(set(outer_bad_terms))[:5])}."
            )
        metrics = clean_outer_metrics

    for idx, fobj in enumerate(findings_list):
        where = f"findings[{idx}]"
        if not isinstance(fobj, dict):
            errors.append(f"{where} must be a JSON object.")
            continue

        # Strip NUL bytes BEFORE DPDP/BNS checks so split PII/defamatory terms cannot bypass verification
        fobj = strip_nul_chars(fobj)

        _, pii_cats = scrub_pii_in_obj(fobj)
        if pii_cats:
            safety_failed = True
            errors.append(f"{where} contains personal data (DPDP Act 2023): {', '.join(sorted(set(pii_cats)))}.")
            continue

        title = str(fobj.get("title") or "").strip()
        summary = str(fobj.get("summary") or "").strip()
        severity = str(fobj.get("severity") or "medium").strip().lower()
        if len(title) < 10 or len(title) > 220:
            schema_failed = True
            errors.append(f"{where}.title must be 10..220 characters.")
        if len(summary) < 20 or len(summary) > 3000:
            schema_failed = True
            errors.append(f"{where}.summary must be 20..3000 characters.")
        if severity not in VALID_FINDING_SEVERITIES:
            schema_failed = True
            errors.append(f"{where}.severity must be one of {sorted(VALID_FINDING_SEVERITIES)}.")

        raw_editorial = fobj.get("editorial_interpretation")
        if raw_editorial is not None:
            if not isinstance(raw_editorial, str):
                schema_failed = True
                errors.append(f"{where}.editorial_interpretation must be a string.")
            elif len(raw_editorial.strip()) > MAX_EDITORIAL_INTERPRETATION_CHARS:
                schema_failed = True
                errors.append(
                    f"{where}.editorial_interpretation must be <= {MAX_EDITORIAL_INTERPRETATION_CHARS} characters."
                )

        # Recursively enforce BNS Sec 356 neutrality across ALL non-quote string fields of the finding
        bad_terms = _scan_forbidden_terms_in_obj(fobj, skip_keys=_X1_QUOTE_SKIP_KEYS)
        benign_raw = fobj.get("benign_explanations")
        benign_clean: list[str] = []
        seen_benign_norm: set[str] = set()
        if isinstance(benign_raw, list):
            for b in benign_raw:
                bs = str(b or "").strip()
                if len(bs) >= 10:
                    bad_terms.extend(scan_forbidden_terms(bs))
                    bnorm = re.sub(r"[^a-z0-9]+", " ", bs.lower()).strip()
                    if bnorm and bnorm not in seen_benign_norm:
                        seen_benign_norm.add(bnorm)
                        benign_clean.append(bs)
        if len(benign_clean) < 2:
            benign_failed = True
            errors.append(
                f"{where}.benign_explanations must include at least 2 distinct concrete non-malicious explanations (>= 10 chars each)."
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
            norm_vq_match = _norm_text_for_quote(vq)
            # Page-exact token-bounded matching strictly against verified rows on q_page (never summary or wrong page!)
            page_rows = rows_by_tid_page.get(rtid, {}).get(q_page, [])
            quote_hits = [
                (r_idx, r_dict)
                for r_idx, r_dict, r_norm in page_rows
                if _norm_quote_matches_row(norm_vq_match, r_norm)
            ]
            if not quote_hits:
                grounding_failed = True
                errors.append(
                    f"{q_where}.verbatim_quote was not found on page {q_page} of verified Stage 2 reading '{rtid}'."
                )
                continue
            # Reject overly generic quotes that match multiple distinct entities/rows on the page
            distinct_hit_entities = {
                _norm_text(str(r_dict.get("entity_name") or ""))
                for _, r_dict in quote_hits
                if str(r_dict.get("entity_name") or "").strip()
            }
            distinct_hit_labels = {
                _norm_text(str(r_dict.get("label") or ""))
                for _, r_dict in quote_hits
                if str(r_dict.get("label") or "").strip()
            }
            if len(distinct_hit_entities) > 1:
                grounding_failed = True
                errors.append(
                    f"{q_where}.verbatim_quote is too generic: it matches {len(distinct_hit_entities)} distinct "
                    f"entities on page {q_page} of '{rtid}'. Cite a row-specific quote identifying the audited entity."
                )
                continue
            if len(quote_hits) > 1 and len(distinct_hit_labels) > 1 and len(norm_vq) < 24:
                grounding_failed = True
                errors.append(
                    f"{q_where}.verbatim_quote is too generic: it matches multiple distinct rows on page {q_page} of '{rtid}'."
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

        # Verify entity_name FIRST, then ground anomaly_metrics and monetary_exposure_inr STRICTLY
        # against rows matching entity_name (preventing cross-row Entity B -> Entity A misattribution!).
        matched_rows_list = list(matched_rows_by_key.values())
        if clean_quotes and matched_rows_list:
            raw_entity = str(fobj.get("entity_name") or "").strip()
            rows_carry_entity = any(str(r.get("entity_name") or "").strip() for r in matched_rows_list)
            entity_rows_for_grounding: list[dict[str, Any]] = matched_rows_list
            if raw_entity and ("<" in raw_entity and ">" in raw_entity):
                grounding_failed = True
                errors.append(f"{where}.entity_name contains an unset template placeholder.")
            elif rows_carry_entity and not raw_entity:
                grounding_failed = True
                errors.append(
                    f"{where}.entity_name is required and must match the audited entity printed on the cited row."
                )
            elif raw_entity:
                entity_matched = [r for r in matched_rows_list if _row_matches_entity(raw_entity, r)]
                if not entity_matched:
                    grounding_failed = True
                    errors.append(
                        f"{where}.entity_name ({raw_entity!r}) does not match the entity printed on the cited Stage 2 row(s)."
                    )
                else:
                    entity_rows_for_grounding = entity_matched

            general_pool, inr_pool = _derive_grounded_metric_pools(entity_rows_for_grounding)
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
                                "with the cited verified Stage 2 rows for this entity."
                            )

            # Ground monetary_exposure_inr strictly against non-recovered (exposure-eligible) entity-matched rows
            raw_exp = fobj.get("monetary_exposure_inr")
            normalized_exp: float | None = None
            if raw_exp is not None:
                exp_val = _strict_exposure_value(raw_exp)
                if exp_val is None or exp_val < 0:
                    metrics_failed = True
                    errors.append(f"{where}.monetary_exposure_inr must be a non-negative finite number.")
                else:
                    normalized_exp = float(exp_val)
                    if exp_val > 1e-6:
                        exposure_eligible_rows = [r for r in entity_rows_for_grounding if not _row_is_purely_recovered(r)]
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
                                    "amount of the non-recovered (outstanding) cited Stage 2 rows for this entity."
                                )
        else:
            raw_exp = fobj.get("monetary_exposure_inr")
            normalized_exp = _strict_exposure_value(raw_exp) if raw_exp is not None else None
            if raw_exp is not None and normalized_exp is None:
                metrics_failed = True
                errors.append(f"{where}.monetary_exposure_inr must be a non-negative finite number.")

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
            if "monetary_exposure_inr" in sanitized:
                if normalized_exp is not None:
                    sanitized["monetary_exposure_inr"] = normalized_exp
                else:
                    sanitized.pop("monetary_exposure_inr", None)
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
    if schema_failed:
        checks["schema_fields"] = "fail"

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
