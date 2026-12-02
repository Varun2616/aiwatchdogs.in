"""Deterministic zero-cost verifier for AI-extracted public document tables.

When a volunteer's AI model reads a messy or scanned government PDF (such as the 17
broken Union Budget statements or image-only State budgets), this verifier checks the
returned structured JSON deterministically for ₹0:

1. **Vertical Grand Total closure:** column sums across extracted rows must equal the
   printed Grand Total within rounding tolerance (default ±0.05 or 0.1%).
2. **Horizontal row cross-checks:** when Revenue + Capital = Total (or Charged + Voted =
   Total) fields are present, each row is checked horizontally to catch swapped columns.
3. **Column header anchoring:** requires explicit quoted column headings when text is
   available so adjacent columns (e.g., BE vs RE, FY24 vs FY25) cannot be silently swapped.
4. **Verbatim quote check:** when the pinned PDF page has an extractable text layer,
   every returned row's verbatim quote is confirmed against the page text. If the page is
   an image-only scan (no text layer), the result is marked `requires_second_model` so
   the Hub routes it for independent 2-model cross-check instead of trusting a single scan.
5. **Seeded known-answer (golden) calibration:** when expected reference values are
   supplied, computes exact critical-field accuracy (0.0 to 1.0) so reader quality is
   measured empirically rather than from self-reported model labels.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any

from aiwatchdogs.core.safety import scan_forbidden_terms, scrub_pii_in_obj
from aiwatchdogs.hub.database import strip_nul_chars

_WS_RE = re.compile(r"\s+")
_PUNCT_NORM_RE = re.compile(r"[^\w.%₹/-]+")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_NUM_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])(-?\d[\d,]*(?:\.\d+)?)(?![A-Za-z0-9_])")
_SUMMARY_QUOTE_RE = re.compile(
    r"(?:\bgrand\s+total\b|\bsub[\s-]*total\b|\bnet\s+total\b|\btotal\s*[-–—:]"
    r"|\btotal\s+-?\d[\d,]*(?:\.\d+)?"
    r"|^\s*(?:gross|net|revenue|capital)\s+(?:-?\d[\d,]*(?:\.\d+)?|\.{2,}))",
    re.IGNORECASE,
)
_SUMMARY_LABEL_EXACT = frozenset(
    {"grand total", "total", "sub total", "subtotal", "gross", "net", "revenue", "capital"}
)
_SUMMARY_LABEL_PREFIX_RE = re.compile(
    r"^(?:grand\s+total|sub[\s-]*total|net\s+total|total\s*[-–—:])",
    re.IGNORECASE,
)

DEFAULT_ABS_TOLERANCE = 0.05  # ₹0.05 crore (standard two-decimal budget rounding)
DEFAULT_REL_TOLERANCE = 0.001  # 0.1%


def _extract_numeric_tokens(text: str) -> set[float]:
    """Extract all finite numeric values appearing in a page or quote snippet."""
    vals: set[float] = set()
    for match in _NUM_TOKEN_RE.finditer(str(text or "")):
        raw = match.group(1).replace(",", "")
        try:
            f = float(raw)
        except ValueError:
            continue
        if math.isfinite(f):
            vals.add(round(f, 4))
    return vals


def _num_present_in_set(val: float, token_set: set[float], tol: float = 0.005) -> bool:
    rounded = round(val, 4)
    if rounded in token_set:
        return True
    return any(abs(rounded - tok) <= tol for tok in token_set)


def _norm_text(text: str) -> str:
    collapsed = _WS_RE.sub(" ", str(text or "").strip().lower())
    return _PUNCT_NORM_RE.sub(" ", collapsed).strip()


def _is_meaningful_header(header: str) -> bool:
    """True when a column header normalizes to a non-empty string with at least one alphanumeric char."""
    norm = _norm_text(header)
    return bool(norm) and any(ch.isalnum() for ch in norm)


def _is_pure_numeric_continuation_line(raw_line: str) -> bool:
    """True when a wrapped PDF line holds only figures/nil markers (no words, no new row label)."""
    s = str(raw_line or "").strip()
    if not s or _SUMMARY_QUOTE_RE.search(s):
        return False
    if re.search(r"[A-Za-z]", s):
        return False
    return bool(_extract_numeric_tokens(s))


def _to_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) else None
    if isinstance(val, str):
        cleaned = val.strip().replace(",", "").replace("₹", "").replace("Rs.", "").replace("Rs", "").strip()
        if cleaned in ("", "-", "—", "–", "nil", "Nil", "NIL", "…", "..."):
            return 0.0
        try:
            f = float(cleaned)
            return f if math.isfinite(f) else None
        except ValueError:
            return None
    return None


def _within_tol(observed: float, expected: float, *, abs_tol: float, rel_tol: float) -> bool:
    diff = abs(observed - expected)
    return diff <= max(abs_tol, abs(expected) * rel_tol)


@dataclass
class ReadingVerificationResult:
    accepted: bool
    verification_mode: str  # "deterministic_verified" | "requires_second_model" | "rejected"
    checks: dict[str, str]
    column_sums: dict[str, float] = field(default_factory=dict)
    printed_grand_total: dict[str, float] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    golden_accuracy: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "verification_mode": self.verification_mode,
            "checks": dict(self.checks),
            "column_sums": dict(self.column_sums),
            "printed_grand_total": dict(self.printed_grand_total),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "golden_accuracy": self.golden_accuracy,
        }


def _check_horizontal_triples(
    record: dict[str, Any],
    *,
    label_prefix: str,
    abs_tol: float,
    rel_tol: float,
) -> tuple[int, int, list[str]]:
    """Check Revenue+Capital=Total, Plan+Non-Plan=Total, Charged+Voted=Total (both bare and prefixed)."""
    checked = 0
    failed = 0
    errors: list[str] = []
    triple_specs: list[tuple[str, str, str]] = [
        ("revenue", "capital", "total"),
        ("plan", "non_plan", "total"),
        ("charged", "voted", "total"),
    ]
    # Also discover multi-period prefixed triples such as actual_plan / actual_non_plan / actual_total
    # or be_2022_23_revenue / be_2022_23_capital / be_2022_23_total.
    keys = [str(k) for k in record.keys()]
    seen_triples: set[tuple[str, str, str]] = set(triple_specs)
    for key in keys:
        for left_suf, right_suf, tot_suf in (
            ("_revenue", "_capital", "_total"),
            ("_plan", "_non_plan", "_total"),
            ("_charged", "_voted", "_total"),
        ):
            if key.endswith(left_suf):
                prefix = key[: -len(left_suf)]
                triple = (f"{prefix}{left_suf}", f"{prefix}{right_suf}", f"{prefix}{tot_suf}")
                if triple not in seen_triples:
                    seen_triples.add(triple)
                    triple_specs.append(triple)

    for k_left, k_right, k_tot in triple_specs:
        left_val = _to_float(record.get(k_left))
        right_val = _to_float(record.get(k_right))
        tot_val = _to_float(record.get(k_tot))
        if left_val is not None and right_val is not None and tot_val is not None:
            checked += 1
            if not _within_tol(left_val + right_val, tot_val, abs_tol=abs_tol, rel_tol=rel_tol):
                failed += 1
                errors.append(
                    f"{label_prefix} horizontal mismatch: {k_left} ({left_val:.2f}) + "
                    f"{k_right} ({right_val:.2f}) != {k_tot} ({tot_val:.2f})."
                )
    return checked, failed, errors


def verify_budget_extraction(
    submission: dict[str, Any],
    *,
    expected_sha256: str | None = None,
    page_text: str | None = None,
    page_texts: dict[int, str] | None = None,
    expected_grand_total: dict[str, float] | None = None,
    max_page: int | None = None,
    min_rows: int = 1,
    require_text_verification: bool = False,
    golden_expected: dict[str, Any] | None = None,
    min_golden_accuracy: float | None = None,
    abs_tolerance: float = DEFAULT_ABS_TOLERANCE,
    rel_tolerance: float = DEFAULT_REL_TOLERANCE,
) -> ReadingVerificationResult:
    """Deterministically verify an AI-extracted budget table submission (single-page or multi-page)."""
    errors: list[str] = []
    warnings: list[str] = []
    checks: dict[str, str] = {
        "document_digest": "unrecorded",
        "vertical_grand_total": "unrecorded",
        "grand_total_anchor": "unrecorded",
        "horizontal_row_totals": "unrecorded",
        "column_headers_anchored": "unrecorded",
        "verbatim_quotes": "unrecorded",
        "row_figures_grounded": "unrecorded",
        "neutrality_privacy": "unrecorded",
    }

    if not isinstance(submission, dict):
        return ReadingVerificationResult(
            accepted=False,
            verification_mode="rejected",
            checks=checks,
            column_sums={},
            printed_grand_total={},
            errors=["Submission must be a JSON object."],
        )

    # Strip NUL characters BEFORE privacy/neutrality checks so split PII/terms cannot bypass DPDP/BNS lint
    submission = strip_nul_chars(submission)

    # 1. Privacy & neutrality lint
    _, pii_hits = scrub_pii_in_obj(submission)
    forbidden_hits: list[str] = []
    for row in submission.get("rows") or []:
        if isinstance(row, dict):
            forbidden_hits.extend(scan_forbidden_terms(str(row.get("label") or "")))
    if pii_hits or forbidden_hits:
        checks["neutrality_privacy"] = "fail"
        if pii_hits:
            errors.append(f"PII detected in extracted fields ({len(pii_hits)} hit(s)).")
        if forbidden_hits:
            errors.append(f"Non-neutral terms detected: {', '.join(sorted(set(forbidden_hits)))}.")
    else:
        checks["neutrality_privacy"] = "pass"

    # 2. Document digest + page binding
    sub_sha = str(submission.get("document_sha256") or "").strip().lower()
    exp_sha = str(expected_sha256 or "").strip().lower()
    page_no = submission.get("page")
    pages_list = submission.get("pages")
    if page_no is None and isinstance(pages_list, list) and pages_list:
        first_p = pages_list[0]
        if isinstance(first_p, int) and not isinstance(first_p, bool) and first_p >= 1:
            page_no = first_p
    effective_max_page = max_page
    if page_texts:
        known_pgs = [k for k in page_texts.keys() if isinstance(k, int) and not isinstance(k, bool) and k >= 1]
        if known_pgs:
            max_known = max(known_pgs)
            if effective_max_page is None or max_known > effective_max_page:
                effective_max_page = max_known
    if not isinstance(page_no, int) or isinstance(page_no, bool) or page_no < 1:
        errors.append("'page' must be a positive integer (>= 1).")
    elif effective_max_page is not None and page_no > effective_max_page:
        errors.append(f"'page' ({page_no}) exceeds document page count ({effective_max_page}).")

    if exp_sha:
        if sub_sha == exp_sha:
            checks["document_digest"] = "pass"
        else:
            checks["document_digest"] = "fail"
            errors.append(f"document_sha256 mismatch (expected {exp_sha[:12]}, got {sub_sha[:12] or 'missing'}).")
    elif sub_sha and _SHA256_RE.match(sub_sha):
        checks["document_digest"] = "pass"
    else:
        checks["document_digest"] = "fail"
        errors.append("Missing valid 64-char hex 'document_sha256'.")

    rows = submission.get("rows")
    if not isinstance(rows, list) or not rows:
        errors.append("'rows' must be a non-empty list of extracted table rows.")
        return ReadingVerificationResult(
            accepted=False,
            verification_mode="rejected",
            checks=checks,
            column_sums={},
            printed_grand_total={},
            errors=errors,
            warnings=warnings,
        )
    if min_rows > 1 and len(rows) < min_rows:
        errors.append(
            f"Expected at least {min_rows} extracted leaf rows for this multi-line statement, got {len(rows)}."
        )

    # Build normalized text, raw line lists, and numeric-token lookups across one or more pages
    raw_pages_lines: dict[int, list[tuple[str, str]]] = {}
    norm_pages: dict[int, str] = {}
    page_num_tokens: dict[int, set[float]] = {}
    if isinstance(page_texts, dict):
        for p_idx, p_txt in page_texts.items():
            try:
                p_int = int(p_idx)
            except (TypeError, ValueError):
                continue
            raw_p = str(p_txt or "")
            raw_pages_lines[p_int] = [(ln, _norm_text(ln)) for ln in raw_p.splitlines() if ln.strip()]
            norm_pages[p_int] = _norm_text(raw_p)
            page_num_tokens[p_int] = _extract_numeric_tokens(raw_p)
    if page_text is not None:
        key_p = page_no if isinstance(page_no, int) and page_no >= 1 else 1
        raw_pages_lines.setdefault(
            key_p, [(ln, _norm_text(ln)) for ln in str(page_text).splitlines() if ln.strip()]
        )
        norm_pages.setdefault(key_p, _norm_text(page_text))
        page_num_tokens.setdefault(key_p, _extract_numeric_tokens(page_text))
    text_backed_pages = {p for p, txt in norm_pages.items() if len(txt) >= 20}
    combined_norm_text = " ".join(norm_pages[p] for p in sorted(text_backed_pages))
    combined_num_tokens: set[float] = set()
    for p in text_backed_pages:
        combined_num_tokens.update(page_num_tokens.get(p, set()))
    has_text_layer = bool(text_backed_pages)
    if require_text_verification and not has_text_layer:
        errors.append("Server-side text verification is required for this document, but no page text layer was loaded.")

    # 3. Column headers anchoring (anti-column-swap check)
    raw_headers = submission.get("column_headers")
    if isinstance(raw_headers, list) and any(str(h or "").strip() for h in raw_headers):
        nonempty_hdrs = [str(h).strip() for h in raw_headers if str(h or "").strip()]
        invalid_hdrs = [h for h in nonempty_hdrs if not _is_meaningful_header(h)]
        if invalid_hdrs:
            checks["column_headers_anchored"] = "fail"
            errors.append(
                f"Column header(s) must contain alphanumeric text, not punctuation-only strings: {', '.join(invalid_hdrs[:3])}."
            )
        elif has_text_layer:
            missing_hdrs = [
                h for h in nonempty_hdrs if _norm_text(h) not in combined_norm_text
            ]
            if missing_hdrs:
                checks["column_headers_anchored"] = "fail"
                errors.append(f"Column header(s) not found on cited page(s): {', '.join(missing_hdrs[:3])}.")
            else:
                checks["column_headers_anchored"] = "pass"
        else:
            checks["column_headers_anchored"] = "unrecorded"
            warnings.append("No text layer provided; column headers require text verification or 2-model check.")
    else:
        checks["column_headers_anchored"] = "fail"
        errors.append("'column_headers' must quote the printed table column headings to prevent column swaps.")

    # 4. Vertical Grand Total check + Official Grand Total Anchor + Horizontal row cross-check
    printed_gt_raw = submission.get("printed_grand_total")
    printed_gt: dict[str, float] = {}
    if isinstance(printed_gt_raw, dict):
        for col, raw_val in printed_gt_raw.items():
            num = _to_float(raw_val)
            if num is not None:
                printed_gt[str(col).strip()] = num

    if not printed_gt:
        checks["vertical_grand_total"] = "fail"
        errors.append("'printed_grand_total' must provide at least one numeric printed column total.")

    # Official Grand Total anchor check (prevents fabricated self-consistent tables)
    if isinstance(expected_grand_total, dict) and expected_grand_total:
        anchor_mismatches: list[str] = []
        for col, raw_exp in expected_grand_total.items():
            exp_val = _to_float(raw_exp)
            if exp_val is None:
                continue
            obs_gt = printed_gt.get(col)
            if obs_gt is None:
                anchor_mismatches.append(f"{col}: missing from printed_grand_total (expected {exp_val:.2f})")
            elif not _within_tol(obs_gt, exp_val, abs_tol=abs_tolerance, rel_tol=rel_tolerance):
                anchor_mismatches.append(f"{col}: submitted Grand Total={obs_gt:.2f} != official={exp_val:.2f}")
        if anchor_mismatches:
            checks["grand_total_anchor"] = "fail"
            errors.append("Official Grand Total anchor mismatch: " + "; ".join(anchor_mismatches))
        else:
            checks["grand_total_anchor"] = "pass"

    column_sums: dict[str, float] = {col: 0.0 for col in printed_gt}
    horizontal_checked = 0
    horizontal_failed = 0
    quote_checked = 0
    quote_failed = 0
    grounded_checked = 0
    grounded_failed = 0
    non_zero_rows = 0
    unverified_scan_rows = 0
    seen_nonzero_quotes: set[tuple[int, str]] = set()

    if printed_gt:
        gt_h_chk, gt_h_fail, gt_h_errs = _check_horizontal_triples(
            printed_gt,
            label_prefix="printed_grand_total",
            abs_tol=abs_tolerance,
            rel_tol=rel_tolerance,
        )
        horizontal_checked += gt_h_chk
        horizontal_failed += gt_h_fail
        errors.extend(gt_h_errs)

    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"rows[{idx}] must be an object.")
            continue

        row_page = row.get("page", page_no)
        if not isinstance(row_page, int) or isinstance(row_page, bool) or row_page < 1:
            errors.append(f"rows[{idx}].page must be a positive integer (>= 1).")
            row_page = page_no if isinstance(page_no, int) else 1
        elif effective_max_page is not None and row_page > effective_max_page:
            errors.append(f"rows[{idx}].page ({row_page}) exceeds document page count ({effective_max_page}).")

        # Accumulate vertical totals for every column declared in printed_grand_total
        row_nonzero_vals: list[tuple[str, float]] = []
        for col in printed_gt:
            val = _to_float(row.get(col))
            if val is None:
                errors.append(f"rows[{idx}] is missing numeric value for column '{col}'.")
            else:
                column_sums[col] += val
                if abs(val) > 1e-6:
                    row_nonzero_vals.append((col, val))
        if row_nonzero_vals:
            non_zero_rows += 1

        # Reject summary/subtotal labels that would bypass leaf-row extraction
        raw_label = str(row.get("label") or "").strip()
        norm_label = _norm_text(raw_label)
        if norm_label in _SUMMARY_LABEL_EXACT or _SUMMARY_LABEL_PREFIX_RE.match(raw_label):
            quote_failed += 1
            errors.append(
                f"rows[{idx}] label {raw_label!r} looks like a summary/total line rather than a leaf budget entry."
            )

        # Horizontal checks (Revenue+Capital=Total, Plan+Non-Plan=Total, Charged+Voted=Total, incl. prefixed)
        h_chk, h_fail, h_errs = _check_horizontal_triples(
            row,
            label_prefix=f"rows[{idx}]",
            abs_tol=abs_tolerance,
            rel_tol=rel_tolerance,
        )
        horizontal_checked += h_chk
        horizontal_failed += h_fail
        errors.extend(h_errs)

        # Verbatim quote verification + numeric figure & label grounding against text layer
        quote = str(row.get("verbatim_quote") or "").strip()
        norm_q = _norm_text(quote)
        if not quote or len(norm_q) < 6:
            quote_failed += 1
            errors.append(f"rows[{idx}] must include a non-empty 'verbatim_quote' (>= 6 chars).")
        elif _SUMMARY_QUOTE_RE.search(quote):
            quote_failed += 1
            errors.append(
                f"rows[{idx}] verbatim_quote must cite a leaf budget row, not a Total/Revenue/Capital summary line."
            )
        else:
            # Always reject duplicate quotes across non-zero rows on the same page, including scan pages!
            if row_nonzero_vals:
                q_key = (row_page, norm_q)
                if q_key in seen_nonzero_quotes:
                    quote_failed += 1
                    errors.append(
                        f"rows[{idx}] duplicates verbatim_quote already used by another non-zero row on page {row_page}."
                    )
                else:
                    seen_nonzero_quotes.add(q_key)

            if has_text_layer:
                if row_page not in text_backed_pages:
                    # Non-text-backed page (image-only scan or page without server-pinned text):
                    # never fall back to combined_norm_text or mark deterministic_verified; route to 2nd model.
                    unverified_scan_rows += 1
                else:
                    quote_checked += 1
                    target_text = norm_pages[row_page]
                    if norm_q not in target_text:
                        quote_failed += 1
                        errors.append(f"rows[{idx}] verbatim_quote not found on page {row_page}.")
                    else:
                        # Reject truncated summary quotes (e.g. quoting only '1231.66 585.00' from a
                        # 'Total 1231.66 ...' or 'Revenue 1221.70 ...' summary line on the page).
                        cand_lines = raw_pages_lines.get(row_page, [])
                        matching_line_indices = [
                            li for li, (_raw_ln, norm_ln) in enumerate(cand_lines) if norm_q and norm_q in norm_ln
                        ]
                        matching_lines = [cand_lines[li][0] for li in matching_line_indices]

                        # When a quote spans multiple lines (matching_lines == []), locate the minimal
                        # contiguous line span (2..4 lines) containing norm_q so multi-line quotes
                        # cannot bypass summary-line or cross-row figure mixing checks!
                        span_lines: list[str] = []
                        spans_multiple_data_rows = False
                        if not matching_lines and cand_lines:
                            found_span = False
                            for win_len in (2, 3, 4):
                                for start_i in range(0, len(cand_lines) - win_len + 1):
                                    joined_norm = " ".join(cand_lines[k][1] for k in range(start_i, start_i + win_len))
                                    if norm_q in joined_norm:
                                        span_lines = [cand_lines[k][0] for k in range(start_i, start_i + win_len)]
                                        found_span = True
                                        break
                                if found_span:
                                    break
                            if span_lines:
                                # Count distinct lines in the span that carry BOTH label text and numeric figures.
                                labeled_numeric_lines = [
                                    ln for ln in span_lines if _extract_numeric_tokens(ln) and re.search(r"[A-Za-z]{3,}", ln)
                                ]
                                if len(labeled_numeric_lines) >= 2:
                                    spans_multiple_data_rows = True

                        summary_check_lines = matching_lines if matching_lines else span_lines
                        if summary_check_lines and all(_SUMMARY_QUOTE_RE.search(raw_ln) for raw_ln in summary_check_lines):
                            quote_failed += 1
                            errors.append(
                                f"rows[{idx}] verbatim_quote matches only a Total/Revenue/Capital summary line on page {row_page}, not a leaf row."
                            )
                        elif spans_multiple_data_rows:
                            grounded_failed += 1
                            errors.append(
                                f"rows[{idx}] verbatim_quote spans multiple distinct data rows on page {row_page} (cross-line figure mixing is not allowed)."
                            )
                        else:
                            if row_nonzero_vals:
                                grounded_checked += 1
                                page_nums = page_num_tokens[row_page]
                                missing_on_page = [
                                    f"{col}={val:.2f}"
                                    for col, val in row_nonzero_vals
                                    if not _num_present_in_set(val, page_nums)
                                ]
                                quote_nums = _extract_numeric_tokens(quote)
                                any_in_quote = any(_num_present_in_set(val, quote_nums) for _, val in row_nonzero_vals)
                                missing_in_matching_line: list[str] = []
                                if matching_lines:
                                    line_nums: set[float] = set()
                                    for li in matching_line_indices:
                                        line_nums.update(_extract_numeric_tokens(cand_lines[li][0]))
                                        # Allow immediately following pure-numeric continuation lines (no label words)
                                        # for genuinely wrapped PDF rows without borrowing from neighboring named rows.
                                        nxt_i = li + 1
                                        while nxt_i < len(cand_lines) and _is_pure_numeric_continuation_line(cand_lines[nxt_i][0]):
                                            line_nums.update(_extract_numeric_tokens(cand_lines[nxt_i][0]))
                                            nxt_i += 1
                                    missing_in_matching_line = [
                                        f"{col}={val:.2f}"
                                        for col, val in row_nonzero_vals
                                        if not _num_present_in_set(val, line_nums)
                                    ]
                                elif span_lines:
                                    span_nums: set[float] = set()
                                    for raw_ln in span_lines:
                                        if not _SUMMARY_QUOTE_RE.search(raw_ln):
                                            span_nums.update(_extract_numeric_tokens(raw_ln))
                                    missing_in_matching_line = [
                                        f"{col}={val:.2f}"
                                        for col, val in row_nonzero_vals
                                        if not _num_present_in_set(val, span_nums)
                                    ]
                                else:
                                    # Quote matched normalized text across >4 lines: require all figures in the quote itself.
                                    missing_in_matching_line = [
                                        f"{col}={val:.2f}"
                                        for col, val in row_nonzero_vals
                                        if not _num_present_in_set(val, quote_nums)
                                    ]
                                if missing_on_page:
                                    grounded_failed += 1
                                    errors.append(
                                        f"rows[{idx}] figure(s) not printed on page {row_page}: {', '.join(missing_on_page[:3])}."
                                    )
                                elif not any_in_quote:
                                    grounded_failed += 1
                                    errors.append(
                                        f"rows[{idx}] verbatim_quote does not contain any of the row's non-zero figures."
                                    )
                                elif missing_in_matching_line:
                                    grounded_failed += 1
                                    errors.append(
                                        f"rows[{idx}] figure(s) not on the cited line of page {row_page}: {', '.join(missing_in_matching_line[:3])}."
                                    )
                            # Ground row["label"] against the cited page text so a fabricated label
                            # cannot be paired with another row's real numbers.
                            if len(norm_label) >= 3 and norm_label not in norm_q:
                                label_words = [w for w in norm_label.split() if len(w) >= 3]
                                if label_words:
                                    in_page_ratio = sum(1 for w in label_words if w in target_text) / len(label_words)
                                    if in_page_ratio < 0.5:
                                        grounded_failed += 1
                                        errors.append(
                                            f"rows[{idx}].label ({raw_label[:60]!r}) is not grounded in page {row_page} text."
                                        )

    if min_rows > 1 and any(abs(v) > 1e-6 for v in printed_gt.values()) and non_zero_rows < min_rows:
        errors.append(
            f"Expected at least {min_rows} non-zero leaf rows for this multi-line statement, got {non_zero_rows}."
        )

    if printed_gt:
        gt_mismatches: list[str] = []
        for col, expected_tot in printed_gt.items():
            obs_tot = round(column_sums[col], 4)
            column_sums[col] = obs_tot
            if not _within_tol(obs_tot, expected_tot, abs_tol=abs_tolerance, rel_tol=rel_tolerance):
                gt_mismatches.append(f"{col}: sum={obs_tot:.2f} != printed_grand_total={expected_tot:.2f}")
        if gt_mismatches:
            checks["vertical_grand_total"] = "fail"
            errors.append("Grand Total check failed: " + "; ".join(gt_mismatches))
        else:
            checks["vertical_grand_total"] = "pass"

    if horizontal_checked > 0:
        checks["horizontal_row_totals"] = "fail" if horizontal_failed else "pass"

    if quote_failed > 0:
        checks["verbatim_quotes"] = "fail"
    elif unverified_scan_rows > 0:
        checks["verbatim_quotes"] = "unrecorded"
        warnings.append(
            f"Mixed scan document: {unverified_scan_rows} row(s) come from image-only page(s) without text; route to 2nd model."
        )
    elif quote_checked > 0:
        checks["verbatim_quotes"] = "pass"
    elif not has_text_layer:
        checks["verbatim_quotes"] = "unrecorded"
        warnings.append("Image-only scan: verbatim quotes cannot be checked against a text layer; route to 2nd model.")

    if grounded_failed > 0:
        checks["row_figures_grounded"] = "fail"
    elif unverified_scan_rows > 0:
        checks["row_figures_grounded"] = "unrecorded"
    elif grounded_checked > 0:
        checks["row_figures_grounded"] = "pass"
    elif has_text_layer:
        checks["row_figures_grounded"] = "pass"

    # 5. Optional seeded known-answer (golden) accuracy scoring
    golden_accuracy = _evaluate_golden_calibration(
        rows,
        golden_expected,
        min_golden_accuracy,
        abs_tolerance=abs_tolerance,
        rel_tolerance=rel_tolerance,
        checks=checks,
        errors=errors,
    )

    if errors:
        return ReadingVerificationResult(
            accepted=False,
            verification_mode="rejected",
            checks=checks,
            column_sums=column_sums,
            printed_grand_total=printed_gt,
            errors=errors,
            warnings=warnings,
            golden_accuracy=golden_accuracy,
        )

    # Deterministically verified ONLY when EVERY extracted row was backed by a real text layer
    # (never when all pages are scans OR when any cited table page is a sparse/image-only scan).
    if has_text_layer and unverified_scan_rows == 0:
        return ReadingVerificationResult(
            accepted=True,
            verification_mode="deterministic_verified",
            checks=checks,
            column_sums=column_sums,
            printed_grand_total=printed_gt,
            errors=[],
            warnings=warnings,
            golden_accuracy=golden_accuracy,
        )

    return ReadingVerificationResult(
        accepted=True,
        verification_mode="requires_second_model",
        checks=checks,
        column_sums=column_sums,
        printed_grand_total=printed_gt,
        errors=[],
        warnings=warnings,
        golden_accuracy=golden_accuracy,
    )


def _strict_golden_float(val: Any) -> float | None:
    """Parse numeric golden values without conflating blank/dash strings with 0.0."""
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) else None
    if isinstance(val, str):
        if not any(ch.isdigit() for ch in val):
            return None
        return _to_float(val)
    return None


def _evaluate_golden_calibration(
    rows: list[Any],
    golden_expected: dict[str, Any] | None,
    min_golden_accuracy: float | None,
    *,
    abs_tolerance: float,
    rel_tolerance: float,
    checks: dict[str, str],
    errors: list[str],
) -> float | None:
    """Compute seeded known-answer (golden) critical-field accuracy across extracted rows."""
    if not (isinstance(golden_expected, dict) and isinstance(golden_expected.get("rows"), list)):
        return None
    exp_rows = golden_expected["rows"]
    fields_checked = 0
    fields_matched = 0
    for g_idx, g_row in enumerate(exp_rows):
        if not isinstance(g_row, dict):
            continue
        sub_row: dict[str, Any] | None = (
            rows[g_idx] if g_idx < len(rows) and isinstance(rows[g_idx], dict) else None
        )

        for k, g_val in g_row.items():
            if k == "verbatim_quote":
                continue
            fields_checked += 1
            if sub_row is None or k not in sub_row:
                continue
            s_val = sub_row[k]
            if isinstance(g_val, bool):
                if isinstance(s_val, bool) and s_val == g_val:
                    fields_matched += 1
                continue
            if g_val is None:
                if s_val is None:
                    fields_matched += 1
                continue
            g_num = _strict_golden_float(g_val)
            if g_num is not None:
                s_num = _to_float(s_val)
                if s_num is not None and _within_tol(s_num, g_num, abs_tol=abs_tolerance, rel_tol=rel_tolerance):
                    fields_matched += 1
            else:
                if isinstance(s_val, bool) or s_val is None:
                    continue
                if _norm_text(str(s_val)) == _norm_text(str(g_val)):
                    fields_matched += 1
    if fields_checked <= 0:
        return None
    golden_accuracy = round(fields_matched / fields_checked, 4)
    if min_golden_accuracy is not None:
        if golden_accuracy >= float(min_golden_accuracy):
            checks["golden_calibration"] = "pass"
        else:
            checks["golden_calibration"] = "fail"
            errors.append(
                f"Golden calibration accuracy {golden_accuracy:.2%} below minimum required "
                f"{float(min_golden_accuracy):.2%}."
            )
    return golden_accuracy


_META_NON_METRIC_KEYS = frozenset(
    {"page", "line_number", "label", "verbatim_quote", "year", "fy", "financial_year", "id", "serial_no", "s_no"}
)


_UNIT_SCALE_MULTIPLIERS: tuple[tuple[str, float], ...] = (
    ("billions", 1_000_000_000.0),
    ("billion", 1_000_000_000.0),
    ("bn", 1_000_000_000.0),
    ("crores", 10_000_000.0),
    ("crore", 10_000_000.0),
    ("crs", 10_000_000.0),
    ("cr", 10_000_000.0),
    ("millions", 1_000_000.0),
    ("million", 1_000_000.0),
    ("mn", 1_000_000.0),
    ("lakhs", 100_000.0),
    ("lakh", 100_000.0),
    ("lacs", 100_000.0),
    ("lac", 100_000.0),
    ("thousands", 1_000.0),
    ("thousand", 1_000.0),
)
_UNIT_BASE_CURRENCY_MARKERS: tuple[str, ...] = ("rupees", "rupee", "rs", "inr")
# Unambiguous full scale words (never match bare accounting "Cr." / Central Railway "CR").
_TEXT_SCALE_TOKEN_RE = re.compile(
    r"(?<![a-z])(billions?|crores?|millions?|lakhs?|lacs?|thousands?)(?![a-z0-9])",
    re.IGNORECASE,
)
# Abbreviated Cr/Crs/Mn/Bn only in explicit currency/amount context:
# - Currency marker + optional figure + Cr/Crs/Mn/Bn (e.g., "Rs. 12.50 Cr.", "₹ 5 Cr", "INR 2 Mn")
# - Plural "Crs" after a figure (Credit is never plural)
# - Unpunctuated "<figure> Cr" when the page does not carry Dr./Debit/Credit accounting markers
_CONTEXTUAL_CURRENCY_ABBREV_RE = re.compile(
    r"(?i)(?:₹|\b(?:rs\.?|inr|rupees?))\s*(?:in\s+)?(?:\d[\d,]*(?:\.\d+)?\s*)?(crs?\.?|mn\.?|bn\.?)(?![a-z0-9])"
)
_CONTEXTUAL_NUM_CRS_RE = re.compile(r"(?i)\b\d[\d,]*(?:\.\d+)?\s+(crs\.?)(?![a-z0-9])")
_CONTEXTUAL_NUM_CR_NODOT_RE = re.compile(r"(?i)\b\d[\d,]*(?:\.\d+)?\s+(cr)(?![a-z0-9.])")
_ACCOUNTING_DR_CR_CONTEXT_RE = re.compile(r"(?i)(?:\bdr\.?(?=\s|/|\)|:|\d|$)|\bdebit\b|\bcredit\b)")

_SCALE_WORD_RE_PART = r"(billions?|bn\.?|crores?|crs?\.?|millions?|mn\.?|lakhs?|lacs?|thousands?)"
_TABLE_HEADER_SCALE_RE = re.compile(
    r"(?i)(?:"
    # Explicit parenthetical 'in' header, e.g. '(in crores)', '(₹ in crore)', '(Rs. in lakhs)', '(Rs. in Millions)'
    r"\(\s*(?:(?:₹|\b(?:rs\.?|inr|rupees?|amounts?|figures?|values?|expenditure|outlay|allocation|cost))\s+)?in\s+(?:(?:₹|\b(?:rs\.?|inr|rupees?))\s+)?"
    + _SCALE_WORD_RE_PART
    + r"(?![a-z0-9])"
    r"|"
    # Explicit currency/table-header cue + 'in' + scale, e.g. '₹ in crore', 'Rs. in Lakhs',
    # 'rupees in lakhs', 'amount in crores', 'figures in thousands', 'Rs. in Millions'
    r"(?:₹|\b(?:rs\.?|inr|rupees?|amounts?|figures?|values?|expenditure|outlay|allocation|cost|unit|units|all\s+(?:amounts?|figures?|values?)))\s*[:\-]?\s*in\s+(?:(?:₹|\b(?:rs\.?|inr|rupees?))\s+)?"
    + _SCALE_WORD_RE_PART
    + r"(?![a-z0-9])"
    r"|"
    # Explicit 'in <currency> <scale>', e.g. 'in ₹ crore', 'In Rs. Crore', 'in INR lakh', 'in INR billion'
    r"\bin\s+(?:₹|\b(?:rs\.?|inr|rupees?))\s+"
    + _SCALE_WORD_RE_PART
    + r"(?![a-z0-9])"
    r"|"
    # Parenthetical currency + scale without a figure, e.g. '(₹ crore)', '(Rs. lakhs)', '(INR cr.)', '(INR billion)'
    r"\(\s*(?:₹|\b(?:rs\.?|inr|rupees?))\s+"
    + _SCALE_WORD_RE_PART
    + r"\s*\)"
    r"|"
    # Explicit 'Unit: crore' / 'Unit - Rs. in lakhs'
    r"\bunit\s*[:=\-]\s*(?:(?:₹|\b(?:rs\.?|inr|rupees?))\s*(?:in\s+)?)?"
    + _SCALE_WORD_RE_PART
    + r"(?![a-z0-9])"
    r")"
)


def _scale_token_to_multiplier(tok: str) -> float | None:
    low = tok.strip().lower().rstrip(".")
    if low.startswith("billion") or low == "bn":
        return 1_000_000_000.0
    if low.startswith(("crore", "cr")):
        return 10_000_000.0
    if low.startswith("million") or low == "mn":
        return 1_000_000.0
    if low.startswith(("lakh", "lac")):
        return 100_000.0
    if low.startswith("thousand"):
        return 1_000.0
    return None


def _extract_scale_multipliers_in_text(text: str) -> set[float]:
    """Extract currency scale multipliers explicitly printed in document/page text.

    Avoids matching accounting ``Cr.`` (Credit) or railway ``CR`` (Central Railway) as Crore
    unless accompanied by explicit rupee/unit-header context or non-accounting figure notation.
    """
    raw = str(text or "")
    found: set[float] = set()
    for match in _TEXT_SCALE_TOKEN_RE.finditer(raw):
        mult = _scale_token_to_multiplier(match.group(1))
        if mult is not None:
            found.add(mult)
    found.update(_extract_table_header_scale_multipliers_in_text(raw))
    for match in _CONTEXTUAL_CURRENCY_ABBREV_RE.finditer(raw):
        mult = _scale_token_to_multiplier(match.group(1))
        if mult is not None:
            found.add(mult)
    for match in _CONTEXTUAL_NUM_CRS_RE.finditer(raw):
        mult = _scale_token_to_multiplier(match.group(1))
        if mult is not None:
            found.add(mult)
    if not _ACCOUNTING_DR_CR_CONTEXT_RE.search(raw):
        for match in _CONTEXTUAL_NUM_CR_NODOT_RE.finditer(raw):
            mult = _scale_token_to_multiplier(match.group(1))
            if mult is not None:
                found.add(mult)
    return found


def _extract_table_header_scale_multipliers_in_text(text: str) -> set[float]:
    """Extract explicit table/header scale declarations (e.g. '(₹ in crore)', 'Rs. in lakhs',
    'in ₹ crore', 'amount in crores') while ignoring casual prose mentions like 'spent Rs. 50 crore'.
    """
    found: set[float] = set()
    for match in _TABLE_HEADER_SCALE_RE.finditer(str(text or "")):
        for grp in match.groups():
            if grp:
                mult = _scale_token_to_multiplier(grp)
                if mult is not None:
                    found.add(mult)
    return found


def unit_to_inr_multiplier(unit_val: Any) -> float | None:
    """Map an Indian currency unit string ('crore', 'Rs in Lacs', 'Rs in Crs', 'rupees', 'Rs', '₹', 'INR') to its INR multiplier.

    Resolves scale words (crores/crore/crs/cr/lakhs/lakh/lacs/lac/thousands/thousand) across ALL
    tokens before currency markers (Rs/rupees/₹/INR) so compound printed headers like 'Rs. in Lacs'
    or '₹ in Crs' resolve to 100,000 / 10,000,000 rather than 1.
    """
    raw = str(unit_val or "").strip()
    if not raw:
        return None
    norm = _norm_text(raw)
    tokens = [t.strip(".,;:()[]{}") for t in re.split(r"[\s/]+", norm) if t.strip(".,;:()[]{}")]
    for tok in tokens:
        for prefix, mult in _UNIT_SCALE_MULTIPLIERS:
            if tok == prefix or (len(prefix) >= 4 and tok.startswith(prefix)):
                return mult
    for tok in tokens:
        for prefix in _UNIT_BASE_CURRENCY_MARKERS:
            if tok == prefix or (len(prefix) >= 4 and tok.startswith(prefix)):
                return 1.0
    if "₹" in raw:
        return 1.0
    return None


def verify_document_extraction(
    submission: dict[str, Any],
    *,
    document_type: str = "union_budget_sbe",
    expected_sha256: str | None = None,
    page_texts: dict[int, str] | None = None,
    expected_grand_total: dict[str, float] | None = None,
    required_fields: list[str] | None = None,
    numeric_fields: list[str] | None = None,
    min_rows: int = 1,
    max_page: int | None = None,
    abs_tolerance: float = DEFAULT_ABS_TOLERANCE,
    rel_tolerance: float = DEFAULT_REL_TOLERANCE,
    golden_expected: dict[str, Any] | None = None,
    min_golden_accuracy: float | None = None,
    require_text_verification: bool = False,
) -> ReadingVerificationResult:
    """Universal deterministic verifier for R1 AI document extractions.

    - ``document_type == "union_budget_sbe"`` (or any task supplying ``expected_grand_total``
      with ``printed_grand_total``) delegates directly to ``verify_budget_extraction`` so all
      Union Budget SBE invariants remain 100% unchanged.
    - Generalized document types (``generic_table``, ``audit_report``, ``procurement_record``,
      ``budget_document``, ``parliamentary_reply``, ``court_order``, ``public_record``, etc.)
      allow optional ``printed_grand_total`` while strictly enforcing SHA-256 digest matching,
      BNS Sec 356 neutrality, DPDP PII scrubbing, required fields, verbatim quote & numeric
      grounding against page text (when text layer is present), and automatic routing to
      independent 2-model corroboration whenever server-pinned text is absent or pages are scans.
    """
    clean_doc_type = str(document_type or "union_budget_sbe").strip().lower()
    if isinstance(submission, dict):
        # Strip NUL characters BEFORE dispatching to SBE or generalized branches so NUL-only
        # required_fields ("\x00\x00") or NUL-split PII cannot bypass checks in either mode.
        submission = strip_nul_chars(submission)
    if clean_doc_type == "union_budget_sbe":
        res = verify_budget_extraction(
            submission,
            expected_sha256=expected_sha256,
            page_texts=page_texts,
            expected_grand_total=expected_grand_total,
            min_rows=min_rows,
            max_page=max_page,
            abs_tolerance=abs_tolerance,
            rel_tolerance=rel_tolerance,
            golden_expected=golden_expected,
            min_golden_accuracy=min_golden_accuracy,
            require_text_verification=require_text_verification,
        )
        if not res.accepted or not required_fields:
            return res
        # Also check declared required_fields on rows when specified
        extra_errors: list[str] = []
        rows = submission.get("rows") if isinstance(submission, dict) else []
        for idx, row in enumerate(rows if isinstance(rows, list) else []):
            if not isinstance(row, dict):
                continue
            for req in required_fields:
                val = row.get(req)
                if val is None or (isinstance(val, str) and not val.strip()):
                    extra_errors.append(f"rows[{idx}] missing required field '{req}'.")
        if extra_errors:
            checks = dict(res.checks)
            checks["schema_fields"] = "fail"
            return ReadingVerificationResult(
                accepted=False,
                verification_mode="rejected",
                checks=checks,
                column_sums=res.column_sums,
                printed_grand_total=res.printed_grand_total,
                errors=extra_errors,
                warnings=res.warnings,
                golden_accuracy=res.golden_accuracy,
            )
        return res

    errors: list[str] = []
    warnings: list[str] = []
    checks: dict[str, str] = {
        "document_digest": "unrecorded",
        "schema_fields": "unrecorded",
        "verbatim_quotes": "unrecorded",
        "row_figures_grounded": "unrecorded",
        "neutrality_privacy": "unrecorded",
    }

    if not isinstance(submission, dict):
        return ReadingVerificationResult(
            accepted=False,
            verification_mode="rejected",
            checks=checks,
            column_sums={},
            printed_grand_total={},
            errors=["Extraction submission must be a JSON object."],
        )

    # Strip NUL characters BEFORE privacy/neutrality screening so split PII/terms cannot bypass DPDP/BNS lint
    submission = strip_nul_chars(submission)

    # 1. Privacy & neutrality screening across every submitted string
    _, pii_cats = scrub_pii_in_obj(submission)
    if pii_cats:
        checks["neutrality_privacy"] = "fail"
        errors.append(f"Submission contains personal data (DPDP Act 2023): {', '.join(sorted(set(pii_cats)))}.")
    else:
        bad_terms: list[str] = []
        for top_field in ("summary", "title", "notes"):
            if isinstance(submission.get(top_field), str):
                bad_terms.extend(scan_forbidden_terms(submission[top_field]))
        for row in submission.get("rows") or []:
            if isinstance(row, dict):
                for k, v in row.items():
                    if k != "verbatim_quote" and isinstance(v, str):
                        bad_terms.extend(scan_forbidden_terms(v))
        if bad_terms:
            checks["neutrality_privacy"] = "fail"
            errors.append(
                f"Submission violates neutral wording (BNS Sec 356): {', '.join(sorted(set(bad_terms))[:5])}."
            )
        else:
            checks["neutrality_privacy"] = "pass"

    # 2. Document digest and page bounds
    effective_max_page = max_page
    if page_texts:
        known_pgs = [k for k in page_texts.keys() if isinstance(k, int) and not isinstance(k, bool) and k >= 1]
        if known_pgs:
            max_known = max(known_pgs)
            if effective_max_page is None or max_known > effective_max_page:
                effective_max_page = max_known
    raw_page = submission.get("page")
    if raw_page is None and isinstance(submission.get("pages"), list) and submission["pages"]:
        raw_page = submission["pages"][0]
    page_num = int(raw_page) if isinstance(raw_page, int) and not isinstance(raw_page, bool) else 0
    if page_num < 1:
        errors.append("Submission must include a positive integer 'page' (or non-empty 'pages' list).")
    elif effective_max_page is not None and page_num > effective_max_page:
        errors.append(f"Submission page {page_num} exceeds document page count ({effective_max_page}).")

    sub_sha = str(submission.get("document_sha256") or "").strip().lower()
    if expected_sha256:
        exp = expected_sha256.strip().lower()
        if sub_sha != exp:
            checks["document_digest"] = "fail"
            errors.append(f"document_sha256 mismatch: expected {exp}, got {sub_sha or '<missing>'}.")
        else:
            checks["document_digest"] = "pass"
    elif sub_sha and _SHA256_RE.match(sub_sha):
        checks["document_digest"] = "pass"
    else:
        checks["document_digest"] = "fail"
        errors.append("document_sha256 must be a valid 64-character lowercase hex SHA-256.")

    # 3. Text layer inspection (per page)
    norm_page_texts: dict[int, str] = {}
    page_num_tokens: dict[int, set[float]] = {}
    page_scale_mults: dict[int, set[float]] = {}
    page_header_scale_mults: dict[int, set[float]] = {}
    text_backed_pages: set[int] = set()
    sparse_pages: set[int] = set()
    if page_texts:
        for p, raw in page_texts.items():
            try:
                p_int = int(p)
            except (TypeError, ValueError):
                continue
            nt = _norm_text(raw or "")
            norm_page_texts[p_int] = nt
            page_num_tokens[p_int] = _extract_numeric_tokens(raw or "")
            if len(nt) >= 20:
                text_backed_pages.add(p_int)
                page_scale_mults[p_int] = _extract_scale_multipliers_in_text(raw or "")
                page_header_scale_mults[p_int] = _extract_table_header_scale_multipliers_in_text(raw or "")
            else:
                sparse_pages.add(p_int)
    doc_header_scales: set[float] = (
        set().union(*page_header_scale_mults.values()) if page_header_scale_mults else set()
    )
    has_text_layer = bool(text_backed_pages)
    if require_text_verification and not has_text_layer:
        errors.append("No extractable text layer available to verify verbatim quotes.")

    # Optional column headers check
    raw_headers = submission.get("column_headers")
    if isinstance(raw_headers, list) and raw_headers:
        clean_headers = [str(h).strip() for h in raw_headers if str(h or "").strip()]
        invalid_headers = [h for h in clean_headers if not _is_meaningful_header(h)]
        if invalid_headers:
            checks["column_headers_anchored"] = "fail"
            errors.append(
                f"Column header(s) must contain alphanumeric text, not punctuation-only strings: {', '.join(invalid_headers[:3])}."
            )
        elif clean_headers and has_text_layer:
            combined_norm = " ".join(norm_page_texts[p] for p in sorted(text_backed_pages))
            missing_hdrs = [h for h in clean_headers if _norm_text(h) not in combined_norm]
            if missing_hdrs:
                checks["column_headers_anchored"] = "fail"
                errors.append(f"Quoted column_headers not found verbatim in document text: {', '.join(missing_hdrs[:3])}.")
            else:
                checks["column_headers_anchored"] = "pass"

    # Optional printed_grand_total check
    printed_gt: dict[str, float] = {}
    raw_gt = submission.get("printed_grand_total")
    if isinstance(raw_gt, dict) and raw_gt:
        for k, v in raw_gt.items():
            col = str(k).strip()
            num = _to_float(v)
            if col and num is not None:
                printed_gt[col] = num
            elif col:
                errors.append(f"printed_grand_total['{col}'] is not a valid finite number ({v!r}).")

    if expected_grand_total:
        for col, exp_val in expected_grand_total.items():
            exp_num = _to_float(exp_val)
            if exp_num is None:
                continue
            if col not in printed_gt:
                checks["grand_total_anchor"] = "fail"
                errors.append(f"printed_grand_total is missing expected official column '{col}'.")
            elif not _within_tol(printed_gt[col], exp_num, abs_tol=abs_tolerance, rel_tol=rel_tolerance):
                checks["grand_total_anchor"] = "fail"
                errors.append(
                    f"printed_grand_total['{col}']={printed_gt[col]:.2f} does not match official total {exp_num:.2f}."
                )
        if checks.get("grand_total_anchor") != "fail":
            checks["grand_total_anchor"] = "pass"

    # 4. Validate extracted rows
    rows = submission.get("rows")
    if not isinstance(rows, list) or len(rows) < max(1, int(min_rows)):
        checks["schema_fields"] = "fail"
        errors.append(f"Submission must include at least {max(1, int(min_rows))} extracted row(s).")
        rows = []
    elif len(rows) > 5000:
        checks["schema_fields"] = "fail"
        errors.append("Submission exceeds maximum 5,000 rows per document.")
        rows = []

    req_fields = [str(f).strip() for f in (required_fields or []) if str(f).strip()]
    num_fields_set = {str(f).strip() for f in (numeric_fields or []) if str(f).strip()}
    column_sums: dict[str, float] = {c: 0.0 for c in printed_gt}
    seen_quotes: set[tuple[int, str]] = set()
    quote_checked = 0
    quote_failed = 0
    grounded_checked = 0
    grounded_failed = 0
    unverified_scan_rows = 0
    horizontal_checked = 0
    horizontal_failed = False
    seen_row_unit_mults: set[float] = set()

    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"rows[{idx}] must be an object.")
            continue
        r_page_raw = row["page"] if "page" in row else page_num
        if isinstance(r_page_raw, bool) or not isinstance(r_page_raw, int) or r_page_raw < 1:
            errors.append(f"rows[{idx}].page must be a positive integer (>= 1), got {r_page_raw!r}.")
            r_page = page_num
        else:
            r_page = r_page_raw
            if effective_max_page is not None and r_page > effective_max_page:
                errors.append(f"rows[{idx}].page={r_page!r} is outside valid page bounds.")

        label = str(row.get("label") or "").strip()
        if not label:
            # Accept primary identifier from first declared required_field if label was omitted
            for rf in req_fields:
                cand_val = str(row.get(rf) or "").strip()
                if cand_val:
                    label = cand_val
                    break
        if not label:
            errors.append(f"rows[{idx}] must include a non-empty 'label'.")

        for rf in req_fields:
            val = row.get(rf)
            if val is None or (isinstance(val, str) and not val.strip()):
                errors.append(f"rows[{idx}] missing required field '{rf}'.")

        quote = str(row.get("verbatim_quote") or "").strip()
        norm_q = _norm_text(quote)
        if not quote or len(norm_q) < 6:
            quote_failed += 1
            errors.append(f"rows[{idx}] must include a non-empty 'verbatim_quote' (>= 6 chars) from the source document.")
        else:
            q_key = (r_page, norm_q)
            if q_key in seen_quotes:
                quote_failed += 1
                errors.append(f"rows[{idx}] duplicates verbatim_quote already used on page {r_page}.")
            else:
                seen_quotes.add(q_key)

        # Parse numeric fields & accumulate column sums.
        # Always parse amount_printed / amount_inr even when numeric_fields is omitted or they
        # arrive as numeric strings, so unit-scaling verification can never be bypassed!
        row_nums: dict[str, float] = {}
        for k, v in row.items():
            if k in _META_NON_METRIC_KEYS:
                continue
            if k in printed_gt or k in num_fields_set:
                num = _to_float(v)
                if num is None:
                    errors.append(f"rows[{idx}]['{k}'] must be a valid finite number (got {v!r}).")
                else:
                    row_nums[k] = num
                    column_sums[k] = column_sums.get(k, 0.0) + num
            elif k in ("amount_printed", "amount_inr") and v is not None:
                if isinstance(v, str) and not v.strip():
                    continue
                num = _to_float(v)
                if num is None:
                    errors.append(f"rows[{idx}]['{k}'] must be a valid finite number (got {v!r}).")
                else:
                    row_nums[k] = num
                    column_sums[k] = column_sums.get(k, 0.0) + num
            elif isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)):
                fval = float(v)
                row_nums[k] = fval
                column_sums[k] = column_sums.get(k, 0.0) + fval

        # Unit-exact INR normalization: verify amount_inr == amount_printed * unit multiplier when unit is present,
        # AND ground scaled unit tokens (crore/lakh/thousand/million/billion) against document text before exempting amount_inr.
        row_computed_inr_verified = False
        raw_unit = row.get("unit")
        raw_unit_str = str(raw_unit).strip() if raw_unit is not None else ""
        if raw_unit_str:
            u_mult = unit_to_inr_multiplier(raw_unit)
            if u_mult is None and ("amount_printed" in row_nums or "amount_inr" in row_nums):
                errors.append(
                    f"rows[{idx}].unit ({raw_unit!r}) is not a recognized Indian currency unit "
                    "(use printed unit such as crore, lakh, thousand, million, billion, rupees, Rs, or ₹)."
                )
            elif u_mult is not None:
                unit_scale_grounded = True
                if u_mult > 1.0 and has_text_layer and r_page in text_backed_pages:
                    p_scales = page_scale_mults.get(r_page, set())
                    if p_scales:
                        unit_scale_grounded = u_mult in p_scales
                    else:
                        prev_header_scales = page_header_scale_mults.get(r_page - 1, set())
                        unit_scale_grounded = (u_mult in prev_header_scales) or (
                            len(doc_header_scales) == 1 and u_mult in doc_header_scales
                        )
                    if not unit_scale_grounded:
                        grounded_failed += 1
                        errors.append(
                            f"rows[{idx}].unit ({raw_unit!r}) scale is not grounded in page {r_page} text."
                        )
                if "amount_printed" in row_nums:
                    seen_row_unit_mults.add(u_mult)
                    expected_inr = round(row_nums["amount_printed"] * u_mult, 2)
                    if "amount_inr" in row_nums:
                        if not _within_tol(
                            row_nums["amount_inr"],
                            expected_inr,
                            abs_tol=max(1.0, abs_tolerance),
                            rel_tol=1e-4,
                        ):
                            errors.append(
                                f"rows[{idx}].amount_inr={row_nums['amount_inr']:g} does not match "
                                f"amount_printed={row_nums['amount_printed']:g} * unit({raw_unit!r}) = {expected_inr:g}."
                            )
                        elif unit_scale_grounded:
                            row_computed_inr_verified = True
                    else:
                        column_sums["amount_inr"] = column_sums.get("amount_inr", 0.0) + expected_inr

        # Horizontal check if standard Revenue+Capital / Plan+Non-Plan / Charged+Voted triples exist
        if row_nums:
            h_chk, h_fail, h_errs = _check_horizontal_triples(
                row_nums,
                label_prefix=f"rows[{idx}]",
                abs_tol=abs_tolerance,
                rel_tol=rel_tolerance,
            )
            horizontal_checked += h_chk
            if h_fail or h_errs:
                horizontal_failed = True
                errors.extend(h_errs)

        # Ground verbatim quote & numeric figures against text layer when available
        if quote and len(norm_q) >= 6:
            if not has_text_layer or r_page in sparse_pages or r_page not in text_backed_pages:
                unverified_scan_rows += 1
            else:
                quote_checked += 1
                if norm_q not in norm_page_texts[r_page]:
                    quote_failed += 1
                    errors.append(f"rows[{idx}] verbatim_quote was not found on page {r_page}.")
                else:
                    page_nums = page_num_tokens.get(r_page, set())
                    quote_nums = _extract_numeric_tokens(quote)
                    nonzero_vals = [
                        (c, v)
                        for c, v in row_nums.items()
                        if abs(v) > 1e-6 and not (c == "amount_inr" and row_computed_inr_verified)
                    ]
                    if nonzero_vals:
                        grounded_checked += 1
                        missing_on_page = [
                            f"{c}={v:g}" for c, v in nonzero_vals if not _num_present_in_set(v, page_nums)
                        ]
                        missing_in_quote = [
                            f"{c}={v:g}" for c, v in nonzero_vals if not _num_present_in_set(v, quote_nums)
                        ]
                        if missing_on_page:
                            grounded_failed += 1
                            errors.append(
                                f"rows[{idx}] figure(s) not printed on page {r_page}: {', '.join(missing_on_page[:3])}."
                            )
                        elif missing_in_quote:
                            grounded_failed += 1
                            errors.append(
                                f"rows[{idx}] figure(s) not present in verbatim_quote: {', '.join(missing_in_quote[:3])}."
                            )
                    # Ground label and string required_fields against the cited quote / page so a reader
                    # cannot pair a real quote with a fabricated entity or unrelated field value.
                    str_fields_to_check: list[tuple[str, str]] = [("label", label)]
                    for rf in req_fields:
                        if rf == "label" or rf in row_nums or rf in num_fields_set:
                            continue
                        rv = row.get(rf)
                        if isinstance(rv, str) and rv.strip():
                            str_fields_to_check.append((rf, rv.strip()))
                    row_str_unquoted = False
                    for fname, fval in str_fields_to_check:
                        nf = _norm_text(fval)
                        if len(nf) < 3:
                            continue
                        if nf in norm_q:
                            continue
                        # Check meaningful words (>= 3 chars) against verbatim_quote and page text
                        words = [w for w in nf.split() if len(w) >= 3]
                        if not words:
                            continue
                        in_quote_ratio = sum(1 for w in words if w in norm_q) / len(words)
                        in_page_ratio = sum(1 for w in words if w in norm_page_texts[r_page]) / len(words)
                        if in_page_ratio < 0.5:
                            grounded_failed += 1
                            errors.append(
                                f"rows[{idx}].{fname} ('{fval[:60]}') is not grounded in page {r_page} text."
                            )
                        elif in_quote_ratio < 0.6 and fname != "unit":
                            row_str_unquoted = True
                    if row_str_unquoted:
                        unverified_scan_rows += 1

    if checks["schema_fields"] != "fail":
        checks["schema_fields"] = "pass" if not any("missing required field" in e or "must include a non-empty 'label'" in e for e in errors) else "fail"

    # Never sum mixed-unit raw amount_printed (e.g. 5 crore + 5 lakh = 10); rely on normalized amount_inr!
    if len(seen_row_unit_mults) > 1:
        column_sums.pop("amount_printed", None)

    # Optional vertical grand total closure when printed_grand_total is supplied
    for k in list(column_sums):
        column_sums[k] = round(column_sums[k], 4)
    if printed_gt or (isinstance(expected_grand_total, dict) and expected_grand_total):
        target_gt = dict(printed_gt)
        if isinstance(expected_grand_total, dict):
            for col, raw_v in expected_grand_total.items():
                fv = _to_float(raw_v)
                if fv is not None:
                    target_gt[str(col)] = fv
        gt_mismatches: list[str] = []
        for col, expected_tot in target_gt.items():
            obs_tot = column_sums.get(col, 0.0)
            if not _within_tol(obs_tot, expected_tot, abs_tol=abs_tolerance, rel_tol=rel_tolerance):
                gt_mismatches.append(f"{col}: sum={obs_tot:.2f} != printed_grand_total={expected_tot:.2f}")
        if gt_mismatches:
            checks["vertical_grand_total"] = "fail"
            errors.append("Grand Total check failed: " + "; ".join(gt_mismatches))
        else:
            checks["vertical_grand_total"] = "pass"

    if horizontal_checked > 0:
        checks["horizontal_row_totals"] = "fail" if horizontal_failed else "pass"

    if quote_failed > 0:
        checks["verbatim_quotes"] = "fail"
    elif unverified_scan_rows > 0:
        checks["verbatim_quotes"] = "unrecorded"
        warnings.append(
            f"{unverified_scan_rows} row(s) lack server-pinned text verification; routing to independent 2nd AI model."
        )
    elif quote_checked > 0:
        checks["verbatim_quotes"] = "pass"

    if grounded_failed > 0:
        checks["row_figures_grounded"] = "fail"
    elif unverified_scan_rows > 0:
        checks["row_figures_grounded"] = "unrecorded"
    elif grounded_checked > 0 or has_text_layer:
        checks["row_figures_grounded"] = "pass"

    # 5. Optional seeded known-answer (golden) accuracy scoring
    golden_accuracy = _evaluate_golden_calibration(
        rows,
        golden_expected,
        min_golden_accuracy,
        abs_tolerance=abs_tolerance,
        rel_tolerance=rel_tolerance,
        checks=checks,
        errors=errors,
    )

    if errors:
        return ReadingVerificationResult(
            accepted=False,
            verification_mode="rejected",
            checks=checks,
            column_sums=column_sums,
            printed_grand_total=printed_gt,
            errors=errors,
            warnings=warnings,
            golden_accuracy=golden_accuracy,
        )

    if has_text_layer and unverified_scan_rows == 0:
        return ReadingVerificationResult(
            accepted=True,
            verification_mode="deterministic_verified",
            checks=checks,
            column_sums=column_sums,
            printed_grand_total=printed_gt,
            errors=[],
            warnings=warnings,
            golden_accuracy=golden_accuracy,
        )

    return ReadingVerificationResult(
        accepted=True,
        verification_mode="requires_second_model",
        checks=checks,
        column_sums=column_sums,
        printed_grand_total=printed_gt,
        errors=[],
        warnings=warnings,
        golden_accuracy=golden_accuracy,
    )
