#!/usr/bin/env python3
"""Apply UB1-2026.11-v2 editorial corrections from Issue #47 to a live Hub.

Reads `financial_changes.csv` and `manifest.jsonl` in this directory and posts
each of the 32 audited UB1 corrections to `POST /api/admin/findings/{id}/correction`.

Safety defaults:
- Runs in `--dry-run` mode unless `--apply` is explicitly passed.
- Requires `--i-understand`, `AIWATCHDOGS_ALLOW_DESTRUCTIVE=1`, and
  `AIWATCHDOGS_ADMIN_SECRET` (>= 16 chars) in the environment for `--apply`.
- Idempotent: queries `/api/findings/{id}` before posting and skips findings only
  when both the `UB1-2026.11-v2 (Issue #47)` correction record AND the revised
  title/summary/canonical UB1 metrics are already converged on the Hub.
"""

from __future__ import annotations

import argparse
import csv
import email.utils
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

MARKER = "UB1-2026.11-v2 (Issue #47)"
ALLOWED_ACTIONS = {"revise_figures", "below_threshold", "unevaluable"}
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
SHORTFALL_PCT_TITLE_RE = re.compile(r"was\s+\d+(?:\.\d+)?%\s+below\s+the\s+budget\s+estimate")
DEFAULT_429_RETRY_AFTER_SECONDS = 60.0
DEFAULT_MAX_429_WAIT_SECONDS = 610.0
DEFAULT_MAX_429_RETRIES = 3


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject all 3xx redirects so Authorization headers can never leak across hosts/schemes
    and POST requests are never silently downgraded to GET."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Refusing HTTP {code} redirect to '{newurl}' (redirects disabled to protect admin credentials)",
            headers,
            fp,
        )


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def validate_hub_url(hub_url: str, allow_insecure_http: bool = False) -> str:
    parsed = urllib.parse.urlparse(hub_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid --hub-url '{hub_url}': expected https://<host>.")
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" and not (allow_insecure_http or host in LOOPBACK_HOSTS):
        raise ValueError(
            f"Refusing to transmit admin bearer token over plain HTTP to '{hub_url}'. "
            "Use https:// (or loopback localhost/127.0.0.1 for local testing)."
        )
    return hub_url.strip().rstrip("/")


def load_manifest_evidence(manifest_path: Path) -> dict[str, list[str]]:
    if not manifest_path.exists():
        raise FileNotFoundError(f"Required companion file missing: {manifest_path}")
    evidence: dict[str, list[str]] = {}
    with manifest_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            fid = rec.get("finding_id")
            if not fid:
                continue
            urls = rec.get("source_urls") or {}
            if isinstance(urls, dict) and urls:
                cleaned: list[str] = []
                for raw_url in urls.values():
                    if isinstance(raw_url, str):
                        u = raw_url.strip()
                        if u and u not in cleaned:
                            cleaned.append(u)
                if cleaned:
                    evidence[str(fid)] = cleaned
    return evidence


def load_manifest_v2_metrics(manifest_path: Path) -> dict[str, dict[str, object]]:
    if not manifest_path.exists():
        raise FileNotFoundError(f"Required companion file missing: {manifest_path}")
    metrics: dict[str, dict[str, object]] = {}
    with manifest_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            fid = rec.get("finding_id")
            if not fid:
                continue
            v2 = rec.get("v2")
            if isinstance(v2, dict) and isinstance(v2.get("metrics"), dict):
                metrics[str(fid)] = dict(v2["metrics"])
    return metrics


def _normalize_evidence_urls(
    evidence_url: str | list[str] | tuple[str, ...] | None,
    evidence_urls: list[str] | None = None,
) -> list[str]:
    urls: list[str] = []
    candidates: list[object] = []
    if isinstance(evidence_url, (list, tuple)):
        candidates.extend(evidence_url)
    elif evidence_url is not None:
        candidates.append(evidence_url)
    if evidence_urls:
        candidates.extend(evidence_urls)
    for item in candidates:
        if isinstance(item, str):
            u = item.strip()
            if u and u not in urls:
                urls.append(u)
    return urls


def _parse_finite_float(raw: str, field_name: str, finding_id: str) -> float:
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite {field_name} '{raw}' for finding {finding_id}")
    return val


def load_published_titles(published_path: Path) -> dict[str, str]:
    if not published_path.exists():
        raise FileNotFoundError(f"Required companion file missing: {published_path}")
    titles: dict[str, str] = {}
    with published_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            fid = rec.get("id") or rec.get("finding_id")
            title = (rec.get("title") or "").strip()
            if fid and title:
                titles[str(fid)] = title
    return titles


def compute_revised_title(original_title: str | None, fy: str, line: str, v2_pct: str) -> str:
    pct_display = f"{float(v2_pct):.1f}%"
    if original_title:
        revised, count = SHORTFALL_PCT_TITLE_RE.subn(
            f"was {pct_display} below the budget estimate",
            original_title,
            count=1,
        )
        if count == 1:
            return revised
    return f"Union Budget {fy} line {line}: actual expenditure was {pct_display} below the budget estimate"


def build_payload(
    row: dict[str, str],
    evidence_url: str | list[str] | tuple[str, ...] | None,
    reviewer: str,
    original_title: str | None = None,
    *,
    v2_metrics: dict[str, object] | None = None,
    evidence_urls: list[str] | None = None,
) -> dict[str, object]:
    fid = (row.get("finding_id") or "").strip()
    action = (row.get("action") or "").strip()
    fy = (row.get("fiscal_year") or "").strip()
    line = (row.get("line") or "").strip()
    task_id = (row.get("task_id") or "").strip()
    reason = (row.get("reason") or "").strip()

    urls = _normalize_evidence_urls(evidence_url, evidence_urls)
    primary_url = urls[0] if urls else None
    secondary_url = urls[1] if len(urls) > 1 else None
    evidence_suffix = f" Evidence URLs: {', '.join(urls)}." if urls else ""

    pub_be = row.get("published_budget_estimate_crore", "").strip()
    pub_act = row.get("published_actual_crore", "").strip()
    pub_gap = row.get("published_gap_crore", "").strip()
    pub_pct = row.get("published_gap_pct", "").strip()

    v2_be = row.get("v2_budget_estimate_crore", "").strip()
    v2_re = row.get("v2_revised_estimate_crore", "").strip()
    v2_act = row.get("v2_actual_crore", "").strip()
    v2_gap = row.get("v2_gap_crore", "").strip()
    v2_pct = row.get("v2_gap_pct", "").strip()

    if action == "unevaluable":
        why = reason or "excluded book entries or missing actuals counterpart"
        return {
            "correction_type": "retraction",
            "new_status": "retracted",
            "editorial_status": "retracted",
            "summary": f"Retracted under {MARKER}: {fy} line {line} is unevaluable ({why}).",
            "details": (
                f"Historical re-audit for task {task_id} under UB1-2026.11-v2 (PR #58 / PR #165) "
                f"classified this comparison as unevaluable ({why}). "
                f"Previously published v1 figure: gap Rs {pub_gap} crore ({pub_pct}%) on BE Rs {pub_be} crore."
                f"{evidence_suffix}"
            ),
            "source_evidence_url": primary_url,
            "secondary_evidence_url": secondary_url,
            "evidence_urls": urls,
            "reviewed_by": reviewer,
            "rti_editorial_notice": (
                f"Do not file: retracted under {MARKER} because this comparison is unevaluable ({why})."
            ),
        }

    if action == "below_threshold":
        _parse_finite_float(v2_be, "v2_budget_estimate_crore", fid)
        _parse_finite_float(v2_re, "v2_revised_estimate_crore", fid)
        _parse_finite_float(v2_act, "v2_actual_crore", fid)
        _parse_finite_float(v2_gap, "v2_gap_crore", fid)
        _parse_finite_float(v2_pct, "v2_gap_pct", fid)
        return {
            "correction_type": "retraction",
            "new_status": "retracted",
            "editorial_status": "retracted",
            "summary": (
                f"Retracted under {MARKER}: {fy} line {line} shortfall falls to {v2_pct}% "
                f"(Rs {v2_gap} crore), below the 10% reporting threshold."
            ),
            "details": (
                f"Historical re-audit for task {task_id} under UB1-2026.11-v2 (gross spending, "
                f"excluding book entries) yields BE Rs {v2_be} crore, RE Rs {v2_re} crore, "
                f"actual Rs {v2_act} crore, gap Rs {v2_gap} crore ({v2_pct}%). "
                f"Previously published v1 gap was Rs {pub_gap} crore ({pub_pct}%)."
                f"{evidence_suffix}"
            ),
            "source_evidence_url": primary_url,
            "secondary_evidence_url": secondary_url,
            "evidence_urls": urls,
            "reviewed_by": reviewer,
            "rti_editorial_notice": (
                f"Do not file: under {MARKER} gross accounting, the shortfall ({v2_pct}%) is below the 10% threshold."
            ),
        }

    if action == "revise_figures":
        # Send canonical UB1 metric keys matching crates/aiwatchdogs-engines/src/union_budget.rs
        # and crates/aiwatchdogs-core/src/plain/ub1.rs (A-U2 / D-4). Hub merges these into the
        # existing anomaly_metrics object so line_key/link/unit/thresholds are preserved.
        be_val = _parse_finite_float(v2_be, "v2_budget_estimate_crore", fid)
        re_val = _parse_finite_float(v2_re, "v2_revised_estimate_crore", fid)
        act_val = _parse_finite_float(v2_act, "v2_actual_crore", fid)
        gap_val = _parse_finite_float(v2_gap, "v2_gap_crore", fid)
        pct_val = _parse_finite_float(v2_pct, "v2_gap_pct", fid)

        updated_metrics: dict[str, object] = {
            "budget_estimate": be_val,
            "revised_estimate": re_val,
            "actual": act_val,
            "unspent": gap_val,
            "unspent_pct": pct_val,
            "revised_cut": round(be_val - re_val, 2),
        }
        if isinstance(v2_metrics, dict):
            if v2_metrics.get("rows_added") is not None:
                raw_rows_added = v2_metrics["rows_added"]
                if isinstance(raw_rows_added, bool) or not isinstance(raw_rows_added, (int, float)):
                    raise ValueError(f"Invalid rows_added {raw_rows_added!r} for finding {fid}")
                updated_metrics["rows_added"] = int(raw_rows_added)
            if v2_metrics.get("revised_cut") is not None:
                raw_rc = v2_metrics["revised_cut"]
                if isinstance(raw_rc, bool) or not isinstance(raw_rc, (int, float)):
                    raise ValueError(f"Invalid revised_cut {raw_rc!r} for finding {fid}")
                rc_val = float(raw_rc)
                if not math.isfinite(rc_val):
                    raise ValueError(f"Non-finite revised_cut {raw_rc!r} for finding {fid}")
                updated_metrics["revised_cut"] = rc_val

        updated_title = compute_revised_title(original_title, fy, line, v2_pct)
        payload: dict[str, object] = {
            "correction_type": "correction",
            "new_status": "corrected",
            "editorial_status": "corrected",
            "summary": (
                f"Corrected under {MARKER}: {fy} line {line} gross shortfall is Rs {v2_gap} crore "
                f"({v2_pct}% below BE Rs {v2_be} crore; actual Rs {v2_act} crore)."
            ),
            "details": (
                f"Historical re-audit for task {task_id} under UB1-2026.11-v2 (gross spending, "
                f"excluding numbered recoveries and loan-interest book entries) revises figures from "
                f"BE Rs {pub_be} crore / actual Rs {pub_act} crore / shortfall Rs {pub_gap} crore ({pub_pct}%) "
                f"to BE Rs {v2_be} crore / RE Rs {v2_re} crore / actual Rs {v2_act} crore / "
                f"shortfall Rs {v2_gap} crore ({v2_pct}%)."
                f"{evidence_suffix}"
            ),
            "updated_title": updated_title,
            "updated_summary": (
                f"Union Budget {fy} line {line} (gross accounting under {MARKER}): "
                f"BE Rs {v2_be} crore, RE Rs {v2_re} crore, Actual Rs {v2_act} crore — "
                f"shortfall Rs {v2_gap} crore ({v2_pct}% below BE)."
            ),
            "source_evidence_url": primary_url,
            "secondary_evidence_url": secondary_url,
            "evidence_urls": urls,
            "reviewed_by": reviewer,
            "rti_editorial_notice": (
                f"Use {MARKER} gross figures (BE Rs {v2_be} crore, actual Rs {v2_act} crore, "
                f"shortfall Rs {v2_gap} crore / {v2_pct}%) when citing this finding."
            ),
            "updated_anomaly_metrics": updated_metrics,
            "updated_monetary_exposure_inr": round(gap_val * 1e7, 2),
        }
        return payload

    raise ValueError(f"Unsupported action '{action}' for finding {row.get('finding_id')}")


def finding_matches_payload(data: dict[str, object], expected_payload: dict[str, object] | None) -> bool:
    matching_cors = [
        cor
        for cor in (data.get("corrections") or [])
        if isinstance(cor, dict)
        and (MARKER in str(cor.get("summary") or "") or MARKER in str(cor.get("details") or ""))
    ]
    if not matching_cors:
        return False
    if not expected_payload:
        return True

    expected_status = str(expected_payload.get("new_status") or "")
    if str(data.get("status") or "") != expected_status:
        return False

    # Verify all expected evidence URLs (including secondary evidence URLs from F121) are recorded
    # on the LATEST matching Issue #47 correction (matching Hub's ORDER BY created_at DESC, id DESC
    # LIMIT 1 idempotency semantics) so pre-F121 or reverted records are not skipped as converged.
    exp_raw_list = expected_payload.get("evidence_urls")
    exp_urls = _normalize_evidence_urls(
        [
            expected_payload.get("source_evidence_url"),
            expected_payload.get("secondary_evidence_url"),
        ],
        exp_raw_list if isinstance(exp_raw_list, list) else None,
    )
    if exp_urls:
        latest_cor = matching_cors[0]
        cor_raw_list = latest_cor.get("evidence_urls")
        cor_urls = set(
            _normalize_evidence_urls(
                [latest_cor.get("source_evidence_url"), latest_cor.get("secondary_evidence_url")],
                cor_raw_list if isinstance(cor_raw_list, list) else None,
            )
        )
        if not all(u in cor_urls for u in exp_urls):
            return False

    # For retractions, verify any attached RTI draft has converged to editorial_hold.
    if expected_status in ("retracted", "retracted_false_positive"):
        rti = data.get("rti_draft")
        if isinstance(rti, dict) and str(rti.get("status") or "") != "editorial_hold":
            return False

    # For figure revisions, also confirm title, summary, canonical UB1 metrics, exposure, and
    # RTI draft state have actually converged (A-U1 / D-4) instead of skipping stale pre-fix rows.
    exp_title = expected_payload.get("updated_title")
    if exp_title and str(data.get("title") or "").strip() != str(exp_title).strip():
        return False

    exp_summary = expected_payload.get("updated_summary")
    if exp_summary and str(data.get("summary") or "").strip() != str(exp_summary).strip():
        return False

    exp_metrics = expected_payload.get("updated_anomaly_metrics")
    if isinstance(exp_metrics, dict):
        cur_metrics = data.get("anomaly_metrics")
        if not isinstance(cur_metrics, dict):
            return False
        for k, exp_v in exp_metrics.items():
            cur_v = cur_metrics.get(k)
            if isinstance(exp_v, bool):
                if cur_v is not exp_v:
                    return False
            elif isinstance(exp_v, (int, float)):
                if (
                    isinstance(cur_v, bool)
                    or not isinstance(cur_v, (int, float))
                    or not math.isclose(float(cur_v), float(exp_v), rel_tol=1e-6, abs_tol=1e-6)
                ):
                    return False
            elif cur_v != exp_v:
                return False

    exp_exposure = expected_payload.get("updated_monetary_exposure_inr")
    if isinstance(exp_exposure, (int, float)) and not isinstance(exp_exposure, bool):
        cur_exposure = data.get("monetary_exposure_inr")
        if (
            isinstance(cur_exposure, bool)
            or not isinstance(cur_exposure, (int, float))
            or not math.isclose(
                float(cur_exposure), float(exp_exposure), rel_tol=1e-6, abs_tol=1.0
            )
        ):
            return False
        rti = data.get("rti_draft")
        if isinstance(rti, dict) and str(rti.get("status") or "") == "editorial_hold":
            return False

    return True


def parse_retry_after(
    headers: object,
    default_wait: float = DEFAULT_429_RETRY_AFTER_SECONDS,
    *,
    now: float | None = None,
) -> float:
    """Parse an HTTP Retry-After header (delta-seconds or HTTP-date) into non-negative seconds."""
    raw = headers.get("Retry-After") if headers is not None and hasattr(headers, "get") else None
    if not raw or not isinstance(raw, str):
        return max(0.0, float(default_wait))
    raw = raw.strip()
    if not raw:
        return max(0.0, float(default_wait))
    try:
        secs = float(raw)
        if math.isfinite(secs):
            return max(0.0, secs)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now_ts = time.time() if now is None else now
        return max(0.0, dt.timestamp() - now_ts)
    except (TypeError, ValueError, OverflowError):
        return max(0.0, float(default_wait))


def _open_json_with_429_retry(
    request_factory,
    *,
    timeout: float,
    label: str,
    max_429_retries: int = DEFAULT_MAX_429_RETRIES,
    max_429_wait: float = DEFAULT_MAX_429_WAIT_SECONDS,
) -> dict[str, object]:
    attempt = 0
    while True:
        req = request_factory()
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code != 429:
                raise
            wait_secs = parse_retry_after(exc.headers)
            if attempt >= max_429_retries or wait_secs > max_429_wait:
                raise
            attempt += 1
            exc.close()
            print(
                f"[RATE-LIMIT] {label}: HTTP 429 received; waiting {wait_secs:.1f}s "
                f"before retry {attempt}/{max_429_retries}",
                file=sys.stderr,
            )
            time.sleep(wait_secs)


def already_corrected(
    hub_url: str,
    finding_id: str,
    expected_payload: dict[str, object] | None = None,
    *,
    max_429_retries: int = DEFAULT_MAX_429_RETRIES,
    max_429_wait: float = DEFAULT_MAX_429_WAIT_SECONDS,
) -> bool:
    encoded_id = urllib.parse.quote(finding_id, safe="")

    def _make_req() -> urllib.request.Request:
        bust = time.time_ns()
        url = f"{hub_url}/api/findings/{encoded_id}?_={bust}"
        return urllib.request.Request(
            url,
            headers={
                "User-Agent": "aiwatchdogs-issue47-remediation/1.0",
                "Cache-Control": "no-cache",
            },
        )

    try:
        data = _open_json_with_429_retry(
            _make_req,
            timeout=20,
            label=f"GET {finding_id}",
            max_429_retries=max_429_retries,
            max_429_wait=max_429_wait,
        )
    except urllib.error.HTTPError as exc:
        # Quarantined/withheld findings may return 403/404 on the public endpoint; let the
        # authenticated admin POST endpoint enforce server-side idempotency instead.
        if exc.code in (403, 404):
            exc.close()
            return False
        raise
    return finding_matches_payload(data, expected_payload)


def post_correction(
    hub_url: str,
    secret: str,
    finding_id: str,
    payload: dict[str, object],
    *,
    max_429_retries: int = DEFAULT_MAX_429_RETRIES,
    max_429_wait: float = DEFAULT_MAX_429_WAIT_SECONDS,
) -> dict[str, object]:
    encoded_id = urllib.parse.quote(finding_id, safe="")
    url = f"{hub_url}/api/admin/findings/{encoded_id}/correction"
    body = json.dumps(payload).encode("utf-8")

    def _make_req() -> urllib.request.Request:
        return urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {secret}",
                "Content-Type": "application/json",
                "User-Agent": "aiwatchdogs-issue47-remediation/1.0",
            },
        )

    return _open_json_with_429_retry(
        _make_req,
        timeout=30,
        label=f"POST {finding_id}",
        max_429_retries=max_429_retries,
        max_429_wait=max_429_wait,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Apply Issue #47 UB1-2026.11-v2 editorial corrections.")
    parser.add_argument("--hub-url", default="https://aiwatchdogs.in", help="Target hub base URL")
    parser.add_argument("--reviewed-by", default="editorial-desk", help="Reviewer handle/label")
    parser.add_argument("--finding-id", action="append", default=[], help="Optional subset of finding IDs")
    parser.add_argument("--apply", action="store_true", help="Actually POST corrections (default is dry-run)")
    parser.add_argument(
        "--i-understand",
        action="store_true",
        help="Explicit destructive guardrail confirmation required alongside --apply and AIWATCHDOGS_ALLOW_DESTRUCTIVE=1",
    )
    parser.add_argument(
        "--delay-seconds",
        type=float,
        default=0.0,
        help="Optional pacing delay in seconds between live POST mutations (Hub admin_auth cap is 20 req / 600s)",
    )
    parser.add_argument(
        "--max-429-wait",
        type=float,
        default=DEFAULT_MAX_429_WAIT_SECONDS,
        help="Maximum Retry-After wait in seconds to honor on HTTP 429 before aborting (default: 610s)",
    )
    parser.add_argument(
        "--max-429-retries",
        type=int,
        default=DEFAULT_MAX_429_RETRIES,
        help="Maximum bounded retries per request on HTTP 429 (default: 3)",
    )
    args = parser.parse_args(argv)

    if not math.isfinite(args.delay_seconds) or args.delay_seconds < 0.0:
        print("ERROR: --delay-seconds must be a finite number >= 0.", file=sys.stderr)
        return 2
    if not math.isfinite(args.max_429_wait) or args.max_429_wait < 0.0:
        print("ERROR: --max-429-wait must be a finite number >= 0.", file=sys.stderr)
        return 2
    if args.max_429_retries < 0:
        print("ERROR: --max-429-retries must be an integer >= 0.", file=sys.stderr)
        return 2

    try:
        hub_url = validate_hub_url(args.hub_url)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    here = Path(__file__).resolve().parent
    csv_path = here / "financial_changes.csv"
    manifest_path = here / "manifest.jsonl"
    published_path = here / "published.jsonl"
    try:
        if not csv_path.exists():
            raise FileNotFoundError(f"Required input CSV missing: {csv_path}")
        evidence_map = load_manifest_evidence(manifest_path)
        v2_metrics_map = load_manifest_v2_metrics(manifest_path)
        title_map = load_published_titles(published_path)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))

    selected_ids = {s.strip() for s in args.finding_id if s.strip()}
    if args.finding_id and not selected_ids:
        print("ERROR: --finding-id cannot be empty.", file=sys.stderr)
        return 1
    if selected_ids:
        rows = [r for r in rows if (r.get("finding_id") or "").strip() in selected_ids]
        matched_ids = {(r.get("finding_id") or "").strip() for r in rows}
        unmatched_ids = sorted(selected_ids - matched_ids)
        if unmatched_ids:
            print(
                f"ERROR: unmatched --finding-id value(s): {', '.join(unmatched_ids)}",
                file=sys.stderr,
            )
            return 1

    if not rows:
        print("No matching rows in financial_changes.csv.", file=sys.stderr)
        return 1

    # Pre-validate ALL rows and companion metadata before sending any network request so missing
    # companion rows or invalid values can never post degraded corrections or leave half-applied runs.
    prepared: list[tuple[str, str, dict[str, object]]] = []
    counts = {"revise_figures": 0, "below_threshold": 0, "unevaluable": 0}
    for idx, row in enumerate(rows, start=1):
        fid = (row.get("finding_id") or "").strip()
        action = (row.get("action") or "").strip()
        if not fid:
            print(f"ERROR: row {idx} missing finding_id.", file=sys.stderr)
            return 2
        if action not in ALLOWED_ACTIONS:
            print(f"ERROR: row {idx} ({fid}) has unsupported action '{action}'.", file=sys.stderr)
            return 2
        row_evidence = evidence_map.get(fid)
        if not row_evidence:
            print(
                f"ERROR: row {idx} ({fid}) missing evidence URLs in {manifest_path.name}.",
                file=sys.stderr,
            )
            return 2
        row_v2_metrics = v2_metrics_map.get(fid)
        row_orig_title = title_map.get(fid)
        if action == "revise_figures":
            if not row_v2_metrics:
                print(
                    f"ERROR: row {idx} ({fid}) missing v2.metrics in {manifest_path.name} "
                    "(refusing to post revise_figures without rows_added/revised_cut).",
                    file=sys.stderr,
                )
                return 2
            if not row_orig_title:
                print(
                    f"ERROR: row {idx} ({fid}) missing original title in {published_path.name} "
                    "(refusing to overwrite scheme title with generic fallback).",
                    file=sys.stderr,
                )
                return 2
        try:
            payload = build_payload(
                row,
                row_evidence,
                args.reviewed_by,
                row_orig_title,
                v2_metrics=row_v2_metrics,
            )
        except ValueError as exc:
            print(f"ERROR: row {idx} ({fid}) failed pre-validation: {exc}", file=sys.stderr)
            return 2
        counts[action] += 1
        prepared.append((fid, action, payload))

    if args.apply:
        if not args.i_understand:
            print(
                "ERROR: --apply triggers retractions/clawbacks and requires --i-understand.",
                file=sys.stderr,
            )
            return 2
        if os.environ.get("AIWATCHDOGS_ALLOW_DESTRUCTIVE", "").strip() != "1":
            print(
                "ERROR: --apply requires AIWATCHDOGS_ALLOW_DESTRUCTIVE=1 in environment.",
                file=sys.stderr,
            )
            return 2

    secret = os.environ.get("AIWATCHDOGS_ADMIN_SECRET", "").strip()
    if args.apply and len(secret) < 16:
        print("ERROR: --apply requires AIWATCHDOGS_ADMIN_SECRET (>= 16 chars) in environment.", file=sys.stderr)
        return 2

    applied = 0
    skipped = 0
    mutations_posted = 0

    for fid, action, payload in prepared:
        if not args.apply:
            print(f"[DRY-RUN] {fid} ({action} -> {payload['new_status']}): {payload['summary']}")
            continue

        try:
            if already_corrected(
                hub_url,
                fid,
                payload,
                max_429_retries=args.max_429_retries,
                max_429_wait=args.max_429_wait,
            ):
                print(f"[SKIP] {fid}: already converged with {MARKER} correction")
                skipped += 1
                continue
            if args.delay_seconds > 0.0 and mutations_posted > 0:
                time.sleep(args.delay_seconds)
            res = post_correction(
                hub_url,
                secret,
                fid,
                payload,
                max_429_retries=args.max_429_retries,
                max_429_wait=args.max_429_wait,
            )
            mutations_posted += 1
            if res.get("already_applied"):
                print(f"[SKIP] {fid}: hub confirmed correction already applied (correction_id={res.get('correction_id')})")
                skipped += 1
            else:
                print(f"[APPLIED] {fid} -> {payload['new_status']} (correction_id={res.get('correction_id')})")
                applied += 1
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            exc.close()
            print(
                f"[ERROR] {fid}: HTTP {exc.code}: {err_body} (partial progress: applied={applied}, skipped={skipped})",
                file=sys.stderr,
            )
            return 1
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(
                f"[ERROR] {fid}: network/timeout error: {exc} (partial progress: applied={applied}, skipped={skipped})",
                file=sys.stderr,
            )
            return 1

    mode = "APPLIED" if args.apply else "DRY-RUN"
    print(
        f"\n{mode} summary: total={len(prepared)} "
        f"(revise_figures={counts['revise_figures']}, below_threshold={counts['below_threshold']}, "
        f"unevaluable={counts['unevaluable']}; applied={applied}, skipped={skipped})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
