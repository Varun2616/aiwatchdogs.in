#!/usr/bin/env python3
"""Apply UB1-2026.11-v2 editorial corrections from Issue #47 to a live Hub.

Reads `financial_changes.csv` and `manifest.jsonl` in this directory and posts
each of the 32 audited UB1 corrections to `POST /api/admin/findings/{id}/correction`.

Safety defaults:
- Runs in `--dry-run` mode unless `--apply` is explicitly passed.
- Requires `AIWATCHDOGS_ADMIN_SECRET` (>= 16 chars) in the environment for `--apply`.
- Idempotent: queries `/api/findings/{id}` before posting and skips findings that
  already carry a `UB1-2026.11-v2 (Issue #47)` correction record.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MARKER = "UB1-2026.11-v2 (Issue #47)"
ALLOWED_ACTIONS = {"revise_figures", "below_threshold", "unevaluable"}
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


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


def load_manifest_evidence(manifest_path: Path) -> dict[str, str]:
    evidence: dict[str, str] = {}
    if not manifest_path.exists():
        return evidence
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
                evidence[fid] = next(iter(urls.values()))
    return evidence


def build_payload(row: dict[str, str], evidence_url: str | None, reviewer: str) -> dict[str, object]:
    action = (row.get("action") or "").strip()
    fy = (row.get("fiscal_year") or "").strip()
    line = (row.get("line") or "").strip()
    task_id = (row.get("task_id") or "").strip()
    reason = (row.get("reason") or "").strip()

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
            ),
            "source_evidence_url": evidence_url,
            "reviewed_by": reviewer,
            "rti_editorial_notice": (
                f"Do not file: retracted under {MARKER} because this comparison is unevaluable ({why})."
            ),
        }

    if action == "below_threshold":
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
            ),
            "source_evidence_url": evidence_url,
            "reviewed_by": reviewer,
            "rti_editorial_notice": (
                f"Do not file: under {MARKER} gross accounting, the shortfall ({v2_pct}%) is below the 10% threshold."
            ),
        }

    if action == "revise_figures":
        updated_metrics: dict[str, object] = {}
        try:
            updated_metrics["budget_estimate_crore"] = float(v2_be)
            updated_metrics["revised_estimate_crore"] = float(v2_re)
            updated_metrics["actual_crore"] = float(v2_act)
            updated_metrics["unspent_crore"] = float(v2_gap)
            updated_metrics["unspent_pct"] = float(v2_pct)
        except ValueError:
            pass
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
            ),
            "updated_summary": (
                f"Union Budget {fy} line {line} (gross accounting under {MARKER}): "
                f"BE Rs {v2_be} crore, RE Rs {v2_re} crore, Actual Rs {v2_act} crore — "
                f"shortfall Rs {v2_gap} crore ({v2_pct}% below BE)."
            ),
            "source_evidence_url": evidence_url,
            "reviewed_by": reviewer,
            "rti_editorial_notice": (
                f"Use {MARKER} gross figures (BE Rs {v2_be} crore, actual Rs {v2_act} crore, "
                f"shortfall Rs {v2_gap} crore / {v2_pct}%) when citing this finding."
            ),
        }
        if updated_metrics:
            payload["updated_anomaly_metrics"] = updated_metrics
            if "unspent_crore" in updated_metrics:
                payload["updated_monetary_exposure_inr"] = round(float(v2_gap) * 1e7, 2)
        return payload

    raise ValueError(f"Unsupported action '{action}' for finding {row.get('finding_id')}")


def already_corrected(hub_url: str, finding_id: str) -> bool:
    bust = time.time_ns()
    encoded_id = urllib.parse.quote(finding_id, safe="")
    url = f"{hub_url}/api/findings/{encoded_id}?_={bust}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "aiwatchdogs-issue47-remediation/1.0",
            "Cache-Control": "no-cache",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        # Quarantined/withheld findings may return 403/404 on the public endpoint; let the
        # authenticated admin POST endpoint enforce server-side idempotency instead.
        if exc.code in (403, 404):
            return False
        raise
    for cor in data.get("corrections") or []:
        if MARKER in str(cor.get("summary") or "") or MARKER in str(cor.get("details") or ""):
            return True
    return False


def post_correction(hub_url: str, secret: str, finding_id: str, payload: dict[str, object]) -> dict[str, object]:
    encoded_id = urllib.parse.quote(finding_id, safe="")
    url = f"{hub_url}/api/admin/findings/{encoded_id}/correction"
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {secret}",
            "Content-Type": "application/json",
            "User-Agent": "aiwatchdogs-issue47-remediation/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Apply Issue #47 UB1-2026.11-v2 editorial corrections.")
    parser.add_argument("--hub-url", default="https://aiwatchdogs.in", help="Target hub base URL")
    parser.add_argument("--reviewed-by", default="editorial-desk", help="Reviewer handle/label")
    parser.add_argument("--finding-id", action="append", default=[], help="Optional subset of finding IDs")
    parser.add_argument("--apply", action="store_true", help="Actually POST corrections (default is dry-run)")
    args = parser.parse_args()

    try:
        hub_url = validate_hub_url(args.hub_url)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    here = Path(__file__).resolve().parent
    csv_path = here / "financial_changes.csv"
    evidence_map = load_manifest_evidence(here / "manifest.jsonl")

    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))

    selected_ids = {s.strip() for s in args.finding_id if s.strip()}
    if selected_ids:
        rows = [r for r in rows if (r.get("finding_id") or "").strip() in selected_ids]

    if not rows:
        print("No matching rows in financial_changes.csv.", file=sys.stderr)
        return 1

    # Pre-validate ALL rows and build ALL payloads before sending any network request so an
    # invalid row can never leave a batch half-applied.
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
        payload = build_payload(row, evidence_map.get(fid), args.reviewed_by)
        counts[action] += 1
        prepared.append((fid, action, payload))

    secret = os.environ.get("AIWATCHDOGS_ADMIN_SECRET", "").strip()
    if args.apply and len(secret) < 16:
        print("ERROR: --apply requires AIWATCHDOGS_ADMIN_SECRET (>= 16 chars) in environment.", file=sys.stderr)
        return 2

    applied = 0
    skipped = 0

    for fid, action, payload in prepared:
        if not args.apply:
            print(f"[DRY-RUN] {fid} ({action} -> {payload['new_status']}): {payload['summary']}")
            continue

        try:
            if already_corrected(hub_url, fid):
                print(f"[SKIP] {fid}: already has a {MARKER} correction")
                skipped += 1
                continue
            res = post_correction(hub_url, secret, fid, payload)
            if res.get("already_applied"):
                print(f"[SKIP] {fid}: hub confirmed correction already applied (correction_id={res.get('correction_id')})")
                skipped += 1
            else:
                print(f"[APPLIED] {fid} -> {payload['new_status']} (correction_id={res.get('correction_id')})")
                applied += 1
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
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
