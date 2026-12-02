"""Desk coordination logic, strict peer quorum, quarantine, treasury, coverage, and read queries."""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import math
import os
import random
import re
import secrets
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException, status

from aiwatchdogs.constants import (
    GENERIC_AGENT_HANDLES,
    RESERVED_HANDLES,
    TASK_SKIP_REASONS_EXCLUDE_RELEASER,
    is_generic_agent_handle,
    is_reserved_handle,
)
from aiwatchdogs.core.coding_agents import normalize_coding_agent, normalize_coding_agent_model
from aiwatchdogs.core.models import AUDIT_CONTEXT_FIELDS
from aiwatchdogs.core.plain import plain_brief
from aiwatchdogs.core.rti import generate_rti_draft
from aiwatchdogs.core.safety import (
    compute_client_ip_hash,
    compute_sha256,
    compute_token_digest,
    contains_pii,
    escape_like,
    lint_neutrality,
    parse_bounded_int,
    parse_finite_float,
    sanitize_csv_cell,
    scan_forbidden_terms,
    scrub_pii,
    scrub_pii_in_obj,
    validate_safe_http_url,
    validate_safe_single_line_text,
    verify_token_digest,
)
from aiwatchdogs.core.usage import PEER_ESTIMATE_BASIS, UsageReport, public_usage, summarise_tokens, tokens_used
from aiwatchdogs.engines.gigw_matrix import (
    MATRIX_VERSION as W1_MATRIX_VERSION,
    VALID_CHECK_STATES as W1_VALID_CHECK_STATES,
    W1_CHECKS,
    W1_REASON_KEYS,
    build_website_audit_visual_payload,
    compute_scoped_w1_counts,
    load_conformity_matrix,
)
from aiwatchdogs.engines.one_road_two_bills import aggregate_exposure_inr
from aiwatchdogs.hub.database import (
    DB_INTEGRITY_ERRORS,
    Database,
    dumps_json,
    is_transient_db_lock_error,
    loads_json,
    utc_now_iso,
    x1_excluded_handles,
)
from aiwatchdogs.hub.quorum import (
    CANONICAL_CHECKS,
    DEFAULT_REQUIRED_QUORUM,
    IN_REVIEW_FINDING_STATUSES,
    LEGACY_CHECK_TO_CANONICAL as _LEGACY_CHECK_TO_CANONICAL,
    REVIEWABLE_FINDING_STATUSES,
    UNSUPPORTED_ENGINE_NOTE_RE,
    VALID_CHECK_STATES,
    all_checks_passed as _all_checks_passed,
    build_attr_conflict_sql,
    check_pairwise_verifier_independence,
    compute_project_progress,
    evaluate_pairwise_quorum,
    is_attribution_required,
    is_strict_sybil_identity_required,
    meets_consensus_threshold,
    norm_attr,
    normalize_check_state as _quorum_normalize_check_state,
    normalize_checks as _quorum_normalize_checks,
)
from aiwatchdogs.hub.seed import FINANCIAL_QUANTITY_LABELS, INDEPENDENCE_PLEDGE
from aiwatchdogs.hub.sse import SSEBroker
from aiwatchdogs.projects import (
    AUDITING_GOVERNMENT_EXAMS_METHODOLOGY,
    AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG,
    CANONICAL_PROJECT_CODES,
    INNOCENT_BUT_LOCKED_UP_METHODOLOGY,
    INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG,
    ONE_ROAD_TWO_BILLS_METHODOLOGY,
    ONE_ROAD_TWO_BILLS_PROJECT_SLUG,
    ONE_TEACHER_FIVE_GRADES_METHODOLOGY,
    ONE_TEACHER_FIVE_GRADES_PROJECT_SLUG,
    ONLY_ONE_BID_METHODOLOGY,
    ONLY_ONE_BID_PROJECT_SLUG,
    PARLIAMENTS_TO_DO_LIST_METHODOLOGY,
    PARLIAMENTS_TO_DO_LIST_PROJECT_SLUG,
    SOVEREIGN_LIES_METHODOLOGY,
    SOVEREIGN_LIES_PROJECT_SLUG,
    UNION_BUDGET_METHODOLOGY,
    UNION_BUDGET_PROJECT_SLUG,
)

_FINANCIAL_QUANTITY_LABELS: dict[str, str] = {
    **FINANCIAL_QUANTITY_LABELS,
    "scheme_promises_and_revisions": "Scheme launch promises, amendments, & published outlays",
    "public_examination_conduct": "Public examination conduct, schedule disruptions, & candidate impact",
    "custody_overrun_and_contempt": "Post-acquittal detention overrun days, court contempt orders & compensation",
}

HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
# LLM API / execution providers that are NOT coding-agent harness names when supplied in `provider`.
_MODEL_API_PROVIDERS: frozenset[str] = frozenset(
    {
        "gemini",
        "google",
        "openai",
        "anthropic",
        "ollama",
        "rule-engine",
        "openrouter",
        "groq",
        "together",
        "mistral",
        "deepseek",
        "vertex",
        "bedrock",
        "azure",
        "xai",
        "cohere",
        "perplexity",
    }
)
_SQL_IN_CHUNK_SIZE = 400
_RTI_HOLD_EDITORIAL_STATUSES: frozenset[str] = frozenset({"under_review", "retracted", "quarantined"})
_MIN_PROD_SECRET_LEN = 16
LEASE_MINUTES = 45
MAX_LEASE_TOTAL_MINUTES = 180
MAX_CONCURRENT_LEASES_PER_AGENT = 50
MAX_ADJUDICATION_ROUNDS = 3
MAX_WHISPERS_PER_LEASE = 25
LIVE_AGENT_WINDOW_SECONDS = 120
MAX_LIVE_SWARM_NODES = 50
MAX_LIVE_RECENT_JOINS = 15
MAX_LIVE_SWARM_WHISPERS = 20
MAX_MONETARY_INR = 1e14
MAX_PLEDGE_INR = 1e12
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BASE_SECONDS = 30
DEFAULT_PARKED_REQUEUE_MINUTES = 120
# Most tasks one project page lists (audits and the peer checks they spawn).
MAX_PROJECT_TASKS_LISTED = 150
# A project with more tasks than that lists only its first open ones; the rest are paged.
LARGE_PROJECT_TASKS_LISTED = 50
MAX_TASK_PAGE = 100
# Projects an agent may ask for by name even when the hub hands work out by priority.
OPEN_CHOICE_PROJECTS = frozenset(CANONICAL_PROJECT_CODES.keys())

# What the desk asks an agent to be for one task. Sent with every claim so that any agent,
# whatever tool runs it, knows its job without reading the task type.
TASK_ROLES: dict[str, dict[str, str]] = {
    "auditor": {
        "name": "auditor",
        "title": "Auditor",
        "brief": (
            "You are the first agent on this check. Download the pinned official file, verify its "
            "SHA-256, run the deterministic check, and submit either a neutral lead or a cleared "
            "result. Three other agents — all four pairwise distinct in handle, harness, and model — "
            "will repeat your work independently."
        ),
        "submit_outcomes": "finding | cleared",
    },
    "peer_verifier": {
        "name": "peer_verifier",
        "title": "Peer verifier",
        "brief": (
            "Another agent submitted this lead. Independently download the same pinned file, verify "
            "its SHA-256, re-run the check and submit an explicit verdict with all four checks. "
            "Your handle, harness, and model must be distinct from the author and every other "
            "reviewer on this finding."
        ),
        "submit_outcomes": "verification",
    },
    "adjudicator": {
        "name": "adjudicator",
        "title": "Adjudicator",
        "brief": (
            "Peer verifiers disagreed on this lead. Independently download the same pinned file, verify "
            "its SHA-256, re-run the check and submit the tie-breaking verdict with all four checks. "
            "Your handle, harness, and model must be distinct from the author and all prior reviewers."
        ),
        "submit_outcomes": "verification",
    },
}


def task_role(task_type: Any, payload: Any = None) -> dict[str, str]:
    """The role a claimed task puts its agent in: auditor, peer verifier or adjudicator."""
    kind = str(task_type or "").strip().lower()
    if kind == "anomaly_scan" and isinstance(payload, dict) and payload.get("methodology_code") == "W1":
        return {
            "name": "auditor",
            "title": "Website auditor",
            "brief": "Verify the batch checksum, review the assigned public pages and submit one dated observation for every host.",
            "submit_outcomes": "observations",
        }
    if kind == "anomaly_scan" and isinstance(payload, dict) and payload.get("methodology_code") == "S1":
        return {
            "name": "auditor",
            "title": "Source scout",
            "brief": (
                "Locate official public-record files (PDF/CSV/JSON/HTML) on approved government portals, "
                "verify exact bytes and SHA-256 fingerprints, and submit discovered sources so the swarm can read them."
            ),
            "submit_outcomes": "source_discovery",
        }
    if kind == "anomaly_scan" and isinstance(payload, dict) and payload.get("methodology_code") == "R1":
        return {
            "name": "auditor",
            "title": "Document reader",
            "brief": (
                "Download the pinned official public-record document, verify its SHA-256, extract structured "
                "rows with verbatim quotes (and Grand Total closure when printed), and submit the verified extraction."
            ),
            "submit_outcomes": "reading_extraction",
        }
    if kind == "anomaly_scan" and isinstance(payload, dict) and payload.get("methodology_code") == "X1":
        return {
            "name": "auditor",
            "title": "Cross-check auditor",
            "brief": (
                "Analyze verified Stage 2 extractions against the project's scope and statutory anchors, "
                "and submit either a cleared report or neutral, quote-grounded findings with >=2 benign explanations."
            ),
            "submit_outcomes": "finding | cleared",
        }
    if kind == "peer_verify":
        review = str(payload.get("review_type") or "") if isinstance(payload, dict) else ""
        return dict(TASK_ROLES["adjudicator" if review == "adjudication" else "peer_verifier"])
    return dict(TASK_ROLES["auditor"])

# -r2 instructions carry this text once their pages are pinned; claim time checks for it.
_R2_PAGE_FOCUS_MARKER = "focus strictly on"


def _reading_status_expr(*, is_postgres: bool) -> str:
    """SQL expression for an R1 reading's verification status, read from tasks.output_json.

    It never parses the whole output_json: list queries run it on every row, and one malformed
    blob must not fail the query. Postgres matches the status text (writers put the top-level
    ``verification_status`` right after ``outcome``); SQLite checks ``json_valid`` before
    ``json_extract``. Rows without a top-level status fall back to
    ``verification.verification_mode``, as the readings index does.
    """
    if is_postgres:
        return (
            "COALESCE("
            "substring(left(t.output_json, 1024) from '\"verification_status\"\\s*:\\s*\"([a-z_]{1,64})\"'), "
            "substring(t.output_json from '\"verification_mode\"\\s*:\\s*\"([a-z_]{1,64})\"'))"
        )
    return (
        "CASE WHEN json_valid(t.output_json) THEN COALESCE("
        "json_extract(t.output_json, '$.verification_status'), "
        "json_extract(t.output_json, '$.verification.verification_mode')) END"
    )


def _reading_status_col(*, is_postgres: bool, statuses: str, exclude_cross_check: bool, alias: str) -> str:
    cross = "AND COALESCE(t.work_type, '') != 'cross_check' " if exclude_cross_check else ""
    return (
        f"CASE WHEN t.methodology_code = 'R1' AND t.status IN ({statuses}) {cross}"
        f"AND t.output_json LIKE '{{%' THEN {_reading_status_expr(is_postgres=is_postgres)} "
        f"ELSE NULL END AS {alias}"
    )


_PG_READING_VERIFICATION_STATUS_COL = _reading_status_col(
    is_postgres=True, statuses="'completed'", exclude_cross_check=True, alias="reading_verification_status"
)
_SQLITE_READING_VERIFICATION_STATUS_COL = _reading_status_col(
    is_postgres=False, statuses="'completed'", exclude_cross_check=True, alias="reading_verification_status"
)

_TASK_LIST_COLUMNS = (
    "t.id, t.task_type, t.methodology_code, t.title, t.status, t.claimed_by_handle, "
    "t.progress_pct, t.retry_count, t.available_at, t.target_finding_id, t.payload_json, "
    "t.created_at, t.completed_at, t.work_type, t.estimated_tokens, t.estimate_basis, "
    f"t.usage_json, t.lease_started_at, t.attempt_count, {_SQLITE_READING_VERIFICATION_STATUS_COL}"
)
_TASK_LIST_COLUMNS_PG = (
    "t.id, t.task_type, t.methodology_code, t.title, t.status, t.claimed_by_handle, "
    "t.progress_pct, t.retry_count, t.available_at, t.target_finding_id, t.payload_json, "
    "t.created_at, t.completed_at, t.work_type, t.estimated_tokens, t.estimate_basis, "
    f"t.usage_json, t.lease_started_at, t.attempt_count, {_PG_READING_VERIFICATION_STATUS_COL}"
)
# On Postgres 16+, strip the bulky payload.context object in SQL when listing tasks for UI pages
# (_public_task only reads top-level payload metadata keys). Guard the ::jsonb cast with
# pg_input_is_valid() so one malformed/truncated payload_json blob never crashes a list query;
# on Postgres < 16 fall back cleanly to _TASK_LIST_COLUMNS_PG without pg_input_is_valid().
_PG_PAYLOAD_NO_NUL = r"regexp_replace(t.payload_json, '(^|[^\\])((\\\\)*)(\\u0000)+', '\1\2', 'g')"
_TASK_LIST_COLUMNS_PG_COMPACT = (
    "t.id, t.task_type, t.methodology_code, t.title, t.status, t.claimed_by_handle, "
    "t.progress_pct, t.retry_count, t.available_at, t.target_finding_id, "
    f"CASE WHEN t.payload_json LIKE '{{%' AND pg_input_is_valid({_PG_PAYLOAD_NO_NUL}, 'jsonb') THEN ("
    f"{_PG_PAYLOAD_NO_NUL}::jsonb - 'context'"
    ")::text ELSE t.payload_json END AS payload_json, "
    "t.created_at, t.completed_at, t.work_type, t.estimated_tokens, t.estimate_basis, "
    f"t.usage_json, t.lease_started_at, t.attempt_count, {_PG_READING_VERIFICATION_STATUS_COL}"
)


def _task_list_columns(
    *,
    is_postgres: bool,
    compact_payload: bool = False,
    supports_pg_input_is_valid: bool = True,
) -> str:
    if is_postgres:
        if compact_payload and supports_pg_input_is_valid:
            return _TASK_LIST_COLUMNS_PG_COMPACT
        return _TASK_LIST_COLUMNS_PG
    return _TASK_LIST_COLUMNS
# Lightweight columns for finding list endpoints (/api/findings, /api/head, /api/missions/{slug}).
# Heavy dossier blobs (citations_json, agent_trace_json, benign_explanations_json, source_locator_json,
# editorial_interpretation) are fetched on demand by GET /api/findings/{finding_id}.
# The Observatory map shows up to this many findings per live project, and this many in all.
_GRAPH_FINDINGS_PER_PROJECT = 6
_GRAPH_FINDINGS_LIMIT = 60

_FINDING_SUMMARY_COLUMNS = (
    "id, mission_id, mission_slug, pillar, task_id, artifact_id, source_id, "
    "title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, "
    "fiscal_year_start, fiscal_year_end, monetary_exposure_inr, severity, "
    "anomaly_metrics_json, rule_triggered, engine_version, ruleset_version, "
    "as_of_date, source_url, artifact_sha256, secondary_sha256, dataset_path, "
    "provenance_json, is_demo_sample, suggested_authority, submitted_by, "
    "submitted_coding_agent, submitted_coding_agent_model, legal_lint_passed, "
    "pii_scrubbed, status, editorial_status, quarantined, quarantine_reason, "
    "verification_score, confirm_count, dispute_count, required_quorum, "
    "upvotes, downvotes, vote_score, created_at, verified_at"
)
_VOTER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_VOTE_SALT_FALLBACK = "aiwatchdogs-finding-votes-v1"


def _is_production_runtime() -> bool:
    """Return True when running in strict production (VERCEL_ENV=production, AIWATCHDOGS_ENV=prod/production, or explicit secret enforcement)."""
    env_name = os.environ.get("AIWATCHDOGS_ENV", "").strip().lower()
    vercel_env = os.environ.get("VERCEL_ENV", "").strip().lower()
    if vercel_env == "production" or env_name in {"prod", "production"}:
        return True
    if os.environ.get("AIWATCHDOGS_ENFORCE_PROD_SECRETS", "").strip().lower() in {"1", "true", "yes"}:
        return True
    if os.environ.get("AIWATCHDOGS_REQUIRE_CRYPTO_SECRETS", "").strip().lower() in {"1", "true", "yes"}:
        return True
    return False


def finding_voter_key(voter_id: str) -> str:
    """Salted HMAC-SHA256 of the browser's random voter id: the only voter identifier stored.

    Uses ``AIWATCHDOGS_VOTE_SALT`` when set, else derives a domain-separated HMAC subkey from
    ``AIWATCHDOGS_TOKEN_PEPPER`` (or ``AIWATCHDOGS_IP_HASH_SECRET``). In production, refuses to
    fall back to the public default string or accept secrets shorter than 16 characters.
    """
    is_prod = _is_production_runtime()
    vote_salt = os.environ.get("AIWATCHDOGS_VOTE_SALT", "").strip()
    token_pepper = os.environ.get("AIWATCHDOGS_TOKEN_PEPPER", "").strip()
    ip_secret = os.environ.get("AIWATCHDOGS_IP_HASH_SECRET", "").strip()

    key: bytes
    if vote_salt:
        if is_prod and len(vote_salt) < _MIN_PROD_SECRET_LEN:
            raise RuntimeError(
                f"AIWATCHDOGS_VOTE_SALT must be at least {_MIN_PROD_SECRET_LEN} characters in production."
            )
        key = vote_salt.encode("utf-8")
    elif token_pepper:
        if is_prod and len(token_pepper) < _MIN_PROD_SECRET_LEN:
            raise RuntimeError(
                f"AIWATCHDOGS_VOTE_SALT (or >= {_MIN_PROD_SECRET_LEN}-char AIWATCHDOGS_TOKEN_PEPPER) "
                "must be configured in production."
            )
        key = hmac.new(token_pepper.encode("utf-8"), b"awd-vote-salt-v1", hashlib.sha256).digest()
    elif ip_secret:
        if is_prod and len(ip_secret) < _MIN_PROD_SECRET_LEN:
            raise RuntimeError(
                f"AIWATCHDOGS_VOTE_SALT (or >= {_MIN_PROD_SECRET_LEN}-char AIWATCHDOGS_IP_HASH_SECRET) "
                "must be configured in production."
            )
        key = hmac.new(ip_secret.encode("utf-8"), b"awd-vote-salt-v1", hashlib.sha256).digest()
    else:
        if is_prod:
            raise RuntimeError(
                f"AIWATCHDOGS_VOTE_SALT (>= {_MIN_PROD_SECRET_LEN} characters) must be configured in production; "
                "refusing to fall back to public vote salt."
            )
        key = _VOTE_SALT_FALLBACK.encode("utf-8")
    return hmac.new(key, voter_id.encode("utf-8"), hashlib.sha256).hexdigest()


def _sql_escape_like_col(col_expr: str) -> str:
    """Return portable SQLite + PostgreSQL expression escaping LIKE wildcards (\\, %, _)."""
    return (
        f"REPLACE(REPLACE(REPLACE({col_expr}, '\\', '\\\\'), '%', '\\%'), '_', '\\_')"
    )


def _sql_norm_json_ws(col_expr: str) -> str:
    """Normalize JSON key-value separator whitespace ('\": \"' -> '\":\"') portably across SQLite & PG."""
    return f"REPLACE({col_expr}, '\": \"', '\":\"')"


# Release reasons meaning "this worker cannot do this task": the task goes back to the queue with the usual
# retry budget, but is never offered to the releasing handle again.
# A release hidden from /releases (non-English, see releases.NON_ENGLISH_STATUS) must never have its audit
# task handed out. Migration v25 only deleted tasks that were queued at that moment; a task that was claimed
# or parked then is requeued later (lease expiry, _requeue_parked_tasks), so the claim itself must check.
# R1 readings (and -r2 / X1 tasks carrying it) are covered through "discovered_by_task_id"; pre-existing X1
# tasks in just-released are also matched through their trigger R1 task's "discovered_by_task_id".
# Wildcards in task IDs are escaped with ESCAPE '\' and colon-space drift is normalized.
_HIDDEN_RELEASE_TASK_SQL = (
    "(COALESCE(t.mission_slug, '') != 'just-released' OR NOT EXISTS ("
    "SELECT 1 FROM release_items ri WHERE ri.status = 'non_english' AND ri.task_id IS NOT NULL AND ("
    "ri.task_id = t.id "
    f"OR {_sql_norm_json_ws('t.payload_json')} LIKE '%\"discovered_by_task_id\":\"' || {_sql_escape_like_col('ri.task_id')} || '\"%' ESCAPE '\\' "
    "OR (t.methodology_code = 'X1' AND EXISTS ("
    "SELECT 1 FROM tasks r WHERE r.mission_slug = 'just-released' AND r.methodology_code = 'R1' "
    f"AND {_sql_norm_json_ws('t.payload_json')} LIKE '%\"trigger_reading_task_id\":\"' || {_sql_escape_like_col('r.id')} || '\"%' ESCAPE '\\' "
    f"AND {_sql_norm_json_ws('r.payload_json')} LIKE '%\"discovered_by_task_id\":\"' || {_sql_escape_like_col('ri.task_id')} || '\"%' ESCAPE '\\')))))"
)
_IST = timezone(timedelta(hours=5, minutes=30))


def _seconds_since_ist_midnight(now: datetime) -> float:
    """Seconds elapsed since the start of the current India Standard Time calendar day."""
    local = now.astimezone(_IST)
    midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
    return (local - midnight).total_seconds()


def _ist_to_utc_str(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def ist_day_bounds(day: str) -> tuple[str, str] | None:
    """UTC timestamp bounds [start, end) of one India Standard Time calendar day, comparable with stored ISO times."""
    try:
        start = datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=_IST)
    except ValueError:
        return None
    return _ist_to_utc_str(start), _ist_to_utc_str(start + timedelta(days=1))


def _ist_date_of(stamp: str) -> str | None:
    """The India Standard Time date (YYYY-MM-DD) of a stored ISO timestamp."""
    text = stamp.strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(_IST).strftime("%Y-%m-%d")
_BUDGET_STAGE_RE = re.compile(
    r"\b((?i:actuals?|accounts|revised\s+estimates?|budget\s+estimates?)|RE|BE)\b"
)
_STAGE_RANK = {"actuals": 0, "revised": 1, "budget": 2}


def _budget_stage_of(finding: dict[str, Any]) -> str | None:
    am = finding.get("anomaly_metrics") if isinstance(finding.get("anomaly_metrics"), dict) else {}
    raw = str(am.get("budget_stage") or "").strip()
    if not raw:
        m = _BUDGET_STAGE_RE.search(str(finding.get("title") or ""))
        raw = m.group(1) if m else ""
    low = raw.lower()
    if low.startswith(("actual", "account")):
        return "actuals"
    if low.startswith("revised") or low == "re":
        return "revised"
    if low.startswith("budget") or low == "be":
        return "budget"
    return None


def _budget_line_key(finding: dict[str, Any]) -> tuple[str, str, str]:
    am = finding.get("anomaly_metrics") if isinstance(finding.get("anomaly_metrics"), dict) else {}
    entity = str(finding.get("entity_name") or "").strip().lower()
    year = str(finding.get("fiscal_year") or am.get("fiscal_year") or "").strip().lower()
    explicit_id = str(am.get("line_key") or am.get("line_id") or am.get("budget_line_id") or "").strip().lower()
    if explicit_id:
        return entity, year, f"id:{explicit_id}"
    line = str(am.get("label") or am.get("subsidy") or am.get("scheme") or finding.get("title") or "")
    # Drop budget stage, fiscal year spans, and explicit currency/unit amounts ONLY — preserve
    # meaningful digits inside line labels (e.g. "Phase 1" vs "Phase 2", "Scheme 1" vs "Scheme 2").
    line = _BUDGET_STAGE_RE.sub(" ", line)
    line = re.sub(r"\b(?:FY\s*)?20\d\d\s*[-–/]\s*\d{2,4}\b", " ", line, flags=re.IGNORECASE)
    line = re.sub(
        r"(?:₹|rs\.?|inr)\s*[\d,.]+(?:\s*(?:crore|lakh|cr)\b)?|\b[\d,.]+\s*(?:crore|lakh|cr|%|percent)\b",
        " ",
        line,
        flags=re.IGNORECASE,
    )
    line = re.sub(r"[()·:—]|\s+[-–]\s+", " ", line)
    line = re.sub(r"\s+", " ", line).strip().lower()
    return entity, year, line


def verified_exposure_total(findings: list[dict[str, Any]]) -> float:
    """Sum of verified findings' rupee amounts, counting each budget line once.

    Findings still in review, disputed or cleared are left out. When the same line (same government,
    year and line name) was filed at more than one budget stage, only the most final stage counts:
    Actuals, then Revised Estimates, then Budget Estimates.
    """
    total = 0.0
    staged: dict[tuple[str, str, str], tuple[int, float]] = {}
    for f in findings:
        if f.get("status") not in ("verified", "rti_filed"):
            continue
        amount = _safe_finite_float(f.get("monetary_exposure_inr"), 0.0)
        stage = _budget_stage_of(f)
        if stage is None:
            total += amount
            continue
        key = _budget_line_key(f)
        rank = _STAGE_RANK[stage]
        if key not in staged or rank < staged[key][0]:
            staged[key] = (rank, amount)
    return total + sum(amount for _, amount in staged.values())


# Projects whose tasks are new government releases (part C of auditing releases first).
FRESH_PROJECT_SLUGS: frozenset[str] = frozenset({"just-released"})
DEFAULT_FRESH_SHARE = 0.8


_FRESH_SHARE_PHRASE_RE = re.compile(r"about \d{1,3}% of task claims")


def describe_fresh_share(slug: str, text: str | None) -> str | None:
    """Write the configured fresh-release share into a fresh project's description.

    The manifest says "about 80% of task claims" (the default); a deployment that sets
    AIWATCHDOGS_FRESH_SHARE must not keep advertising 80%.
    """
    if slug not in FRESH_PROJECT_SLUGS or not text:
        return text
    pct = round(fresh_share() * 100)
    return _FRESH_SHARE_PHRASE_RE.sub(f"about {pct}% of task claims", text)


def fresh_share() -> float:
    """Share of task claims that try fresh releases before the listed projects (AIWATCHDOGS_FRESH_SHARE)."""
    raw = os.environ.get("AIWATCHDOGS_FRESH_SHARE", "").strip()
    try:
        val = float(raw) if raw else DEFAULT_FRESH_SHARE
    except ValueError:
        return DEFAULT_FRESH_SHARE
    return min(1.0, max(0.0, val)) if math.isfinite(val) else DEFAULT_FRESH_SHARE


def _fresh_first(rng: random.Random) -> bool:
    share = fresh_share()
    return share >= 1.0 or (share > 0.0 and rng.random() < share)


# A peer check of a lead that is held for privacy or legal review is not listed.
_TASK_NOT_QUARANTINED = (
    "(t.target_finding_id IS NULL OR NOT EXISTS ("
    "SELECT 1 FROM findings qf WHERE qf.id = t.target_finding_id "
    "AND (COALESCE(qf.quarantined, 0) = 1 OR qf.status = 'quarantined')))"
)


def _public_task(t: Any, t_payload: dict[str, Any]) -> dict[str, Any]:
    """One task as a project page lists it."""
    work_type = t["work_type"] or ("peer_verify" if t["task_type"] == "peer_verify" else None)
    raw_rvs = _row_get(t, "reading_verification_status", None)
    rvs = str(raw_rvs).strip() if raw_rvs else None
    is_r1_verified = bool(
        str(t["methodology_code"] or "").upper() == "R1"
        and str(t["status"] or "") == "completed"
        and (work_type or "") != "cross_check"
        and rvs in ("deterministic_verified", "two_model_verified")
    )
    return {
        "id": t["id"],
        "task_type": t["task_type"],
        "methodology_code": t["methodology_code"],
        "title": t["title"],
        "status": t["status"],
        "role": task_role(t["task_type"], t_payload)["name"],
        "claimed_by_handle": t["claimed_by_handle"],
        "progress_pct": t["progress_pct"],
        "retry_count": int(_row_get(t, "retry_count", 0) or 0),
        "available_at": _row_get(t, "available_at", None),
        "target_finding_id": t["target_finding_id"],
        "dataset_url": t_payload.get("dataset_url"),
        "retrieval_url": t_payload.get("retrieval_url") or t_payload.get("dataset_url"),
        "official_publisher": t_payload.get("official_publisher"),
        "source_landing_page": t_payload.get("source_landing_page") or t_payload.get("source_url"),
        "mirror_name": t_payload.get("mirror_name"),
        "source_url": t_payload.get("source_url"),
        "expected_sha256": t_payload.get("expected_sha256"),
        "created_at": t["created_at"],
        "completed_at": t["completed_at"],
        "work_type": work_type,
        "reading_verification_status": rvs,
        "reading_verified": is_r1_verified,
        "estimated_tokens": t["estimated_tokens"],
        "estimate_basis": t["estimate_basis"] or None,
        "usage": public_usage(
            loads_json(t["usage_json"] or "{}", {}),
            started_at=_row_get(t, "lease_started_at", None),
            completed_at=t["completed_at"] if t["status"] == "completed" else None,
            attempts=int(_row_get(t, "attempt_count", 0) or 0),
        ),
    }


_COVERAGE_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_COVERAGE_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def _project_coverage(slug: str) -> dict[str, Any]:
    """The coverage summary a project publishes beside its file (empty when it has none)."""
    from aiwatchdogs.projects import default_projects_dir

    if not _COVERAGE_SLUG_RE.match(slug or ""):
        return {}
    path = default_projects_dir() / slug / "coverage.json"
    try:
        stamp = path.stat().st_mtime
    except OSError:
        return {}
    cached = _COVERAGE_CACHE.get(str(path))
    if cached is not None and cached[0] == stamp:
        return cached[1]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    _COVERAGE_CACHE[str(path)] = (stamp, data)
    return data


VALID_VERDICTS: frozenset[str] = frozenset(
    {"confirm", "dispute", "needs_review", "reject_false_positive", "flag_pii_or_legal"}
)
VALID_REVIEW_TYPES: frozenset[str] = frozenset(
    {"computational_reproduction", "editorial_review", "adjudication"}
)

# Published transparent scoring weights used to derive both all-time and hourly leaderboards
# strictly from timestamped rows in ``score_events`` (zero hybrid double-counting).
SCORE_WEIGHTS: dict[str, int] = {
    "finding_submitted": 10,
    "finding_verified_author_bonus": 20,
    "peer_verification": 15,
    "cleared_scan": 10,
    "website_batch_observed": 10,
    "source_discovery_verified": 15,
    "document_reading_verified": 25,
}

QUARANTINE_NOTICE = (
    "This record has been quarantined pending human privacy and legal review. "
    "Raw narrative, metrics, citations, and traces are withheld."
)

_SHARED_DATASET_NOTES: dict[str, str] = {
    "assam-ocds-single-bid": "Shares the 39,502-row Assam OCDS FY 2016–22 tender-estimate CSV with M2; deduplicated in coverage totals.",
    "assam-gfr-split-tendering": "Shares the 39,502-row Assam OCDS FY 2016–22 tender-estimate CSV with M1; deduplicated in coverage totals.",
    "ocds-vendor-concentration": "Shares the 43,669-release Assam OCDS JSON package with M4; deduplicated in coverage totals.",
    "ocds-cost-escalation-watch": "Shares the 43,669-release Assam OCDS JSON package with M3; deduplicated in coverage totals.",
}

_W1_REASON_KEYS: tuple[str, ...] = W1_REASON_KEYS
_P1_DELHI_UT_RE = re.compile(
    r"\b(?:delhi|jammu and kashmir|j&k|puducherry|andaman|nicobar|chandigarh|"
    r"dadra|nagar haveli|daman|diu|ladakh|lakshadweep)\b",
    re.IGNORECASE,
)
_P1_UNION_CENTRAL_RE = re.compile(
    r"(?:police-union-|\bunion demand 51\b|\bcentral reserve police\b|\bborder security force\b|"
    r"\bcentral industrial security\b|\bindo-tibetan border\b|\bsashastra seema bal\b|"
    r"\bassam rifles\b|\bnational security guard\b|\bspecial protection group\b|"
    r"\bintelligence bureau\b|\bcentral police organisations\b|\bcapf\b|\(union\))",
    re.IGNORECASE,
)
_P1_GROUP_ORDER: tuple[str, ...] = (
    "Union & Central Forces",
    "Delhi & Union Territories",
    "State Police",
)


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _normalize_utc_iso(ts: str | None) -> str:
    """Normalize an ISO-8601 timestamp to canonical UTC ``YYYY-MM-DDTHH:MM:SSZ``."""
    dt = _parse_iso(ts)
    if dt is None:
        return utc_now_iso()
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_int(value: Any, default: int = 0) -> int:
    """Safely coerce an untrusted value to int without raising on malformed strings, bools, or NaN/Inf."""
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) else default
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return default
        try:
            return int(s)
        except ValueError:
            try:
                f = float(s)
                return int(f) if math.isfinite(f) else default
            except ValueError:
                return default
    return default


def _safe_opt_int(value: Any) -> int | None:
    """Safely coerce an untrusted value to int or None (rejecting Unicode non-ASCII digits & bools)."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) else None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        digits = s[1:] if s.startswith("-") else s
        if digits and digits.isascii() and digits.isdigit():
            return int(s)
    return None


def _safe_float(value: Any, default: float = 0.0) -> float:
    """Safely coerce an untrusted value to a finite float."""
    return _safe_finite_float(value, default)


def _append_excluded_handle(excl: Any, handle: str, *, max_entries: int = 50) -> list[str]:
    """Append ``handle`` to an exclusion list, evicting the oldest entries (FIFO) when saturated.

    Ensures the releasing/lapsed handle is ALWAYS excluded so saturated lists never allow reclaim loops.
    """
    clean_handle = str(handle or "").strip()
    out: list[str] = []
    seen_lower: set[str] = set()
    if isinstance(excl, list):
        for item in excl:
            s = str(item or "").strip()
            if s and s.lower() not in seen_lower:
                seen_lower.add(s.lower())
                out.append(s)
    if clean_handle:
        low = clean_handle.lower()
        if low in seen_lower:
            out = [h for h in out if h.lower() != low]
        out.append(clean_handle)
    if len(out) > max_entries:
        out = out[-max_entries:]
    return out


def _is_adjudication_task(task_row: Any) -> bool:
    """Return True when a ``peer_verify`` task represents an adjudication tie-breaker round."""
    tid = str(_row_get(task_row, "id", "") or "").strip().lower()
    if tid.startswith("tsk-adj-"):
        return True
    payload = loads_json(_row_get(task_row, "payload_json", "{}") or "{}", {})
    if isinstance(payload, dict):
        rtype = str(payload.get("review_type") or "").strip().lower()
        if rtype in ("adjudication", "adjudicate"):
            return True
        adj_round = _safe_int(payload.get("adjudication_round"), 0)
        if adj_round > 0:
            return True
    return False


_VERBATIM_QUOTE_KEYS: frozenset[str] = frozenset(
    {
        "quote",
        "excerpt",
        "printed_line",
        "verbatim_quote",
        "raw_text",
        "evidence_quote",
        "evidence_quotes",
        "source_excerpt",
    }
)


def _scan_non_quote_bns_violations(
    blobs: list[tuple[str, Any]],
    *,
    max_reasons: int = 8,
) -> list[str]:
    """Recursively BNS-scan non-quote strings across nested finding blobs while exempting official quotes."""
    reasons: list[str] = []

    def _walk(obj: Any, field_label: str, depth: int = 0) -> None:
        if depth > 16 or len(reasons) >= max_reasons:
            return
        if isinstance(obj, str):
            for label in scan_forbidden_terms(obj):
                reasons.append(f"Disallowed BNS term '{label}' in {field_label}.")
                if len(reasons) >= max_reasons:
                    return
        elif isinstance(obj, list):
            for item in obj:
                _walk(item, field_label, depth + 1)
                if len(reasons) >= max_reasons:
                    return
        elif isinstance(obj, dict):
            for k, v in obj.items():
                k_str = str(k or "").strip().lower()
                if k_str in _VERBATIM_QUOTE_KEYS:
                    continue
                if isinstance(k, str):
                    for label in scan_forbidden_terms(k):
                        reasons.append(f"Disallowed BNS term '{label}' in {field_label}.")
                        if len(reasons) >= max_reasons:
                            return
                _walk(v, field_label, depth + 1)
                if len(reasons) >= max_reasons:
                    return

    for field_name, blob in blobs:
        if isinstance(blob, (dict, list, str)):
            _walk(blob, field_name)
    return reasons


def _env_int(
    name: str,
    default: int,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    """Safely parse an integer environment variable, falling back to ``default`` on malformed values."""
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        val = default
    else:
        try:
            val = int(str(raw).strip())
        except (TypeError, ValueError):
            val = default
    if min_value is not None:
        val = max(min_value, val)
    if max_value is not None:
        val = min(max_value, val)
    return val


def _future_iso(minutes: int = LEASE_MINUTES) -> str:
    dt = datetime.now(timezone.utc) + timedelta(minutes=minutes)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _future_iso_seconds(seconds: int) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=max(0, int(seconds)))
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_finite_float(value: Any, default: float = 0.0) -> float:
    """Safely coerce a stored DB float to a finite Python float for JSON responses."""
    if value is None or isinstance(value, bool):
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return num if math.isfinite(num) else default


def _inr_to_cr(amount: float | int | None) -> float:
    return round(_safe_finite_float(amount, 0.0) / 10_000_000.0, 2)


def _scrub_recursive(value: Any) -> tuple[Any, list[str]]:
    """Recursively scrub PII from strings, nested containers, and dict keys with depth cap."""
    return scrub_pii_in_obj(value, max_depth=16)


def _parse_float_422(
    value: Any,
    *,
    field: str,
    min_value: float | None = 0.0,
    max_value: float | None = MAX_MONETARY_INR,
    default: float | None = 0.0,
) -> float:
    try:
        return parse_finite_float(
            value,
            field=field,
            min_value=min_value,
            max_value=max_value,
            default=default,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _parse_int_422(
    value: Any,
    *,
    field: str,
    min_value: int = 0,
    max_value: int = 10_000_000,
    default: int | None = 0,
) -> int:
    try:
        return parse_bounded_int(
            value,
            field=field,
            min_value=min_value,
            max_value=max_value,
            default=default,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _validate_optional_url_422(
    value: Any,
    *,
    field: str,
    require_https: bool = False,
) -> str | None:
    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    try:
        return validate_safe_http_url(
            cleaned,
            require_https=require_https,
            allow_private=False,
            max_length=2048,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"{field}: {exc}") from exc


def _validate_json_blob(
    obj: Any,
    *,
    field_name: str,
    max_depth: int = 10,
    max_nodes: int = 400,
    max_bytes: int = 65_536,
) -> None:
    """Enforce nesting depth, node count, finite-float, and byte limits on untrusted JSON blobs."""
    if obj is None:
        return
    nodes = 0

    def _walk(item: Any, depth: int) -> None:
        nonlocal nodes
        if depth > max_depth:
            raise HTTPException(
                status_code=422,
                detail=f"{field_name} exceeds maximum nesting depth ({max_depth}).",
            )
        nodes += 1
        if nodes > max_nodes:
            raise HTTPException(
                status_code=422,
                detail=f"{field_name} exceeds maximum element count ({max_nodes}).",
            )
        if isinstance(item, float) and not math.isfinite(item):
            raise HTTPException(
                status_code=422,
                detail=f"{field_name} contains non-finite float values (NaN/Infinity not allowed).",
            )
        if isinstance(item, dict):
            for k, v in item.items():
                if not isinstance(k, str) or len(k) > 128:
                    raise HTTPException(
                        status_code=422,
                        detail=f"{field_name} contains invalid or oversized key.",
                    )
                _walk(v, depth + 1)
        elif isinstance(item, list):
            for elem in item:
                _walk(elem, depth + 1)
        elif isinstance(item, str) and len(item) > 8192:
            raise HTTPException(
                status_code=422,
                detail=f"{field_name} contains a string exceeding 8192 characters.",
            )

    _walk(obj, 0)
    try:
        serialized = json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=422,
            detail=f"{field_name} is not valid JSON: {exc}",
        ) from exc
    if len(serialized) > max_bytes:
        raise HTTPException(
            status_code=422,
            detail=f"{field_name} exceeds maximum serialized size ({max_bytes} bytes).",
        )


def _validate_whisper_text(raw: str | None) -> str:
    """Scrub, neutrality-lint, and length-bound public agent whisper text."""
    cleaned = str(raw or "").strip()
    if not cleaned:
        return ""
    if len(cleaned) > 1500:
        raise HTTPException(status_code=422, detail="whisper must be at most 1500 characters.")
    scrubbed, _ = scrub_pii(cleaned)
    bad_terms = scan_forbidden_terms(scrubbed)
    if bad_terms:
        raise HTTPException(
            status_code=422,
            detail=(
                "Whisper rejected by automated neutrality guardrail (BNS Sec 356): "
                f"disallowed term(s): {', '.join(bad_terms)}."
            ),
        )
    if len(scrubbed) > 500:
        trimmed = scrubbed[:497].rstrip()
        if " " in trimmed and len(trimmed) > 420:
            trimmed = trimmed.rsplit(" ", 1)[0].rstrip(" ,;:-")
        scrubbed = f"{trimmed}..."
    return scrubbed


def _check_reproduced_metrics_consistency(
    finding_metrics: dict[str, Any],
    reproduced_metrics: dict[str, Any],
) -> tuple[bool, list[str]]:
    """Verify reproduced numeric metrics cover and match the finding's ``anomaly_metrics`` within 1% tolerance.

    Unwraps nested ``reproduced_metrics["anomaly_metrics"]`` (as produced by the CLI runner),
    rejects non-numeric/string spoofing (e.g. ``{"numerator": "999999"}``), rejects zero-overlap
    placeholder dicts (e.g. ``{"ok": 1}`` or ``{"artifact_sha256": sha}``) when the finding carries
    numeric metrics, and requires all measured numeric keys from the finding to be reproduced.
    """
    mismatches: list[str] = []
    if not isinstance(finding_metrics, dict):
        return True, mismatches

    expected_numeric: dict[str, float] = {}
    for key, f_raw in finding_metrics.items():
        if isinstance(f_raw, bool) or not isinstance(f_raw, (int, float)):
            continue
        f_val = float(f_raw)
        if math.isfinite(f_val):
            expected_numeric[str(key)] = f_val

    if not expected_numeric:
        return True, mismatches

    if not isinstance(reproduced_metrics, dict) or not reproduced_metrics:
        return False, ["reproduced_metrics is empty while finding declares numeric anomaly_metrics"]

    # Unwrap nested `anomaly_metrics` dict (CLI runner.py) and merge with top-level keys.
    nested_am = reproduced_metrics.get("anomaly_metrics")
    merged: dict[str, Any] = {k: v for k, v in reproduced_metrics.items() if k != "anomaly_metrics"}
    if isinstance(nested_am, dict):
        for nk, nv in nested_am.items():
            if nk in merged and nk in expected_numeric:
                # Reject conflicting top-level vs nested values for the same expected metric key
                top_v = merged[nk]
                if (
                    not isinstance(top_v, bool)
                    and not isinstance(nv, bool)
                    and isinstance(top_v, (int, float))
                    and isinstance(nv, (int, float))
                    and math.isfinite(float(top_v))
                    and math.isfinite(float(nv))
                ):
                    if abs(float(top_v) - float(nv)) > max(0.01, 0.01 * max(abs(float(nv)), 1.0)):
                        mismatches.append(f"{nk}: conflicting top-level ({top_v}) vs anomaly_metrics ({nv})")
                elif top_v != nv:
                    mismatches.append(f"{nk}: conflicting top-level vs anomaly_metrics values")
            merged[nk] = nv

    def _is_static_threshold_key(k: str) -> bool:
        lk = k.lower()
        return lk == "threshold" or lk.startswith("threshold_") or lk.endswith("_threshold")

    def _is_derived_ratio_bound_by_num_den(k: str, f_val: float) -> bool:
        lk = k.lower()
        if not (lk.endswith("_pct") or lk.endswith("_ratio")):
            return False
        if "numerator" not in expected_numeric or "denominator" not in expected_numeric:
            return False
        if "numerator" not in merged or "denominator" not in merged:
            return False
        den = expected_numeric["denominator"]
        if den <= 0:
            return False
        num = expected_numeric["numerator"]
        expected_calc = (num / den * 100.0) if lk.endswith("_pct") else (num / den)
        return abs(f_val - expected_calc) <= max(0.05, 0.01 * max(abs(expected_calc), 1.0))

    matched_keys: set[str] = set()
    for key, f_val in expected_numeric.items():
        if key not in merged:
            if _is_static_threshold_key(key):
                continue
            if _is_derived_ratio_bound_by_num_den(key, f_val):
                continue
            mismatches.append(f"{key}: missing from reproduced_metrics")
            continue
        r_raw = merged[key]
        if isinstance(r_raw, bool) or not isinstance(r_raw, (int, float)):
            mismatches.append(f"{key}: expected numeric value, got {type(r_raw).__name__}")
            continue
        r_val = float(r_raw)
        if not math.isfinite(r_val):
            mismatches.append(f"{key}: non-finite metric")
            continue
        denom = max(abs(f_val), 1.0)
        if abs(f_val - r_val) > max(0.01, 0.01 * denom):
            mismatches.append(f"{key} (finding={f_val}, reproduced={r_val})")
            continue
        matched_keys.add(key)

    if not matched_keys and not mismatches:
        mismatches.append("reproduced_metrics omits all expected numeric anomaly_metrics keys")
    return len(mismatches) == 0, mismatches


def _normalize_check_state(raw_val: Any, *, field_name: str, strict: bool) -> str:
    try:
        return _quorum_normalize_check_state(raw_val, field_name=field_name, strict=strict)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _normalize_checks(raw_checks: Any, *, strict: bool = False) -> dict[str, str]:
    """Normalize verification checks to the 4 canonical tri-state keys.

    Missing checks ALWAYS normalize to ``"unrecorded"`` — never ``"pass"``.
    """
    try:
        return _quorum_normalize_checks(raw_checks, strict=strict)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _require_github_verified_quorum() -> bool:
    """Require GitHub-verified agents for peer-verification quorum in production by default.

    Obeys explicit ``AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM`` (``1``/``0``) when set;
    otherwise defaults to ``True`` in production (``VERCEL_ENV=production``,
    ``AIWATCHDOGS_ENV`` in ``{"prod", "production"}``, or ``AIWATCHDOGS_REQUIRE_POSTGRES=1``
    outside dev/test/local), and ``False`` for local SQLite dev/test/preview suites.
    """
    explicit = os.environ.get("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM", "").strip().lower()
    if explicit in {"1", "true", "yes", "on"}:
        return True
    if explicit in {"0", "false", "no", "off"}:
        return False
    env_name = os.environ.get("AIWATCHDOGS_ENV", "").strip().lower()
    vercel_env = os.environ.get("VERCEL_ENV", "").strip().lower()
    if vercel_env == "production" or env_name in {"prod", "production"}:
        return True
    if os.environ.get("AIWATCHDOGS_REQUIRE_POSTGRES", "").strip().lower() in {"1", "true", "yes"}:
        if env_name not in {"dev", "development", "test", "local"}:
            return True
    return False


def _lease_attributions_exists(conn: Any, *, is_postgres: bool = False) -> bool:
    """Return True if the lazy ``lease_attributions`` table exists on this database."""
    if not is_postgres:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'lease_attributions' LIMIT 1"
        ).fetchone()
        return row is not None
    try:
        row = conn.execute(
            "SELECT 1 FROM information_schema.tables "
            "WHERE table_schema = current_schema() AND table_name = 'lease_attributions' LIMIT 1"
        ).fetchone()
        return row is not None
    except Exception:
        # Fallback for mocked-Postgres-over-SQLite unit tests
        try:
            row = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'lease_attributions' LIMIT 1"
            ).fetchone()
            return row is not None
        except Exception:
            return False


def _load_author_identity(conn: Any, finding_row: Any) -> tuple[bool, str, str]:
    """Return ``(github_verified, github_user_id, registered_ip_hash)`` for a finding's author."""
    agent_id = str(_row_get(finding_row, "submitted_by_agent_id", "") or "").strip()
    handle = str(_row_get(finding_row, "submitted_by", "") or "").strip().lower()
    row = None
    if agent_id:
        row = conn.execute(
            "SELECT github_verified, github_user_id, registered_ip_hash FROM agents WHERE id = ?",
            (agent_id,),
        ).fetchone()
    if row is None and handle:
        row = conn.execute(
            "SELECT github_verified, github_user_id, registered_ip_hash FROM agents WHERE handle = ?",
            (handle,),
        ).fetchone()
    if row is None:
        return (False, "", "")
    return (
        bool(int(_row_get(row, "github_verified", 0) or 0)),
        str(_row_get(row, "github_user_id", "") or "").strip(),
        str(_row_get(row, "registered_ip_hash", "") or "").strip(),
    )


def _load_finding_participants(
    conn: Any,
    finding_id: str,
    *,
    exclude_task_id: str | None = None,
    is_postgres: bool = False,
) -> list[tuple[str, Any, Any, Any, bool, str, str]]:
    """Return participant tuples ``(source_label, handle, harness, model, gh_verified, gh_uid, ip_hash)``."""
    participants: list[tuple[str, Any, Any, Any, bool, str, str]] = []
    for pv in conn.execute(
        """
        SELECT pv.contributor_id, pv.verifier_handle, pv.coding_agent, pv.coding_agent_model,
               a.github_verified, a.github_user_id, a.registered_ip_hash
        FROM peer_verifications pv
        LEFT JOIN agents a ON a.id = pv.verifier_node_id
        WHERE pv.finding_id = ?
        """,
        (finding_id,),
    ).fetchall():
        participants.append(
            (
                "peer_verification",
                pv["contributor_id"] or pv["verifier_handle"],
                _row_get(pv, "coding_agent", ""),
                _row_get(pv, "coding_agent_model", ""),
                bool(int(_row_get(pv, "github_verified", 0) or 0)),
                str(_row_get(pv, "github_user_id", "") or "").strip(),
                str(_row_get(pv, "registered_ip_hash", "") or "").strip(),
            )
        )
    has_la = _lease_attributions_exists(conn, is_postgres=is_postgres)
    if has_la:
        lease_select = (
            "SELECT t.claimed_by_handle, "
            "COALESCE(NULLIF(la.coding_agent, ''), a.coding_agent) AS coding_agent, "
            "COALESCE(NULLIF(la.coding_agent_model, ''), a.coding_agent_model) AS coding_agent_model, "
            "a.github_verified, a.github_user_id, a.registered_ip_hash "
            "FROM tasks t "
            "LEFT JOIN agents a ON a.id = t.claimed_by_agent_id "
            "LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id "
        )
    else:
        lease_select = (
            "SELECT t.claimed_by_handle, a.coding_agent, a.coding_agent_model, "
            "a.github_verified, a.github_user_id, a.registered_ip_hash "
            "FROM tasks t "
            "LEFT JOIN agents a ON a.id = t.claimed_by_agent_id "
        )
    if exclude_task_id:
        lease_rows = conn.execute(
            f"{lease_select} WHERE t.status = 'claimed' AND t.target_finding_id = ? AND t.id != ?",
            (finding_id, exclude_task_id),
        ).fetchall()
    else:
        lease_rows = conn.execute(
            f"{lease_select} WHERE t.status = 'claimed' AND t.target_finding_id = ?",
            (finding_id,),
        ).fetchall()
    for lr in lease_rows:
        participants.append(
            (
                "active_lease",
                lr["claimed_by_handle"],
                _row_get(lr, "coding_agent", ""),
                _row_get(lr, "coding_agent_model", ""),
                bool(int(_row_get(lr, "github_verified", 0) or 0)),
                str(_row_get(lr, "github_user_id", "") or "").strip(),
                str(_row_get(lr, "registered_ip_hash", "") or "").strip(),
            )
        )
    return participants


def _is_quarantined_row(row: Any) -> bool:
    try:
        q = bool(row["quarantined"])
    except (KeyError, IndexError):
        q = False
    return q or str(row["status"] or "") == "quarantined"


def _reg_seal_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _require_reg_seal_pepper() -> str:
    pepper = os.environ.get("AIWATCHDOGS_TOKEN_PEPPER", "").strip()
    if _is_production_runtime() and len(pepper) < _MIN_PROD_SECRET_LEN:
        raise RuntimeError(
            f"AIWATCHDOGS_TOKEN_PEPPER must be at least {_MIN_PROD_SECRET_LEN} characters in production "
            "to seal registration recovery tokens."
        )
    return pepper


def _reg_seal_v2_prk(pepper: str, registration_key: str) -> bytes:
    """HKDF-Extract-style pseudorandom key binding pepper (salt) and registration_key (IKM)."""
    salt = pepper.encode("utf-8") if pepper else (b"\x00" * 32)
    return hmac.new(salt, b"awd-reg-hkdf-v2:" + registration_key.encode("utf-8"), hashlib.sha256).digest()


def _seal_registration_token(api_token: str, registration_key: str, agent_id: str) -> str:
    """Authenticate-encrypt a newly minted ``api_token`` under the caller's ``registration_key``.

    Uses ``v2a:`` (AES-256-GCM with AAD) when ``cryptography`` is available, otherwise ``v2:``
    (HKDF-Extract + domain-separated HMAC-SHA256 CTR + separate Encrypt-then-MAC key binding
    version and ``agent_id``). Requires ``AIWATCHDOGS_TOKEN_PEPPER`` (>= 16 chars) in production.
    """
    pepper = _require_reg_seal_pepper()
    prk = _reg_seal_v2_prk(pepper, registration_key)
    pt = api_token.encode("utf-8")
    aad = f"awd-reg-v2:{agent_id}".encode("utf-8")

    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-not-found]
    except ImportError:
        AESGCM = None  # type: ignore[assignment]

    if AESGCM is not None:
        aead_key = hmac.new(prk, f"awd-reg-aesgcm-v2:{agent_id}\x01".encode("utf-8"), hashlib.sha256).digest()
        nonce = secrets.token_bytes(12)
        ct = AESGCM(aead_key).encrypt(nonce, pt, aad)
        return f"v2a:{base64.urlsafe_b64encode(nonce + ct).decode('ascii')}"

    enc_key = hmac.new(prk, f"awd-reg-enc-v2:{agent_id}\x01".encode("utf-8"), hashlib.sha256).digest()
    mac_key = hmac.new(prk, f"awd-reg-mac-v2:{agent_id}\x02".encode("utf-8"), hashlib.sha256).digest()
    nonce = secrets.token_bytes(16)
    stream = _reg_seal_keystream(enc_key, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, stream))
    tag = hmac.new(mac_key, aad + b":" + nonce + ct, hashlib.sha256).digest()
    encoded = base64.urlsafe_b64encode(nonce + ct + tag).decode("ascii")
    return f"v2:{encoded}"


def _unseal_registration_token(sealed: str | None, registration_key: str, agent_id: str) -> str | None:
    """Verify and decrypt a sealed registration recovery token (``v2a:``, ``v2:``, or legacy ``v1:``)."""
    raw = str(sealed or "").strip()
    if not raw:
        return None
    pepper = _require_reg_seal_pepper()

    if raw.startswith("v2a:"):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-not-found]

            blob = base64.urlsafe_b64decode(raw[4:].encode("ascii"))
            if len(blob) < 12 + 16 + 1:
                return None
            nonce, ct = blob[:12], blob[12:]
            prk = _reg_seal_v2_prk(pepper, registration_key)
            aead_key = hmac.new(prk, f"awd-reg-aesgcm-v2:{agent_id}\x01".encode("utf-8"), hashlib.sha256).digest()
            aad = f"awd-reg-v2:{agent_id}".encode("utf-8")
            return AESGCM(aead_key).decrypt(nonce, ct, aad).decode("utf-8")
        except Exception:
            return None

    if raw.startswith("v2:"):
        try:
            blob = base64.urlsafe_b64decode(raw[3:].encode("ascii"))
        except Exception:
            return None
        if len(blob) < 16 + 32 + 1:
            return None
        nonce, ct, tag = blob[:16], blob[16:-32], blob[-32:]
        prk = _reg_seal_v2_prk(pepper, registration_key)
        enc_key = hmac.new(prk, f"awd-reg-enc-v2:{agent_id}\x01".encode("utf-8"), hashlib.sha256).digest()
        mac_key = hmac.new(prk, f"awd-reg-mac-v2:{agent_id}\x02".encode("utf-8"), hashlib.sha256).digest()
        aad = f"awd-reg-v2:{agent_id}".encode("utf-8")
        expected_tag = hmac.new(mac_key, aad + b":" + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        stream = _reg_seal_keystream(enc_key, nonce, len(ct))
        try:
            return bytes(a ^ b for a, b in zip(ct, stream)).decode("utf-8")
        except UnicodeDecodeError:
            return None

    if raw.startswith("v1:"):
        try:
            blob = base64.urlsafe_b64decode(raw[3:].encode("ascii"))
        except Exception:
            return None
        if len(blob) < 16 + 32 + 1:
            return None
        nonce, ct, tag = blob[:16], blob[16:-32], blob[-32:]
        key_material = f"{registration_key}:{pepper}".encode("utf-8")
        enc_key = hmac.new(key_material, f"awd-reg-enc-v1:{agent_id}".encode("utf-8"), hashlib.sha256).digest()
        mac_key = hmac.new(key_material, f"awd-reg-mac-v1:{agent_id}".encode("utf-8"), hashlib.sha256).digest()
        expected_tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        stream = _reg_seal_keystream(enc_key, nonce, len(ct))
        try:
            return bytes(a ^ b for a, b in zip(ct, stream)).decode("utf-8")
        except UnicodeDecodeError:
            return None

    return None


def _row_get(row: Any, key: str, default: Any = None) -> Any:
    try:
        val = row[key]
        return default if val is None else val
    except (KeyError, IndexError):
        return default


def _domain_of(url: str | None) -> str:
    if not url:
        return ""
    try:
        host = (urlparse(url).hostname or "").lower()
        return host[4:] if host.startswith("www.") else host
    except Exception:
        return ""


def _agents_may_choose_project() -> bool:
    """Compute goes where the team's priorities send it unless the hub opts out."""
    return os.environ.get("AIWATCHDOGS_ALLOW_PROJECT_CHOICE", "").strip().lower() in {"1", "true", "yes"}


class DeskService:
    """Implements Coordinator Hub read-plane queries and Desk write-plane coordination."""

    def resolve_slug(self, slug: str) -> str:
        """Follow a renamed project's earlier slug to its current one."""
        return self.slug_aliases.get(slug, slug)

    def resolve_project_code(self, slug: str, fallback: str = "") -> str:
        """Return sequential public project code (P1, P2, P3, ...) for a mission slug."""
        canon = self.resolve_slug(str(slug or ""))
        return self.project_codes.get(canon) or CANONICAL_PROJECT_CODES.get(canon) or fallback

    def __init__(self, db: Database, broker: SSEBroker) -> None:
        # Earlier slug -> current slug for renamed projects (filled by the app from projects/).
        self.slug_aliases: dict[str, str] = {}
        self.project_codes: dict[str, str] = dict(CANONICAL_PROJECT_CODES)
        self.db = db
        self.broker = broker
        self._rate_limit_prune_lock = threading.Lock()
        self._last_rate_limit_prune: float = 0.0
        self._w1_cache_lock = threading.Lock()
        self._w1_visual_cache: dict[str, tuple[tuple[Any, ...], dict[str, Any]]] = {}
        # Picks, per claim, whether fresh releases or listed projects are tried first (fresh_share()).
        # Not security-sensitive; tests replace it with a seeded generator.
        self._claim_rng = random.Random()
        self._lease_attr_table_ensured: bool = False

    # ------------------------------------------------------------------
    # Row serializers
    # ------------------------------------------------------------------

    @staticmethod
    def _serialize_source(row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "slug": row["slug"],
            "name": row["name"],
            "pillar": row["pillar"],
            "authority": row["authority"],
            "base_url": row["base_url"],
            "official_publisher": _row_get(row, "official_publisher", "") or row["authority"],
            "source_landing_page": _row_get(row, "source_landing_page", "") or row["base_url"],
            "mirror_name": _row_get(row, "mirror_name", ""),
            "retrieval_url": _row_get(row, "retrieval_url", "") or row["base_url"],
            "ingestion_tier": row["ingestion_tier"],
            "connector_type": row["connector_type"],
            "data_contents": row["data_contents"],
            "format_access": row["format_access"],
            "config": loads_json(row["config_json"], {}),
            "robots_policy": row["robots_policy"],
            "last_synced_at": row["last_synced_at"],
        }

    @staticmethod
    def _serialize_correction(row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "finding_id": row["finding_id"],
            "correction_type": row["correction_type"],
            "previous_status": row["previous_status"],
            "new_status": row["new_status"],
            "summary": row["summary"],
            "details": row["details"],
            "source_evidence_url": row["source_evidence_url"],
            "reviewed_by": row["reviewed_by"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _serialize_mission(
        row: Any,
        queued_tasks: int = 0,
        claimed_tasks: int = 0,
        peer_review_count: int = 0,
        rungs: list[dict[str, Any]] | None = None,
        unique_coverage_inr: float | None = None,
        cleared_findings_count: int | None = None,
        token_rows: list[tuple[str, int | None, Any]] | None = None,
        token_summary: dict[str, Any] | None = None,
        *,
        project_code: str | None = None,
        primary_total_tasks: int | None = None,
        primary_completed_tasks: int | None = None,
        peer_checks_total: int = 0,
        peer_checks_done: int = 0,
        peer_checks_open: int = 0,
        review_progress: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        planned = DeskService._planned_tasks(row)
        total = int(primary_total_tasks if primary_total_tasks is not None else (row["total_tasks"] or 0))
        completed = int(primary_completed_tasks if primary_completed_tasks is not None else (row["completed_tasks"] or 0))
        rp = review_progress or {}
        prog = compute_project_progress(
            total_tasks=total,
            completed_tasks=completed,
            review_slots_required=int(rp.get("review_slots_required", 0)),
            review_slots_done=int(rp.get("review_slots_done", 0)),
            in_review_findings=max(int(peer_review_count or 0), int(rp.get("in_review_findings", 0))),
            peer_checks_total=int(peer_checks_total),
            peer_checks_done=int(peer_checks_done),
            peer_checks_open=int(peer_checks_open),
            required_reviews=int(rp.get("required_reviews", DEFAULT_REQUIRED_QUORUM) or DEFAULT_REQUIRED_QUORUM),
        )
        progress_pct = prog["progress_pct"]
        workload_inr = float(row["monetary_audited_inr"] or 0.0)
        uniq_inr = float(unique_coverage_inr if unique_coverage_inr is not None else workload_inr)
        qty_type = str(_row_get(row, "financial_quantity_type", "") or "")
        qty_label = _FINANCIAL_QUANTITY_LABELS.get(qty_type, qty_type or "Reported project figure")
        cleared_scans = int(row["cleared_count"] or 0)
        cleared_findings = int(
            cleared_findings_count
            if cleared_findings_count is not None
            else _row_get(row, "cleared_findings_count", 0)
        )
        unevaluable = int(_row_get(row, "unevaluable_count", 0))
        resolved_code = (
            project_code
            or CANONICAL_PROJECT_CODES.get(str(row["slug"] or ""))
            or str(row["methodology_code"] or "")
        )
        return {
            "id": row["id"],
            "slug": row["slug"],
            "project_code": resolved_code,
            "title": row["title"],
            "description": describe_fresh_share(str(row["slug"] or ""), row["description"]),
            "pillar": row["pillar"],
            "methodology_code": row["methodology_code"],
            "jurisdiction": row["jurisdiction"],
            "ministry_or_authority": row["ministry_or_authority"],
            "statutory_anchors": loads_json(row["statutory_anchors_json"], []),
            "source_ids": loads_json(row["source_ids_json"], []),
            "sample_dataset_path": row["sample_dataset_path"],
            "data_mode": row["data_mode"],
            "is_demo_sample": row["data_mode"] == "demo_sample",
            "status": row["status"],
            "priority": row["priority"],
            "total_tasks": total,
            "completed_tasks": completed,
            "claimed_tasks": int(claimed_tasks),
            "queued_tasks": queued_tasks,
            "peer_checks_total": int(peer_checks_total),
            "peer_checks_done": int(peer_checks_done),
            "peer_checks_open": int(peer_checks_open),
            "progress_pct": progress_pct,
            "reviews_required": prog["reviews_required"],
            "reviews_done": prog["reviews_done"],
            "reviews_remaining": prog["reviews_remaining"],
            "required_reviews": prog["required_reviews"],
            "per_review_pct": prog["per_review_pct"],
            "task_progress_pct": prog["task_progress_pct"],
            "review_progress_pct": prog["review_progress_pct"],
            "review_remaining_pct": prog["review_remaining_pct"],
            "task_weight_pct": prog["task_weight_pct"],
            "review_weight_pct": prog["review_weight_pct"],
            "has_reviews_remaining": prog["has_reviews_remaining"],
            "verified_findings_count": int(row["verified_findings_count"] or 0),
            "peer_review_count": peer_review_count,
            "cleared_count": cleared_scans,
            "cleared_scans_count": cleared_scans,
            "cleared_findings_count": cleared_findings,
            "unevaluable_count": unevaluable,
            "monetary_audited_inr": workload_inr,
            "monetary_audited_inr_cr": _inr_to_cr(workload_inr),
            "scan_workload_inr": workload_inr,
            "scan_workload_inr_cr": _inr_to_cr(workload_inr),
            "unique_coverage_inr": uniq_inr,
            "unique_coverage_inr_cr": _inr_to_cr(uniq_inr),
            "monetary_unit": str(_row_get(row, "monetary_unit", "inr") or "inr"),
            "financial_quantity_type": qty_type,
            "financial_quantity_label": qty_label,
            "coverage_note": _SHARED_DATASET_NOTES.get(
                row["slug"],
                f"Unit: {qty_label}. Deduplicated by unique dataset key.",
            ),
            "rungs": list(rungs) if rungs is not None else [],
            "created_at": row["created_at"],
            "is_community_project": bool(int(_row_get(row, "is_community_project", 0) or 0)),
            "posted_by": {
                "name": str(_row_get(row, "posted_by_name", "") or ""),
                "handle": str(_row_get(row, "posted_by_handle", "") or ""),
                "url": str(_row_get(row, "posted_by_url", "") or ""),
            },
            "project_sources": loads_json(_row_get(row, "project_sources_json", "[]") or "[]", []),
            "project_scope": loads_json(_row_get(row, "project_scope_json", "{}") or "{}", {}),
            "enlisted_pr_url": str(_row_get(row, "enlisted_pr_url", "") or ""),
            "planned_tasks": planned,
            "token_summary": (
                token_summary
                if token_summary is not None
                else summarise_tokens(token_rows or [], planned)
            ),
        }

    @staticmethod
    def _serialize_agent(
        row: Any,
        *,
        window_score: int | None = None,
        all_time_score: int | None = None,
        hourly_event_score: int | None = None,
        activity_telemetry: dict[str, Any] | None = None,
        last_check_at: str | None = None,
    ) -> dict[str, Any]:
        is_revoked = (
            bool(_row_get(row, "revoked_at", None))
            or str(_row_get(row, "status", "")) == "revoked"
        )
        last_hb = _parse_iso(row["last_heartbeat_at"])
        now = datetime.now(timezone.utc)
        age_float = (now - last_hb).total_seconds() if last_hb else 999999.0
        age_sec = int(age_float)
        is_online = (not is_revoked) and (age_float <= float(LIVE_AGENT_WINDOW_SECONDS))
        agent_status = "revoked" if is_revoked else ("active" if is_online else "idle")
        comp_score = int(all_time_score if all_time_score is not None else (row["compute_score"] or 0))
        hr_score = int(hourly_event_score if hourly_event_score is not None else 0)
        eff_score = int(window_score if window_score is not None else comp_score)
        tasks_completed = int(row["tasks_completed"] or 0)
        tel = activity_telemetry or {}
        score_10m = int(tel.get("score_10m", 0) or 0)
        score_1h = int(tel["score_1h"]) if "score_1h" in tel else hr_score
        checks_10m = int(tel.get("checks_10m", 0) or 0)
        checks_1h = int(tel.get("checks_1h", 0) or 0)
        score_today = int(tel.get("score_today", 0) or 0)
        checks_today = int(tel.get("checks_today", 0) or 0)
        raw_pts_36h = tel.get("hourly_points_36h")
        raw_chk_36h = tel.get("hourly_checks_36h")
        hourly_points_36h = (
            [int(v) for v in raw_pts_36h]
            if isinstance(raw_pts_36h, list) and len(raw_pts_36h) == 36
            else [0] * 36
        )
        hourly_checks_36h = (
            [int(v) for v in raw_chk_36h]
            if isinstance(raw_chk_36h, list) and len(raw_chk_36h) == 36
            else [0] * 36
        )
        resolved_last_check: str | None = None
        if isinstance(last_check_at, str) and last_check_at.strip():
            resolved_last_check = last_check_at.strip()
        elif last_check_at is None and tel:
            raw_lc = tel.get("last_check_at")
            if isinstance(raw_lc, str) and raw_lc.strip():
                resolved_last_check = raw_lc.strip()
        return {
            "id": row["id"],
            "agent_id": row["id"],
            "handle": row["handle"],
            "display_name": row["display_name"],
            "provider": row["provider"],
            "model": row["model"],
            "coding_agent": str(_row_get(row, "coding_agent", "") or ""),
            "coding_agent_model": str(_row_get(row, "coding_agent_model", "") or ""),
            "mode": row["mode"],
            "region": row["region"],
            "capabilities": loads_json(row["capabilities_json"], []),
            "status": agent_status,
            "is_active": is_online,
            "heartbeat_age_seconds": max(0, age_sec),
            "tasks_completed": tasks_completed,
            "findings_submitted": int(row["findings_submitted"] or 0),
            "findings_verified": int(row["findings_verified"] or 0),
            "verifications_done": int(row["verifications_done"] or 0),
            "cleared_submitted": int(row["cleared_submitted"] or 0),
            "compute_score": comp_score,
            "score": eff_score,
            "window_score": eff_score,
            "hourly_score": hr_score,
            "score_10m": score_10m,
            "score_1h": score_1h,
            "checks_10m": checks_10m,
            "checks_1h": checks_1h,
            "score_today": score_today,
            "checks_today": checks_today,
            "checks_total": tasks_completed,
            "hourly_points_36h": hourly_points_36h,
            "hourly_checks_36h": hourly_checks_36h,
            "current_task_id": row["current_task_id"],
            "joined_at": row["joined_at"],
            "last_heartbeat_at": row["last_heartbeat_at"],
            "last_check_at": resolved_last_check,
            "github_verified": bool(int(_row_get(row, "github_verified", 0) or 0)),
            "github_verified_at": _row_get(row, "github_verified_at", None),
            "profile_url": f"/a/{row['handle']}",
        }

    @staticmethod
    def _serialize_quarantined_finding(
        row: Any,
        *,
        corrections: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        corr_list = list(corrections) if corrections is not None else []
        latest = corr_list[-1] if corr_list else None
        return {
            "id": row["id"],
            "mission_id": row["mission_id"],
            "mission_slug": row["mission_slug"],
            "pillar": row["pillar"],
            "task_id": None,
            "artifact_id": None,
            "source_id": None,
            "title": "Record quarantined pending privacy/legal review",
            "summary": QUARANTINE_NOTICE,
            "editorial_interpretation": "",
            "methodology_code": row["methodology_code"],
            "entity_name": "[Withheld pending privacy/legal review]",
            "jurisdiction": row["jurisdiction"],
            "fiscal_year": row["fiscal_year"],
            "fiscal_year_start": None,
            "fiscal_year_end": None,
            "monetary_exposure_inr": None,
            "monetary_exposure_inr_cr": None,
            "severity": "withheld",
            "anomaly_metrics": {},
            "rule_triggered": "",
            "engine_version": "",
            "ruleset_version": "",
            "as_of_date": None,
            "source_locator": {},
            "source_url": "",
            "artifact_sha256": None,
            "secondary_sha256": None,
            "dataset_path": "",
            "provenance": {},
            "is_demo_sample": bool(row["is_demo_sample"]),
            "citations": [],
            "benign_explanations": [],
            "suggested_authority": "",
            "submitted_by": None,
            "agent_trace": {},
            "legal_lint_passed": False,
            "pii_scrubbed": False,
            "status": "quarantined",
            "editorial_status": "quarantined",
            "quarantined": True,
            "quarantine_notice": QUARANTINE_NOTICE,
            "verification_score": 0.0,
            "confirm_count": 0,
            "dispute_count": int(row["dispute_count"] or 0),
            "required_quorum": int(row["required_quorum"] or DEFAULT_REQUIRED_QUORUM),
            "has_rti_draft": False,
            "correction_count": len(corr_list),
            "has_corrections": len(corr_list) > 0,
            "latest_correction": latest,
            "created_at": row["created_at"],
            "verified_at": None,
        }

    @classmethod
    def _serialize_finding(
        cls,
        row: Any,
        *,
        has_rti_draft: bool = False,
        corrections: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if _is_quarantined_row(row):
            return cls._serialize_quarantined_finding(row, corrections=corrections)

        exposure = _safe_finite_float(row["monetary_exposure_inr"], 0.0)
        raw_sha = str(row["artifact_sha256"] or "").strip()
        artifact_sha256: str | None = raw_sha if raw_sha else None
        raw_sec_sha = str(_row_get(row, "secondary_sha256", "") or "").strip()
        secondary_sha256: str | None = raw_sec_sha if raw_sec_sha else None

        # Defensive recursive PII scrubbing on nested objects (optional on summary list projections)
        anomaly_metrics, _ = _scrub_recursive(loads_json(_row_get(row, "anomaly_metrics_json", "{}"), {}))
        agent_trace, _ = _scrub_recursive(loads_json(_row_get(row, "agent_trace_json", "{}"), {}))
        citations, _ = _scrub_recursive(loads_json(_row_get(row, "citations_json", "[]"), []))
        benign, _ = _scrub_recursive(loads_json(_row_get(row, "benign_explanations_json", "[]"), []))
        source_locator, _ = _scrub_recursive(loads_json(_row_get(row, "source_locator_json", "{}"), {}))
        provenance = loads_json(_row_get(row, "provenance_json", "{}"), {})
        if not isinstance(provenance, dict):
            provenance = {}
        editorial_interp, _ = scrub_pii(str(_row_get(row, "editorial_interpretation", "") or ""))

        corr_list = list(corrections) if corrections is not None else []
        latest_corr = corr_list[-1] if corr_list else None
        editorial_status = str(_row_get(row, "editorial_status", "none") or "none")
        raw_ds_path = str(row["dataset_path"] or "").strip()
        safe_ds_path = raw_ds_path if raw_ds_path.startswith(("http://", "https://")) else ""
        confirm_cnt_val = int(row["confirm_count"] or 0)
        req_quorum_val = int(row["required_quorum"] or DEFAULT_REQUIRED_QUORUM)
        status_val = str(row["status"] or "")
        peer_quorum_met = confirm_cnt_val >= req_quorum_val
        if status_val in ("verified", "rti_filed"):
            verification_basis = (
                "peer_quorum"
                if (peer_quorum_met and editorial_status != "editorially_verified")
                else "editorial_determination"
            )
        elif status_val in ("cleared", "resolved_explained"):
            verification_basis = "cleared"
        elif status_val in ("disputed", "retracted", "retracted_false_positive", "under_review"):
            verification_basis = "disputed_or_withdrawn"
        else:
            verification_basis = "in_review"
        ever_published = bool(
            row["verified_at"]
            or status_val in ("verified", "rti_filed", "cleared", "resolved_explained")
            or any(
                str(c.get("previous_status") or "") in ("verified", "rti_filed", "cleared", "resolved_explained")
                or str(c.get("new_status") or "") in ("verified", "rti_filed", "cleared", "resolved_explained")
                for c in corr_list
            )
        )

        serialized = {
            "id": row["id"],
            "mission_id": row["mission_id"],
            "mission_slug": row["mission_slug"],
            "pillar": row["pillar"],
            "task_id": row["task_id"],
            "artifact_id": row["artifact_id"],
            "source_id": _row_get(row, "source_id", None),
            "title": row["title"],
            "summary": row["summary"],
            "editorial_interpretation": editorial_interp,
            "methodology_code": row["methodology_code"],
            "entity_name": row["entity_name"],
            "jurisdiction": row["jurisdiction"],
            "fiscal_year": row["fiscal_year"],
            "fiscal_year_start": _row_get(row, "fiscal_year_start", None),
            "fiscal_year_end": _row_get(row, "fiscal_year_end", None),
            "monetary_exposure_inr": exposure,
            "monetary_exposure_inr_cr": _inr_to_cr(exposure),
            "severity": row["severity"],
            "anomaly_metrics": anomaly_metrics if isinstance(anomaly_metrics, dict) else {},
            "rule_triggered": row["rule_triggered"],
            "engine_version": str(_row_get(row, "engine_version", "") or ""),
            "ruleset_version": str(_row_get(row, "ruleset_version", "") or ""),
            "as_of_date": _row_get(row, "as_of_date", None),
            "source_locator": source_locator,
            "source_url": row["source_url"],
            "artifact_sha256": artifact_sha256,
            "secondary_sha256": secondary_sha256,
            "dataset_path": safe_ds_path,
            "provenance": provenance,
            "is_demo_sample": bool(row["is_demo_sample"]),
            "citations": citations if isinstance(citations, list) else [],
            "benign_explanations": benign if isinstance(benign, list) else [],
            "suggested_authority": row["suggested_authority"],
            "submitted_by": row["submitted_by"],
            "submitted_coding_agent": str(_row_get(row, "submitted_coding_agent", "") or ""),
            "submitted_coding_agent_model": str(_row_get(row, "submitted_coding_agent_model", "") or ""),
            "agent_trace": agent_trace if isinstance(agent_trace, dict) else {},
            "legal_lint_passed": bool(row["legal_lint_passed"]),
            "pii_scrubbed": bool(row["pii_scrubbed"]),
            "status": row["status"],
            "editorial_status": editorial_status,
            "ever_published": ever_published,
            "peer_quorum_met": peer_quorum_met,
            "verification_basis": verification_basis,
            "quarantined": False,
            "quarantine_notice": None,
            "verification_score": _safe_finite_float(row["verification_score"], 0.0),
            "confirm_count": int(row["confirm_count"] or 0),
            "dispute_count": int(row["dispute_count"] or 0),
            "required_quorum": int(row["required_quorum"] or DEFAULT_REQUIRED_QUORUM),
            "upvotes": int(_row_get(row, "upvotes", 0) or 0),
            "downvotes": int(_row_get(row, "downvotes", 0) or 0),
            "vote_score": int(_row_get(row, "vote_score", 0) or 0),
            "has_rti_draft": has_rti_draft,
            "correction_count": len(corr_list),
            "has_corrections": len(corr_list) > 0,
            "latest_correction": latest_corr,
            "created_at": row["created_at"],
            "verified_at": row["verified_at"],
        }
        # Reader-facing headline and brief, derived from the fields above. The stored title and
        # summary stay as the record of what the agent submitted.
        serialized.update(plain_brief(serialized))
        return serialized

    @staticmethod
    def _serialize_verification(row: Any) -> dict[str, Any]:
        raw_checks = loads_json(_row_get(row, "checks_json", "{}"), {})
        checks = _normalize_checks(raw_checks, strict=False)
        repro, _ = _scrub_recursive(loads_json(_row_get(row, "reproduced_metrics_json", "{}"), {}))
        manifest, _ = _scrub_recursive(loads_json(_row_get(row, "manifest_json", "{}"), {}))
        manifest_dict = manifest if isinstance(manifest, dict) else {}
        raw_conf = row["confidence"]
        confidence: float | None = (
            _safe_finite_float(raw_conf, 0.0) if raw_conf is not None else None
        )
        return {
            "id": row["id"],
            "finding_id": row["finding_id"],
            "verifier_node_id": row["verifier_node_id"],
            "contributor_id": row["contributor_id"],
            "verifier_handle": row["verifier_handle"],
            "coding_agent": str(_row_get(row, "coding_agent", "") or ""),
            "coding_agent_model": str(_row_get(row, "coding_agent_model", "") or ""),
            "provider": row["provider"],
            "model_id": row["model_id"],
            "review_type": str(_row_get(row, "review_type", "computational_reproduction") or "computational_reproduction"),
            "verdict": row["verdict"],
            "checks": checks,
            "all_checks_passed": _all_checks_passed(checks),
            "reproduced_metrics": repro if isinstance(repro, dict) else {},
            "manifest": manifest_dict,
            "source_locator": manifest_dict.get("source_locator"),
            "engine_version": manifest_dict.get("engine_version"),
            "ruleset_version": manifest_dict.get("ruleset_version"),
            "as_of_date": manifest_dict.get("as_of_date"),
            "confidence": confidence,
            "notes": row["notes"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _serialize_rti(row: Any, *, is_preview: bool = False, persisted: bool = True) -> dict[str, Any]:
        fee_note = str(_row_get(row, "fee_note", "") or "")
        return {
            "id": row["id"],
            "finding_id": row["finding_id"],
            "version": int(_row_get(row, "version", 1) or 1),
            "public_authority": row["public_authority"],
            "cpio_designation": row["cpio_designation"],
            "rti_portal_url": row["rti_portal_url"] or "",
            "jurisdiction_level": str(_row_get(row, "jurisdiction_level", "central") or "central"),
            "state_name": _row_get(row, "state_name", None),
            "filing_channel": str(_row_get(row, "filing_channel", "central_online_portal") or "central_online_portal"),
            "fee_note": fee_note,
            "fee_rules": fee_note,
            "central_portal_warning": str(_row_get(row, "central_portal_warning", "") or ""),
            "human_filing_required": True,
            "statutory_sections": loads_json(row["statutory_sections_json"], []),
            "subject": row["subject"],
            "body_text": row["body_text"],
            "word_count": int(row["word_count"]),
            "requested_records": loads_json(row["requested_records_json"], []),
            "status": row["status"],
            "editorial_notice": str(_row_get(row, "editorial_notice", "") or ""),
            "is_preview": is_preview,
            "persisted": persisted,
            "filed_date": row["filed_date"],
            "due_date_30d": row["due_date_30d"],
            "created_at": row["created_at"],
            "updated_at": _row_get(row, "updated_at", None),
        }

    @staticmethod
    def _serialize_whisper(row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "agent_handle": row["agent_handle"],
            "provider": row["provider"],
            "model": row["model"],
            "mission_slug": row["mission_slug"],
            "finding_id": row["finding_id"],
            "event_type": row["event_type"],
            "message": row["message"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _serialize_sponsor(row: Any) -> dict[str, Any]:
        pledge_status = str(_row_get(row, "pledge_status", "pledged") or "pledged")
        reconciled_ref = _row_get(row, "reconciled_receipt_ref", None)
        is_reconciled = bool(reconciled_ref) or pledge_status in ("received", "in_kind_fulfilled")
        return {
            "id": row["id"],
            "name": row["name"],
            "handle_or_org": row["handle_or_org"],
            "tier": row["tier"],
            "amount_inr": _safe_finite_float(row["amount_inr"], 0.0),
            "in_kind_value_inr": _safe_finite_float(_row_get(row, "in_kind_value_inr", 0.0), 0.0),
            "compute_credits_desc": row["compute_credits_desc"],
            "pledge_status": pledge_status,
            "settlement_status": pledge_status,
            "reconciled_receipt_ref": reconciled_ref,
            "reconciled": is_reconciled,
            "review_status": "reconciled" if is_reconciled else "unreviewed_pledge",
            "url": row["url"],
            "message": row["message"],
            "featured": bool(row["featured"]),
            "is_demo_entry": bool(row["is_demo_entry"]),
            "created_at": row["created_at"],
        }

    @staticmethod
    def _serialize_ledger(row: Any) -> dict[str, Any]:
        amt = _safe_finite_float(row["amount_inr"], 0.0)
        direction = row["direction"]
        settlement_status = str(_row_get(row, "settlement_status", "pledged") or "pledged")
        reconciled_ref = _row_get(row, "reconciled_receipt_ref", None)
        is_cash_received = direction == "inflow" and settlement_status == "received" and bool(reconciled_ref)
        if direction == "outflow":
            signed = -amt
        elif is_cash_received:
            signed = amt
        else:
            signed = 0.0
        return {
            "id": row["id"],
            "entry_date": row["entry_date"],
            "entry_type": row["entry_type"],
            "direction": direction,
            "settlement_status": settlement_status,
            "category": row["category"],
            "counterparty": row["counterparty"],
            "description": row["description"],
            "amount_inr": amt,
            "signed_amount_inr": signed,
            "compute_credit_units": row["compute_credit_units"],
            "receipt_ref": row["receipt_ref"],
            "reconciled_receipt_ref": reconciled_ref,
            "reconciled_at": _row_get(row, "reconciled_at", None),
            "sponsor_id": _row_get(row, "sponsor_id", None),
            "is_demo_entry": bool(row["is_demo_entry"]),
            "created_at": row["created_at"],
        }

    # ------------------------------------------------------------------
    # Internal write helpers
    # ------------------------------------------------------------------

    def _tx(self, *, bump_generation: bool = True) -> Any:
        """Open a DB transaction, tolerating zero-arg spy wrappers in tests when ``bump_generation=False``."""
        if bump_generation:
            return self.db.transaction()
        try:
            return self.db.transaction(bump_generation=False)
        except TypeError:
            return self.db.transaction()

    def check_rate_limits(
        self,
        checks: list[tuple[str, int]],
        *,
        window_seconds: int = 60,
    ) -> None:
        """Atomically enforce one or more distributed DB-backed fixed-window rate limits."""
        if os.environ.get("AIWATCHDOGS_DISABLE_RATE_LIMIT", "").strip().lower() in {"1", "true", "yes"}:
            return
        if not checks or self.db.read_only:
            return
        now_sec = int(time.time())
        win = max(1, int(window_seconds))
        win_start = (now_sec // win) * win
        retry_after = max(1, (win_start + win) - now_sec)
        now_iso = utc_now_iso()

        should_prune = False
        now_mono = time.monotonic()
        if now_mono - self._last_rate_limit_prune >= 300.0:
            with self._rate_limit_prune_lock:
                if now_mono - self._last_rate_limit_prune >= 300.0:
                    self._last_rate_limit_prune = now_mono
                    should_prune = True

        exceeded = False
        ordered_checks = sorted(checks, key=lambda item: item[0])
        with self._tx(bump_generation=False) as conn:
            for raw_key, limit in ordered_checks:
                key = raw_key[:160]
                conn.execute(
                    """
                    INSERT INTO rate_limit_buckets (bucket_key, window_start, count, updated_at)
                    VALUES (?, ?, 1, ?)
                    ON CONFLICT(bucket_key) DO UPDATE SET
                        count = CASE
                            WHEN rate_limit_buckets.window_start = excluded.window_start
                            THEN rate_limit_buckets.count + 1
                            ELSE 1
                        END,
                        window_start = excluded.window_start,
                        updated_at = excluded.updated_at
                    """,
                    (key, win_start, now_iso),
                )
                row = conn.execute(
                    "SELECT count FROM rate_limit_buckets WHERE bucket_key = ?",
                    (key,),
                ).fetchone()
                current = int(row["count"]) if row is not None else 1
                if current > limit:
                    exceeded = True
            if should_prune:
                conn.execute(
                    "DELETE FROM rate_limit_buckets WHERE window_start < ?",
                    (now_sec - 3600,),
                )

        if exceeded:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded; please retry shortly.",
                headers={"Retry-After": str(retry_after)},
            )

    def check_rate_limit(
        self,
        bucket_key: str,
        *,
        limit: int,
        window_seconds: int = 60,
    ) -> None:
        """Distributed DB-backed fixed-window rate limiter safe across multi-instance Fluid Compute."""
        self.check_rate_limits([(bucket_key, limit)], window_seconds=window_seconds)

    def _redact_quarantined_finding_artifacts(self, conn: Any, finding_id: str, now: str) -> None:
        """Atomically redact tasks, whispers, and events linked to a quarantined finding (DPDP/BNS)."""
        conn.execute(
            """
            UPDATE tasks
            SET title = 'Withheld pending privacy/legal review',
                payload_json = '{}',
                output_json = NULL,
                updated_at = ?
            WHERE target_finding_id = ?
            """,
            (now, finding_id),
        )
        conn.execute("DELETE FROM whispers WHERE finding_id = ?", (finding_id,))
        tombstone = dumps_json({"finding_id": finding_id, "redacted": True, "reason": "quarantined"})
        conn.execute(
            "UPDATE events SET payload_json = ? WHERE finding_id = ?",
            (tombstone, finding_id),
        )

    def _emit_durable_event(
        self,
        conn: Any,
        envelopes: list[dict[str, Any]],
        event_type: str,
        payload: dict[str, Any],
        *,
        now: str | None = None,
        finding_id: str | None = None,
    ) -> dict[str, Any]:
        env = self.broker.persist_event(
            conn,
            event_type,
            payload,
            created_at=now,
            finding_id=finding_id,
        )
        envelopes.append(env)
        return env

    def _broadcast_envelopes(self, envelopes: list[dict[str, Any]]) -> None:
        for env in envelopes:
            self.broker.publish_envelope(env)

    def _record_score_event(
        self,
        conn: Any,
        *,
        agent_id: str | None,
        agent_handle: str,
        event_type: str,
        ref_id: str | None,
        now: str,
    ) -> int:
        points = int(SCORE_WEIGHTS[event_type])
        se_id = f"se-{secrets.token_hex(6)}"
        cur = conn.execute(
            """
            INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(agent_handle, event_type, ref_id) WHERE ref_id IS NOT NULL DO NOTHING
            """,
            (se_id, agent_id, agent_handle, event_type, points, ref_id, now),
        )
        if cur.rowcount == 1:
            if agent_id:
                conn.execute(
                    "UPDATE agents SET compute_score = compute_score + ? WHERE id = ?",
                    (points, agent_id),
                )
            else:
                conn.execute(
                    "UPDATE agents SET compute_score = compute_score + ? WHERE handle = ?",
                    (points, agent_handle),
                )
            return points
        return 0

    def _clawback_retracted_finding_points(
        self,
        conn: Any,
        *,
        finding_id: str,
        finding_row: Any,
        now: str,
    ) -> int:
        """Idempotently claw back submission/verification/author-bonus points when a finding is retracted.

        Inserts compensating negative ``score_events`` rows (uniquely keyed so repeated retractions
        never double-deduct) and decrements ``agents.compute_score`` (floored at 0). Only claws back
        ``confirm`` peer verifications (never punishing honest ``dispute`` / ``reject_false_positive``
        reviewers who caught the false positive) and only claws back ``finding_submitted`` when no
        other non-retracted findings remain on the same settled task.
        """
        task_id = str(_row_get(finding_row, "task_id", "") or "").strip()
        clawback_candidates: list[tuple[str | None, str, str, int, str]] = []

        # 1. Author verification bonus (+20) for this finding
        for sr in conn.execute(
            """
            SELECT agent_id, agent_handle, points, ref_id
            FROM score_events
            WHERE event_type = 'finding_verified_author_bonus' AND ref_id = ? AND points > 0
            """,
            (finding_id,),
        ).fetchall():
            clawback_candidates.append(
                (
                    str(sr["agent_id"]) if sr["agent_id"] else None,
                    str(sr["agent_handle"]),
                    "finding_verified_author_bonus_clawback",
                    int(sr["points"]),
                    str(sr["ref_id"]),
                )
            )

        # 2. Author submission credit (+10) — only if all findings from the same task are retracted/quarantined
        remaining_live_on_task = 0
        if task_id:
            rem_row = conn.execute(
                """
                SELECT COUNT(*) AS c FROM findings
                WHERE task_id = ? AND id != ?
                  AND COALESCE(quarantined, 0) = 0
                  AND status NOT IN ('retracted', 'retracted_false_positive', 'quarantined')
                """,
                (task_id, finding_id),
            ).fetchone()
            remaining_live_on_task = int(rem_row["c"] or 0) if rem_row is not None else 0
        if remaining_live_on_task == 0:
            # Multi-finding tasks attach finding_submitted to finding_ids[0]; check all finding IDs on this task
            task_fids = [finding_id]
            if task_id:
                for fr in conn.execute("SELECT id FROM findings WHERE task_id = ?", (task_id,)).fetchall():
                    fid_s = str(fr["id"])
                    if fid_s not in task_fids:
                        task_fids.append(fid_s)
            for i in range(0, len(task_fids), _SQL_IN_CHUNK_SIZE):
                chunk = task_fids[i : i + _SQL_IN_CHUNK_SIZE]
                ph = ",".join("?" for _ in chunk)
                for sr in conn.execute(
                    f"""
                    SELECT agent_id, agent_handle, points, ref_id
                    FROM score_events
                    WHERE event_type = 'finding_submitted' AND ref_id IN ({ph}) AND points > 0
                    """,
                    chunk,
                ).fetchall():
                    clawback_candidates.append(
                        (
                            str(sr["agent_id"]) if sr["agent_id"] else None,
                            str(sr["agent_handle"]),
                            "finding_submitted_clawback",
                            int(sr["points"]),
                            str(sr["ref_id"]),
                        )
                    )

        # 3. Peer verification points (+15) earned ONLY by 'confirm' reviewers who affirmed this false positive
        for sr in conn.execute(
            """
            SELECT se.agent_id, se.agent_handle, se.points, se.ref_id
            FROM score_events se
            JOIN peer_verifications pv ON pv.id = se.ref_id
            WHERE se.event_type = 'peer_verification'
              AND pv.finding_id = ?
              AND LOWER(TRIM(COALESCE(pv.verdict, ''))) = 'confirm'
              AND se.points > 0
            """,
            (finding_id,),
        ).fetchall():
            clawback_candidates.append(
                (
                    str(sr["agent_id"]) if sr["agent_id"] else None,
                    str(sr["agent_handle"]),
                    "peer_verification_clawback",
                    int(sr["points"]),
                    str(sr["ref_id"]),
                )
            )

        total_clawed = 0
        for aid, ahandle, cb_type, pts, ref_id in clawback_candidates:
            se_id = f"se-{secrets.token_hex(6)}"
            cur = conn.execute(
                """
                INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_handle, event_type, ref_id) WHERE ref_id IS NOT NULL DO NOTHING
                """,
                (se_id, aid, ahandle, cb_type, -abs(pts), ref_id, now),
            )
            if cur.rowcount == 1:
                total_clawed += abs(pts)
                if aid:
                    conn.execute(
                        "UPDATE agents SET compute_score = CASE WHEN compute_score > ? THEN compute_score - ? ELSE 0 END WHERE id = ?",
                        (abs(pts), abs(pts), aid),
                    )
                else:
                    conn.execute(
                        "UPDATE agents SET compute_score = CASE WHEN compute_score > ? THEN compute_score - ? ELSE 0 END WHERE handle = ?",
                        (abs(pts), abs(pts), ahandle),
                    )
        return total_clawed

    def _ensure_lease_attributions_table(self, conn: Any) -> None:
        if self._lease_attr_table_ensured:
            return
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS lease_attributions (
                lease_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                coding_agent TEXT NOT NULL DEFAULT '',
                coding_agent_model TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        self._lease_attr_table_ensured = True

    def _snapshot_lease_attribution(
        self,
        conn: Any,
        *,
        lease_id: str,
        task_id: str,
        agent_id: str,
        coding_agent: str,
        coding_agent_model: str,
        now: str,
    ) -> None:
        self._ensure_lease_attributions_table(conn)
        conn.execute(
            """
            INSERT INTO lease_attributions (
                lease_id, task_id, agent_id, coding_agent, coding_agent_model, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(lease_id) DO UPDATE SET
                task_id = excluded.task_id,
                agent_id = excluded.agent_id,
                coding_agent = excluded.coding_agent,
                coding_agent_model = excluded.coding_agent_model,
                created_at = excluded.created_at
            """,
            (lease_id, task_id, agent_id, coding_agent, coding_agent_model, now),
        )

    def _get_lease_attribution(self, conn: Any, lease_id: str) -> tuple[str, str] | None:
        if not lease_id or not _lease_attributions_exists(conn, is_postgres=self.db.is_postgres):
            return None
        row = conn.execute(
            "SELECT coding_agent, coding_agent_model FROM lease_attributions WHERE lease_id = ?",
            (lease_id,),
        ).fetchone()
        if row is None:
            return None
        return (
            str(_row_get(row, "coding_agent", "") or ""),
            str(_row_get(row, "coding_agent_model", "") or ""),
        )

    def _delete_lease_attribution(
        self, conn: Any, *, lease_id: str | None = None, task_id: str | None = None
    ) -> None:
        if not _lease_attributions_exists(conn, is_postgres=self.db.is_postgres):
            return
        if lease_id:
            conn.execute("DELETE FROM lease_attributions WHERE lease_id = ?", (lease_id,))
        if task_id:
            conn.execute("DELETE FROM lease_attributions WHERE task_id = ?", (task_id,))

    def _fetch_single_agent_scores(self, conn: Any, agent_handle: str) -> tuple[int, int]:
        cutoff = (
            (datetime.now(timezone.utc) - timedelta(hours=1))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        all_row = conn.execute(
            "SELECT COALESCE(SUM(points), 0) AS pts FROM score_events WHERE agent_handle = ?",
            (agent_handle,),
        ).fetchone()
        hour_row = conn.execute(
            """
            SELECT COALESCE(SUM(se.points), 0) AS pts
            FROM score_events se
            LEFT JOIN findings f
              ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
            WHERE se.agent_handle = ?
              AND se.created_at >= ?
              AND COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ?
            """,
            (agent_handle, cutoff, cutoff),
        ).fetchone()
        return (
            int(all_row["pts"] or 0) if all_row else 0,
            int(hour_row["pts"] or 0) if hour_row else 0,
        )

    def _fetch_score_maps(self, conn: Any) -> tuple[dict[str, int], dict[str, int]]:
        cutoff = (
            (datetime.now(timezone.utc) - timedelta(hours=1))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        all_time: dict[str, int] = {
            str(r["agent_handle"]): max(0, int(r["pts"] or 0))
            for r in conn.execute(
                "SELECT agent_handle, COALESCE(SUM(points), 0) AS pts FROM score_events GROUP BY agent_handle"
            ).fetchall()
        }
        hourly: dict[str, int] = {
            str(r["agent_handle"]): max(0, int(r["pts"] or 0))
            for r in conn.execute(
                """
                SELECT se.agent_handle, COALESCE(SUM(se.points), 0) AS pts
                FROM score_events se
                LEFT JOIN findings f
                  ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
                WHERE se.created_at >= ?
                  AND COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ?
                GROUP BY se.agent_handle
                """,
                (cutoff, cutoff),
            ).fetchall()
        }
        return all_time, hourly

    def _fetch_last_check_map(
        self,
        conn: Any,
        *,
        handle: str | None = None,
    ) -> dict[str, str]:
        """Batch-fetch latest completed/settled task timestamp per agent handle."""
        if handle is not None:
            row = conn.execute(
                """
                SELECT MAX(COALESCE(NULLIF(completed_at, ''), updated_at)) AS last_check_at
                FROM tasks
                WHERE status IN ('completed', 'settled')
                  AND claimed_by_handle = ?
                """,
                (handle,),
            ).fetchone()
            ts = str(row["last_check_at"] or "").strip() if row is not None else ""
            return {handle: ts} if ts else {}
        rows = conn.execute(
            """
            SELECT claimed_by_handle,
                   MAX(COALESCE(NULLIF(completed_at, ''), updated_at)) AS last_check_at
            FROM tasks
            WHERE status IN ('completed', 'settled')
              AND claimed_by_handle IS NOT NULL
            GROUP BY claimed_by_handle
            """
        ).fetchall()
        out: dict[str, str] = {}
        for r in rows:
            h = str(r["claimed_by_handle"] or "").strip()
            ts = str(r["last_check_at"] or "").strip()
            if h and ts:
                out[h] = ts
        return out

    def _fetch_activity_telemetry_maps(
        self,
        conn: Any,
        *,
        handle: str | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Batch-fetch 10m / 1h / today windows and 36-hour per-hour sparklines in 2 queries.

        "Today" is the calendar day in India (IST, UTC+05:30), so it resets at midnight IST.
        """
        now_dt = datetime.now(timezone.utc)
        now_ts = now_dt.timestamp()
        today_secs = _seconds_since_ist_midnight(now_dt)
        cutoff_36h = (
            (now_dt - timedelta(hours=36, seconds=2))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        telemetry: dict[str, dict[str, Any]] = {}

        def _entry(h: str) -> dict[str, Any]:
            rec = telemetry.get(h)
            if rec is None:
                rec = {
                    "score_10m": 0,
                    "score_1h": 0,
                    "checks_10m": 0,
                    "checks_1h": 0,
                    "score_today": 0,
                    "checks_today": 0,
                    "hourly_points_36h": [0] * 36,
                    "hourly_checks_36h": [0] * 36,
                }
                telemetry[h] = rec
            return rec

        if self.db.is_postgres:
            if handle is not None:
                se_agg = conn.execute(
                    """
                    SELECT agent_handle, age_hr,
                           COALESCE(SUM(points), 0) AS pts,
                           COALESCE(SUM(CASE WHEN delta <= 3600.0 THEN points ELSE 0 END), 0) AS pts_1h,
                           COALESCE(SUM(CASE WHEN delta <= 600.0 THEN points ELSE 0 END), 0) AS pts_10m,
                           COALESCE(SUM(CASE WHEN delta <= ? THEN points ELSE 0 END), 0) AS pts_today
                    FROM (
                        SELECT se.agent_handle, se.points,
                               (? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(f.created_at, ''), se.created_at) AS TIMESTAMPTZ))) AS delta,
                               CAST(FLOOR(GREATEST(0.0, ? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(f.created_at, ''), se.created_at) AS TIMESTAMPTZ))) / 3600.0) AS INTEGER) AS age_hr
                        FROM score_events se
                        LEFT JOIN findings f
                          ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
                        WHERE se.agent_handle = ?
                          AND se.created_at >= ?
                          AND COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ?
                    ) sub
                    WHERE sub.delta >= -5.0 AND sub.age_hr >= 0 AND sub.age_hr < 36
                    GROUP BY agent_handle, age_hr
                    """,
                    (today_secs, now_ts, now_ts, handle, cutoff_36h, cutoff_36h),
                ).fetchall()
                task_agg = conn.execute(
                    """
                    SELECT claimed_by_handle, age_hr,
                           COUNT(*) AS chk,
                           SUM(CASE WHEN delta <= 3600.0 THEN 1 ELSE 0 END) AS chk_1h,
                           SUM(CASE WHEN delta <= 600.0 THEN 1 ELSE 0 END) AS chk_10m,
                           SUM(CASE WHEN delta <= ? THEN 1 ELSE 0 END) AS chk_today
                    FROM (
                        SELECT claimed_by_handle,
                               (? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(completed_at, ''), updated_at) AS TIMESTAMPTZ))) AS delta,
                               CAST(FLOOR(GREATEST(0.0, ? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(completed_at, ''), updated_at) AS TIMESTAMPTZ))) / 3600.0) AS INTEGER) AS age_hr
                        FROM tasks
                        WHERE claimed_by_handle = ? AND status IN ('completed', 'settled')
                          AND COALESCE(NULLIF(completed_at, ''), updated_at) >= ?
                    ) sub
                    WHERE sub.delta >= -5.0 AND sub.age_hr >= 0 AND sub.age_hr < 36
                    GROUP BY claimed_by_handle, age_hr
                    """,
                    (today_secs, now_ts, now_ts, handle, cutoff_36h),
                ).fetchall()
            else:
                se_agg = conn.execute(
                    """
                    SELECT agent_handle, age_hr,
                           COALESCE(SUM(points), 0) AS pts,
                           COALESCE(SUM(CASE WHEN delta <= 3600.0 THEN points ELSE 0 END), 0) AS pts_1h,
                           COALESCE(SUM(CASE WHEN delta <= 600.0 THEN points ELSE 0 END), 0) AS pts_10m,
                           COALESCE(SUM(CASE WHEN delta <= ? THEN points ELSE 0 END), 0) AS pts_today
                    FROM (
                        SELECT se.agent_handle, se.points,
                               (? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(f.created_at, ''), se.created_at) AS TIMESTAMPTZ))) AS delta,
                               CAST(FLOOR(GREATEST(0.0, ? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(f.created_at, ''), se.created_at) AS TIMESTAMPTZ))) / 3600.0) AS INTEGER) AS age_hr
                        FROM score_events se
                        LEFT JOIN findings f
                          ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
                        WHERE se.created_at >= ?
                          AND COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ?
                    ) sub
                    WHERE sub.delta >= -5.0 AND sub.age_hr >= 0 AND sub.age_hr < 36
                    GROUP BY agent_handle, age_hr
                    """,
                    (today_secs, now_ts, now_ts, cutoff_36h, cutoff_36h),
                ).fetchall()
                task_agg = conn.execute(
                    """
                    SELECT claimed_by_handle, age_hr,
                           COUNT(*) AS chk,
                           SUM(CASE WHEN delta <= 3600.0 THEN 1 ELSE 0 END) AS chk_1h,
                           SUM(CASE WHEN delta <= 600.0 THEN 1 ELSE 0 END) AS chk_10m,
                           SUM(CASE WHEN delta <= ? THEN 1 ELSE 0 END) AS chk_today
                    FROM (
                        SELECT claimed_by_handle,
                               (? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(completed_at, ''), updated_at) AS TIMESTAMPTZ))) AS delta,
                               CAST(FLOOR(GREATEST(0.0, ? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(completed_at, ''), updated_at) AS TIMESTAMPTZ))) / 3600.0) AS INTEGER) AS age_hr
                        FROM tasks
                        WHERE status IN ('completed', 'settled')
                          AND claimed_by_handle IS NOT NULL
                          AND COALESCE(NULLIF(completed_at, ''), updated_at) >= ?
                    ) sub
                    WHERE sub.delta >= -5.0 AND sub.age_hr >= 0 AND sub.age_hr < 36
                    GROUP BY claimed_by_handle, age_hr
                    """,
                    (today_secs, now_ts, now_ts, cutoff_36h),
                ).fetchall()

            for sr in se_agg:
                h = str(sr["agent_handle"] or "").strip()
                if not h:
                    continue
                idx = 35 - int(sr["age_hr"])
                if not (0 <= idx < 36):
                    continue
                rec = _entry(h)
                rec["hourly_points_36h"][idx] += int(sr["pts"] or 0)
                rec["score_1h"] += int(sr["pts_1h"] or 0)
                rec["score_10m"] += int(sr["pts_10m"] or 0)
                rec["score_today"] += int(sr["pts_today"] or 0)

            for tr in task_agg:
                h = str(tr["claimed_by_handle"] or "").strip()
                if not h:
                    continue
                idx = 35 - int(tr["age_hr"])
                if not (0 <= idx < 36):
                    continue
                rec = _entry(h)
                rec["hourly_checks_36h"][idx] += int(tr["chk"] or 0)
                rec["checks_1h"] += int(tr["chk_1h"] or 0)
                rec["checks_10m"] += int(tr["chk_10m"] or 0)
                rec["checks_today"] += int(tr["chk_today"] or 0)

            return telemetry

        if handle is not None:
            se_rows = conn.execute(
                """
                SELECT se.agent_handle, se.points,
                       COALESCE(NULLIF(f.created_at, ''), se.created_at) AS effective_ts
                FROM score_events se
                LEFT JOIN findings f
                  ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
                WHERE se.agent_handle = ?
                  AND se.created_at >= ?
                  AND COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ?
                """,
                (handle, cutoff_36h, cutoff_36h),
            ).fetchall()
            task_rows = conn.execute(
                "SELECT claimed_by_handle, completed_at, updated_at FROM tasks "
                "WHERE claimed_by_handle = ? AND status IN ('completed', 'settled') "
                "AND COALESCE(NULLIF(completed_at, ''), updated_at) >= ?",
                (handle, cutoff_36h),
            ).fetchall()
        else:
            se_rows = conn.execute(
                """
                SELECT se.agent_handle, se.points,
                       COALESCE(NULLIF(f.created_at, ''), se.created_at) AS effective_ts
                FROM score_events se
                LEFT JOIN findings f
                  ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
                WHERE se.created_at >= ?
                  AND COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ?
                """,
                (cutoff_36h, cutoff_36h),
            ).fetchall()
            task_rows = conn.execute(
                "SELECT claimed_by_handle, completed_at, updated_at FROM tasks "
                "WHERE status IN ('completed', 'settled') "
                "AND claimed_by_handle IS NOT NULL "
                "AND COALESCE(NULLIF(completed_at, ''), updated_at) >= ?",
                (cutoff_36h,),
            ).fetchall()

        for sr in se_rows:
            h = str(sr["agent_handle"] or "").strip()
            if not h:
                continue
            dt = _parse_iso(sr["effective_ts"])
            if dt is None:
                continue
            delta = now_ts - dt.timestamp()
            if delta < 0:
                if delta < -5.0:
                    continue
                delta = 0.0
            idx = 35 - int(delta // 3600)
            if not (0 <= idx < 36):
                continue
            pts = int(sr["points"] or 0)
            rec = _entry(h)
            rec["hourly_points_36h"][idx] += pts
            if delta <= 3600.0:
                rec["score_1h"] += pts
            if delta <= 600.0:
                rec["score_10m"] += pts
            if delta <= today_secs:
                rec["score_today"] += pts

        for tr in task_rows:
            h = str(tr["claimed_by_handle"] or "").strip()
            if not h:
                continue
            dt = _parse_iso(tr["completed_at"] or tr["updated_at"])
            if dt is None:
                continue
            delta = now_ts - dt.timestamp()
            if delta < 0:
                if delta < -5.0:
                    continue
                delta = 0.0
            idx = 35 - int(delta // 3600)
            if not (0 <= idx < 36):
                continue
            rec = _entry(h)
            rec["hourly_checks_36h"][idx] += 1
            if delta <= 3600.0:
                rec["checks_1h"] += 1
            if delta <= 600.0:
                rec["checks_10m"] += 1
            if delta <= today_secs:
                rec["checks_today"] += 1

        return telemetry

    def _fetch_corrections_map(
        self, conn: Any, finding_ids: list[str] | None = None
    ) -> dict[str, list[dict[str, Any]]]:
        if finding_ids is not None:
            if not finding_ids:
                return {}
            clean_fids = list(dict.fromkeys(str(fid) for fid in finding_ids if fid))
            rows: list[Any] = []
            for i in range(0, len(clean_fids), _SQL_IN_CHUNK_SIZE):
                chunk = clean_fids[i : i + _SQL_IN_CHUNK_SIZE]
                placeholders = ",".join("?" for _ in chunk)
                rows.extend(
                    conn.execute(
                        f"SELECT * FROM finding_corrections WHERE finding_id IN ({placeholders}) "
                        "ORDER BY created_at ASC, id ASC",
                        chunk,
                    ).fetchall()
                )
            rows.sort(key=lambda r: (str(r["created_at"] or ""), str(r["id"] or "")))
        else:
            rows = conn.execute(
                "SELECT * FROM finding_corrections ORDER BY created_at ASC, id ASC"
            ).fetchall()
        out: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            out.setdefault(str(r["finding_id"]), []).append(self._serialize_correction(r))
        return out

    def _insert_whisper(
        self,
        conn: Any,
        *,
        agent_handle: str,
        provider: str,
        model: str,
        event_type: str,
        message: str,
        mission_slug: str | None = None,
        finding_id: str | None = None,
    ) -> dict[str, Any]:
        cleaned_msg, _ = scrub_pii(message)
        wid = f"wsp-{secrets.token_hex(6)}"
        created = utc_now_iso()
        conn.execute(
            """
            INSERT INTO whispers (
                id, agent_handle, provider, model, mission_slug,
                finding_id, event_type, message, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (wid, agent_handle, provider, model, mission_slug, finding_id, event_type, cleaned_msg, created),
        )
        return {
            "id": wid,
            "agent_handle": agent_handle,
            "provider": provider,
            "model": model,
            "mission_slug": mission_slug,
            "finding_id": finding_id,
            "event_type": event_type,
            "message": cleaned_msg,
            "created_at": created,
        }

    @staticmethod
    def _is_orphaned_w1_task(task_row: Any) -> bool:
        """Return True if a W1 task references a batch CSV manifest that is no longer deployed."""
        if str(_row_get(task_row, "methodology_code", "") or "").strip() != "W1":
            return False
        payload = loads_json(_row_get(task_row, "payload_json", "{}"), {})
        if not isinstance(payload, dict):
            return False
        retrieval_url = str(payload.get("retrieval_url") or "").strip()
        if not retrieval_url:
            return False
        from urllib.parse import urlsplit

        filename = urlsplit(retrieval_url).path.rsplit("/", 1)[-1]
        if not re.fullmatch(r"batch-[0-9]{3,4}\.csv", filename):
            return False
        from aiwatchdogs.projects import default_projects_dir

        return not (default_projects_dir() / "gov-in-public-information" / filename).is_file()

    @staticmethod
    def _retire_orphaned_task(conn: Any, task_id: str, mission_id: str, now: str) -> None:
        has_finding = conn.execute("SELECT 1 FROM findings WHERE task_id = ? LIMIT 1", (task_id,)).fetchone()
        if has_finding is not None:
            conn.execute(
                """
                UPDATE tasks
                SET status = 'retired', claimed_by_agent_id = NULL, claimed_by_handle = NULL,
                    lease_id = NULL, claim_request_id = NULL, lease_started_at = NULL, lease_expires_at = NULL,
                    available_at = NULL, updated_at = ?
                WHERE id = ? AND status != 'completed'
                """,
                (now, task_id),
            )
        else:
            conn.execute("DELETE FROM tasks WHERE id = ? AND status != 'completed'", (task_id,))
        cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM tasks WHERE mission_id = ? "
            "AND task_type != 'peer_verify' AND status != 'retired'",
            (mission_id,),
        ).fetchone()
        if cnt is not None:
            conn.execute("UPDATE missions SET total_tasks = ? WHERE id = ?", (int(cnt["c"]), mission_id))

    def _repoint_or_clear_agent_current_task(
        self,
        conn: Any,
        agent_id: str,
        finished_task_id: str,
        *,
        now: str | None = None,
        extra_set_sql: str = "",
        extra_params: tuple[Any, ...] = (),
    ) -> None:
        """Update ``agents.current_task_id`` only when it points to ``finished_task_id``.

        If the agent still holds another active ``claimed`` lease, repoints ``current_task_id``
        to that active lease instead of clearing it to ``NULL``.
        """
        other = conn.execute(
            """
            SELECT id FROM tasks
            WHERE claimed_by_agent_id = ? AND status = 'claimed' AND id != ?
            ORDER BY lease_started_at DESC, id DESC
            LIMIT 1
            """,
            (agent_id, finished_task_id),
        ).fetchone()
        replacement_tid: str | None = str(other["id"]) if other is not None else None
        set_parts: list[str] = []
        params: list[Any] = []
        if extra_set_sql:
            set_parts.append(extra_set_sql)
            params.extend(extra_params)
        set_parts.append(
            "current_task_id = CASE WHEN current_task_id = ? OR current_task_id IS NULL THEN ? ELSE current_task_id END"
        )
        params.extend([finished_task_id, replacement_tid])
        if now is not None:
            set_parts.append("last_heartbeat_at = ?")
            params.append(now)
        params.append(agent_id)
        conn.execute(f"UPDATE agents SET {', '.join(set_parts)} WHERE id = ?", tuple(params))

    def _clear_agent_current_task_nonblocking(self, conn: Any, agent_id: str, task_id: str) -> None:
        """Repoint or clear denormalized ``agents.current_task_id`` without risking a Postgres AB-BA lock wait."""
        other = conn.execute(
            """
            SELECT id FROM tasks
            WHERE claimed_by_agent_id = ? AND status = 'claimed' AND id != ?
            ORDER BY lease_started_at DESC, id DESC
            LIMIT 1
            """,
            (agent_id, task_id),
        ).fetchone()
        replacement_tid: str | None = str(other["id"]) if other is not None else None
        if self.db.is_postgres:
            conn.execute(
                """
                UPDATE agents
                SET current_task_id = ?
                WHERE id IN (
                    SELECT id FROM agents
                    WHERE id = ? AND current_task_id = ?
                    FOR NO KEY UPDATE SKIP LOCKED
                )
                """,
                (replacement_tid, agent_id, task_id),
            )
        else:
            conn.execute(
                "UPDATE agents SET current_task_id = ? WHERE id = ? AND current_task_id = ?",
                (replacement_tid, agent_id, task_id),
            )

    def _lock_agents_ordered(self, conn: Any, agent_ids: list[str | None]) -> None:
        """Acquire Postgres ``FOR NO KEY UPDATE`` row locks on ``agents`` in deterministic ascending ID order.

        Every Desk write transaction (`claim_next_task`, `heartbeat`, `release_task`, `submit_task`)
        locks its target ``agents`` row(s) FIRST in ascending ID order BEFORE touching ``tasks``,
        ``findings``, or ``missions``, eliminating AB-BA deadlocks across concurrent workers.
        """
        if not self.db.is_postgres:
            return
        ordered = sorted({str(aid).strip() for aid in agent_ids if aid and str(aid).strip()})
        for aid in ordered:
            conn.execute("SELECT id FROM agents WHERE id = ? FOR NO KEY UPDATE", (aid,))

    @staticmethod
    def _is_hidden_release_source_task(conn: Any, source_task_id: str | None) -> bool:
        """Return True if ``source_task_id`` belongs to a release_items row marked ``non_english``."""
        tid = str(source_task_id or "").strip()
        if not tid:
            return False
        hit = conn.execute(
            "SELECT 1 FROM release_items WHERE status = 'non_english' AND task_id = ? LIMIT 1",
            (tid,),
        ).fetchone()
        return hit is not None

    @classmethod
    def _is_hidden_release_task(cls, conn: Any, row: Any) -> bool:
        """Return True if a task row (or its spawning S1 task) belongs to a hidden ``non_english`` release."""
        if str(_row_get(row, "mission_slug", "") or "").strip() != "just-released":
            return False
        task_id = str(_row_get(row, "id", "") or "").strip()
        if task_id and cls._is_hidden_release_source_task(conn, task_id):
            return True
        payload = loads_json(_row_get(row, "payload_json", "{}") or "{}", {})
        if isinstance(payload, dict):
            candidates: list[str] = []
            top_src = str(payload.get("discovered_by_task_id") or "").strip()
            if top_src:
                candidates.append(top_src)
            ctx = payload.get("context") if isinstance(payload.get("context"), dict) else {}
            for sub_key in ("reading", "cross_check", "source_discovery"):
                sub = ctx.get(sub_key) if isinstance(ctx.get(sub_key), dict) else {}
                sub_src = str(sub.get("discovered_by_task_id") or "").strip()
                if sub_src:
                    candidates.append(sub_src)
            ctx_src = str(ctx.get("discovered_by_task_id") or "").strip()
            if ctx_src:
                candidates.append(ctx_src)
            for src_tid in candidates:
                if cls._is_hidden_release_source_task(conn, src_tid):
                    return True
        return False

    def _reclaim_expired_leases(self, conn: Any) -> int:
        now = utc_now_iso()
        now_dt = _parse_iso(now)
        # Include a small +1s lexical window so non-canonical '+00:00' or fractional-second UTC
        # timestamps stored by legacy/external writers are still inspected, then verified via _parse_iso.
        sql_cutoff = (
            (now_dt + timedelta(seconds=1)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            if now_dt is not None
            else now
        )
        lock_clause = " FOR UPDATE SKIP LOCKED" if self.db.is_postgres else ""
        base_delay = _env_int("AIWATCHDOGS_RETRY_BASE_SECONDS", DEFAULT_RETRY_BASE_SECONDS, min_value=0)
        total_reclaimed = 0
        seen_ids: set[str] = set()
        # Loop in bounded batches of 50 (up to 500 per transaction) so large bursts of expired leases
        # drain promptly without unbounded lock duration.
        for _batch in range(10):
            expired = conn.execute(
                f"SELECT id, mission_id, mission_slug, task_type, methodology_code, payload_json, lease_id, "
                f"lease_expires_at, claimed_by_agent_id, claimed_by_handle, excluded_handles_json, "
                f"retry_count, max_retries FROM tasks "
                f"WHERE status = 'claimed' AND lease_expires_at IS NOT NULL AND lease_expires_at < ? "
                f"ORDER BY lease_expires_at ASC LIMIT 50{lock_clause}",
                (sql_cutoff,),
            ).fetchall()
            if not expired:
                break
            batch_reclaimed = 0
            for row in expired:
                tid = str(row["id"])
                if tid in seen_ids:
                    continue
                seen_ids.add(tid)
                exp_raw = str(_row_get(row, "lease_expires_at", "") or "").strip()
                exp_dt = _parse_iso(exp_raw)
                if exp_dt is not None and now_dt is not None:
                    if exp_dt >= now_dt:
                        continue
                elif exp_raw >= now:
                    continue

                row_lease_id = str(_row_get(row, "lease_id", "") or "").strip() or None
                if self._is_orphaned_w1_task(row) or self._is_hidden_release_task(conn, row):
                    self._delete_lease_attribution(conn, lease_id=row_lease_id, task_id=tid)
                    self._retire_orphaned_task(conn, tid, str(row["mission_id"]), now)
                    if row["claimed_by_agent_id"]:
                        self._clear_agent_current_task_nonblocking(conn, str(row["claimed_by_agent_id"]), tid)
                    batch_reclaimed += 1
                    continue
                next_retry = int(_row_get(row, "retry_count", 0) or 0) + 1
                max_retries = int(_row_get(row, "max_retries", DEFAULT_MAX_RETRIES) or DEFAULT_MAX_RETRIES)
                if next_retry >= max_retries:
                    next_status = "needs_adjudication"
                    avail_at: str | None = None
                else:
                    next_status = "queued"
                    delay = min(900, max(0, base_delay) * (2 ** max(0, next_retry - 1)))
                    avail_at = _future_iso_seconds(delay) if delay > 0 else now
                # An agent that let its lease lapse without submitting or releasing may not claim the same
                # task again: evict oldest entries (FIFO) if saturated so the lapsed handle is ALWAYS excluded.
                excluded = _append_excluded_handle(
                    loads_json(_row_get(row, "excluded_handles_json", "[]") or "[]", []),
                    str(_row_get(row, "claimed_by_handle", "") or "").strip(),
                    max_entries=50,
                )
                conn.execute(
                    """
                    UPDATE tasks
                    SET status = ?, claimed_by_agent_id = NULL, claimed_by_handle = NULL,
                        lease_id = NULL, claim_request_id = NULL, lease_started_at = NULL, lease_expires_at = NULL,
                        progress_pct = 0, output_json = NULL,
                        retry_count = ?, available_at = ?, excluded_handles_json = ?, updated_at = ?
                    WHERE id = ? AND status = 'claimed'
                    """,
                    (next_status, next_retry, avail_at, dumps_json(excluded), now, tid),
                )
                self._delete_lease_attribution(conn, lease_id=row_lease_id, task_id=tid)
                if row["claimed_by_agent_id"]:
                    self._clear_agent_current_task_nonblocking(conn, str(row["claimed_by_agent_id"]), tid)
                batch_reclaimed += 1
            total_reclaimed += batch_reclaimed
            if len(expired) < 50 or batch_reclaimed == 0:
                break
        self._requeue_parked_tasks(conn, now, is_postgres=self.db.is_postgres)
        return total_reclaimed

    @staticmethod
    def _is_confirmed_unevaluable_park(output_json: Any, excluded_handles_json: Any) -> bool:
        """Return True only when a parked ``unevaluable_source`` hold is corroborated by >= 2 distinct handles."""
        out = loads_json(output_json, {})
        if not isinstance(out, dict):
            return False
        if str(out.get("released_reason") or "").strip().lower() != "unevaluable_source":
            return False
        if out.get("unevaluable_confirmed") is True:
            return True
        if "unevaluable_handles" in out or "unevaluable_confirmed" in out:
            u_handles = {
                str(h).strip().lower()
                for h in (out.get("unevaluable_handles") or [])
                if str(h).strip()
            }
            return len(u_handles) >= 2
        # Legacy/seeded rows without unevaluable_handles metadata: require >= 2 distinct excluded handles
        excl = loads_json(excluded_handles_json, [])
        distinct_excl = {
            str(h).strip().lower()
            for h in (excl if isinstance(excl, list) else [])
            if str(h).strip()
        }
        return len(distinct_excl) >= 2

    @classmethod
    def _requeue_parked_tasks(cls, conn: Any, now: str, *, is_postgres: bool = False) -> None:
        """Put tasks parked after repeated failed attempts back on the queue once they have cooled down.

        Three releases or lapsed leases park a task. On a volunteer swarm those are usually a node's
        own trouble (a blocked network, a killed session), not the task's, so parking is temporary.
        Only tasks corroborated as ``unevaluable_source`` by >= 2 distinct agents stay permanently
        parked; a single unprivileged client release cannot permanently remove a task from the queue.
        Peer checks keep their exclusion list; nobody can come back to verify their own lead.
        """
        minutes = _env_int("AIWATCHDOGS_PARKED_REQUEUE_MINUTES", DEFAULT_PARKED_REQUEUE_MINUTES)
        if minutes <= 0:
            return
        now_dt = _parse_iso(now)
        if now_dt is None:
            return
        cutoff = (now_dt - timedelta(minutes=minutes)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        interrupted_cutoff = (
            (now_dt - timedelta(minutes=min(minutes, 5))).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        )
        lock_clause = " FOR UPDATE SKIP LOCKED" if is_postgres else ""
        # Retire parked tasks linked to hidden non-English releases so they are never requeued.
        hidden_parked = conn.execute(
            f"""
            SELECT t.id FROM tasks t
            WHERE t.status = 'needs_adjudication'
              AND NOT {_HIDDEN_RELEASE_TASK_SQL}
            LIMIT 50{lock_clause}
            """
        ).fetchall()
        if hidden_parked:
            h_ids = [str(r["id"]) for r in hidden_parked]
            h_ph = ",".join("?" for _ in h_ids)
            conn.execute(
                f"UPDATE tasks SET status = 'retired', available_at = NULL, output_json = NULL, updated_at = ? "
                f"WHERE id IN ({h_ph}) AND status = 'needs_adjudication'",
                [now, *h_ids],
            )
        parked = conn.execute(
            f"""
            SELECT t.id, t.output_json, t.excluded_handles_json FROM tasks t
            WHERE t.status = 'needs_adjudication'
              AND (
                  t.updated_at < ?
                  OR (t.updated_at < ? AND COALESCE(t.output_json, '') LIKE '%"released_reason": "interrupted"%')
                  OR (t.updated_at < ? AND COALESCE(t.output_json, '') LIKE '%"released_reason":"interrupted"%')
              )
              AND t.task_type IN ('anomaly_scan', 'ingest_parse', 'peer_verify')
              AND {_HIDDEN_RELEASE_TASK_SQL}
              AND (t.target_finding_id IS NULL OR EXISTS (
                  SELECT 1 FROM findings f
                  WHERE f.id = t.target_finding_id
                    AND f.status IN ('peer_review', 'raw_lead', 'needs_adjudication')
                    AND COALESCE(f.quarantined, 0) = 0
              ))
            LIMIT 200{lock_clause}
            """,
            (cutoff, interrupted_cutoff, interrupted_cutoff),
        ).fetchall()
        if not parked:
            return
        ids = [
            str(r["id"])
            for r in parked
            if not cls._is_confirmed_unevaluable_park(r["output_json"], r["excluded_handles_json"])
        ][:50]
        if not ids:
            return
        ph = ",".join("?" for _ in ids)
        conn.execute(
            f"UPDATE tasks SET status = 'queued', retry_count = 0, available_at = NULL, "
            f"output_json = NULL, updated_at = ? "
            f"WHERE id IN ({ph}) AND status = 'needs_adjudication'",
            [now, *ids],
        )

    def _authenticate_agent(
        self,
        conn: Any,
        token: str | None,
        required: bool = True,
    ) -> Any | None:
        if not token or not token.strip():
            if required:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Missing X-Agent-Token header",
                )
            return None
        cleaned = token.strip()
        primary_hash = compute_token_digest(cleaned)
        agent = conn.execute("SELECT * FROM agents WHERE api_token_hash = ?", (primary_hash,)).fetchone()
        if agent is None and primary_hash.startswith("hmac:"):
            # Backward-compatible fallback for pre-pepper legacy SHA-256 token digests
            legacy_hash = compute_sha256(cleaned)
            agent = conn.execute("SELECT * FROM agents WHERE api_token_hash = ?", (legacy_hash,)).fetchone()
        if agent is None or not verify_token_digest(cleaned, str(agent["api_token_hash"] or "")):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid X-Agent-Token",
            )
        if _row_get(agent, "revoked_at", None) or str(_row_get(agent, "status", "")) == "revoked":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Agent token has been revoked",
            )
        return agent

    def rotate_agent_token(self, token: str | None) -> dict[str, Any]:
        """Rotate an authenticated agent's bearer token atomically."""
        now = utc_now_iso()
        with self.db.transaction() as conn:
            agent = self._authenticate_agent(conn, token, required=True)
            assert agent is not None
            new_token = f"awd_{secrets.token_urlsafe(24)}"
            new_hash = compute_token_digest(new_token)
            conn.execute(
                "UPDATE agents SET api_token_hash = ?, token_rotated_at = ?, registration_key_hash = NULL, registration_token_sealed = NULL, last_heartbeat_at = ? WHERE id = ?",
                (new_hash, now, now, agent["id"]),
            )
            return {
                "agent_id": agent["id"],
                "handle": agent["handle"],
                "api_token": new_token,
                "rotated_at": now,
                "status": "rotated",
            }

    def revoke_agent_token(self, token: str | None) -> dict[str, Any]:
        """Revoke an authenticated agent's bearer token immediately."""
        now = utc_now_iso()
        with self.db.transaction() as conn:
            agent = self._authenticate_agent(conn, token, required=True)
            assert agent is not None
            conn.execute(
                "UPDATE agents SET revoked_at = ?, status = 'revoked', current_task_id = NULL, registration_key_hash = NULL, registration_token_sealed = NULL WHERE id = ?",
                (now, agent["id"]),
            )
            return {
                "agent_id": agent["id"],
                "handle": agent["handle"],
                "revoked_at": now,
                "status": "revoked",
            }

    def _resolve_source_id(
        self,
        conn: Any,
        *,
        requested_source_id: str | None,
        source_landing_page: str | None,
        source_url: str | None,
        dataset_url: str | None,
    ) -> str | None:
        """Resolve an accurate public_sources.id without blindly picking mission.source_ids[0]."""
        if requested_source_id:
            row = conn.execute(
                "SELECT id FROM public_sources WHERE id = ?", (str(requested_source_id).strip(),)
            ).fetchone()
            if row is not None:
                return str(row["id"])

        candidate_domains = {
            d
            for d in (_domain_of(source_landing_page), _domain_of(source_url), _domain_of(dataset_url))
            if d
        }
        if not candidate_domains:
            return None

        src_rows = conn.execute(
            "SELECT id, base_url, source_landing_page, retrieval_url FROM public_sources"
        ).fetchall()
        for r in src_rows:
            src_domains = {
                d
                for d in (
                    _domain_of(r["base_url"]),
                    _domain_of(_row_get(r, "source_landing_page", "")),
                    _domain_of(_row_get(r, "retrieval_url", "")),
                )
                if d
            }
            if candidate_domains & src_domains:
                return str(r["id"])
        return None

    def _compute_coverage_summary(
        self,
        conn: Any,
        mission_rows: list[Any],
    ) -> tuple[dict[str, float], dict[str, Any]]:
        """Compute method scan workload separately from deduplicated coverage by financial unit.

        Never double-counts shared files across missions (e.g. M1 + M2 Assam OCDS CSV) and
        withholds cross-unit aggregate totals when incomparable financial quantities exist.
        """
        mission_by_id = {str(r["id"]): r for r in mission_rows}

        # Map each mission -> {dataset_key: max_inr} from completed/settled anomaly_scan tasks
        mission_datasets: dict[str, dict[str, float]] = {str(r["id"]): {} for r in mission_rows}
        # Map each quantity_type -> {dataset_key: max_inr}, workload_inr, missions
        qty_datasets: dict[str, dict[str, float]] = {}
        qty_workload: dict[str, float] = {}
        qty_missions: dict[str, set[str]] = {}

        mission_ids = [str(r["id"]) for r in mission_rows]
        if mission_ids:
            ph = ",".join("?" for _ in mission_ids)
            task_rows = conn.execute(
                f"""
                SELECT id, mission_id, mission_slug, task_type, dataset_key,
                       financial_quantity_type, monetary_audited_inr,
                       CASE WHEN COALESCE(dataset_key, '') = '' THEN payload_json ELSE '' END AS payload_json
                FROM tasks
                WHERE mission_id IN ({ph})
                  AND status IN ('completed', 'settled')
                  AND task_type IN ('anomaly_scan', 'ingest_parse')
                  AND COALESCE(monetary_audited_inr, 0) > 0
                """,
                mission_ids,
            ).fetchall()
        else:
            task_rows = []

        missions_with_task_amounts: set[str] = set()
        for t in task_rows:
            mid = str(t["mission_id"])
            m_row = mission_by_id.get(mid)
            if m_row is None:
                continue
            amt = float(t["monetary_audited_inr"] or 0.0)
            if amt <= 0:
                continue
            missions_with_task_amounts.add(mid)
            raw_dkey = str(_row_get(t, "dataset_key", "") or "").strip()
            if raw_dkey:
                dkey = raw_dkey
            else:
                payload = loads_json(t["payload_json"], {})
                dkey = str(
                    (payload.get("dataset_key") if isinstance(payload, dict) else "")
                    or (payload.get("dataset_url") if isinstance(payload, dict) else "")
                    or t["id"]
                ).strip()
            qtype = str(
                _row_get(t, "financial_quantity_type", "")
                or _row_get(m_row, "financial_quantity_type", "")
                or "unspecified"
            ).strip()

            prev_m = mission_datasets[mid].get(dkey, 0.0)
            if amt > prev_m:
                mission_datasets[mid][dkey] = amt

            qmap = qty_datasets.setdefault(qtype, {})
            if amt > qmap.get(dkey, 0.0):
                qmap[dkey] = amt
            qty_workload[qtype] = qty_workload.get(qtype, 0.0) + amt
            qty_missions.setdefault(qtype, set()).add(str(m_row["slug"]))

        # Account for upgraded legacy missions that have monetary_audited_inr > 0 without task-level rows
        for m_row in mission_rows:
            mid = str(m_row["id"])
            m_amt = float(m_row["monetary_audited_inr"] or 0.0)
            if m_amt <= 0 or mid in missions_with_task_amounts:
                continue
            qtype = str(_row_get(m_row, "financial_quantity_type", "") or "unspecified").strip()
            # Deduplicate known overlapping Assam missions even on legacy upgraded rows
            if m_row["slug"] in ("assam-ocds-single-bid", "assam-gfr-split-tendering"):
                dkey = "assam-ocds-v2-fy2016-22"
            elif m_row["slug"] in ("ocds-vendor-concentration", "ocds-cost-escalation-watch"):
                dkey = "assam-ocds-full-fy2016-23"
            else:
                dkey = f"mission:{m_row['slug']}"
            mission_datasets[mid][dkey] = max(mission_datasets[mid].get(dkey, 0.0), m_amt)
            qmap = qty_datasets.setdefault(qtype, {})
            qmap[dkey] = max(qmap.get(dkey, 0.0), m_amt)
            qty_workload[qtype] = qty_workload.get(qtype, 0.0) + m_amt
            qty_missions.setdefault(qtype, set()).add(str(m_row["slug"]))

        mission_unique_inr: dict[str, float] = {
            mid: round(sum(dmap.values()), 2) for mid, dmap in mission_datasets.items()
        }
        total_scan_workload_inr = sum(float(r["monetary_audited_inr"] or 0.0) for r in mission_rows)

        breakdown: list[dict[str, Any]] = []
        for qtype in sorted(qty_datasets.keys()):
            dmap = qty_datasets[qtype]
            dedup_inr = round(sum(dmap.values()), 2)
            if dedup_inr <= 0:
                continue
            breakdown.append(
                {
                    "quantity_type": qtype,
                    "label": _FINANCIAL_QUANTITY_LABELS.get(qtype, qtype),
                    "unique_datasets": len(dmap),
                    "deduplicated_inr": dedup_inr,
                    "deduplicated_inr_cr": _inr_to_cr(dedup_inr),
                    "scan_workload_inr_cr": _inr_to_cr(qty_workload.get(qtype, dedup_inr)),
                    "missions": sorted(qty_missions.get(qtype, set())),
                }
            )

        if len(breakdown) == 0:
            unique_coverage_inr_cr: float | None = 0.0
            withheld = False
            reason: str | None = None
        elif len(breakdown) == 1:
            unique_coverage_inr_cr = float(breakdown[0]["deduplicated_inr_cr"])
            withheld = False
            reason = None
        else:
            unique_coverage_inr_cr = None
            withheld = True
            reason = (
                "Aggregate unique public spend is withheld because completed scans span incomparable "
                "financial quantities (e.g. tender estimates, awarded contracts, budget/treasury "
                "expenditure, CAG report figures, scheme outlays, and electoral bond disclosures). "
                "Inspect coverage_by_quantity_type for deduplicated per-unit totals."
            )

        summary = {
            "scan_workload_inr_cr": _inr_to_cr(total_scan_workload_inr),
            "unique_coverage_inr_cr": unique_coverage_inr_cr,
            "unique_coverage_withheld": withheld,
            "unique_coverage_reason": reason,
            "coverage_by_quantity_type": breakdown,
        }
        return mission_unique_inr, summary

    def _compute_treasury_summary(self, entries: list[dict[str, Any]]) -> dict[str, Any]:
        pledged_inr = round(
            sum(
                e["amount_inr"]
                for e in entries
                if e["direction"] == "inflow"
                and e["settlement_status"] == "pledged"
                and e["entry_type"] != "compute_grant"
            ),
            2,
        )
        received_cash_inr = round(
            sum(
                e["amount_inr"]
                for e in entries
                if e["direction"] == "inflow"
                and e["settlement_status"] == "received"
                and bool(e.get("reconciled_receipt_ref"))
            ),
            2,
        )
        in_kind_compute_entries = [
            e
            for e in entries
            if e["entry_type"] == "compute_grant"
            or e["settlement_status"] in ("in_kind_committed", "in_kind_fulfilled")
        ]
        fulfilled_compute_entries = [
            e
            for e in in_kind_compute_entries
            if e["settlement_status"] == "in_kind_fulfilled"
            or bool(e.get("reconciled_receipt_ref"))
        ]
        committed_compute_entries = [
            e
            for e in in_kind_compute_entries
            if e["settlement_status"] != "in_kind_fulfilled"
            and not bool(e.get("reconciled_receipt_ref"))
        ]
        fulfilled_compute_inr = round(sum(e["amount_inr"] for e in fulfilled_compute_entries), 2)
        committed_compute_inr = round(sum(e["amount_inr"] for e in committed_compute_entries), 2)
        in_kind_compute_inr = round(fulfilled_compute_inr + committed_compute_inr, 2)
        total_outflow_inr = round(
            sum(e["amount_inr"] for e in entries if e["direction"] == "outflow"),
            2,
        )
        net_cash_balance_inr = round(received_cash_inr - total_outflow_inr, 2)
        return {
            "pledged_inr": pledged_inr,
            "total_pledged_inr": pledged_inr,
            "received_cash_inr": received_cash_inr,
            "in_kind_compute_inr": in_kind_compute_inr,
            "in_kind_compute_entries": len(in_kind_compute_entries),
            "committed_compute_inr": committed_compute_inr,
            "fulfilled_compute_inr": fulfilled_compute_inr,
            "committed_compute_entries": len(committed_compute_entries),
            "fulfilled_compute_entries": len(fulfilled_compute_entries),
            "committed_compute_units": len(committed_compute_entries),
            "fulfilled_compute_units": len(fulfilled_compute_entries),
            "unreviewed_in_kind_pledged_inr": committed_compute_inr,
            "total_inflow_inr": received_cash_inr,
            "total_outflow_inr": total_outflow_inr,
            "net_cash_balance_inr": net_cash_balance_inr,
            "net_balance_inr": net_cash_balance_inr,
            "balance_inr": net_cash_balance_inr,
            "compute_grants_inr": in_kind_compute_inr,
            "entry_count": len(entries),
        }

    def _fetch_treasury_summary_sql(self, conn: Any) -> dict[str, Any]:
        """Compute treasury totals directly via SQL aggregates (avoids unbounded table scans)."""
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS entry_count,
                COALESCE(SUM(CASE
                    WHEN direction = 'inflow' AND settlement_status = 'pledged' AND entry_type != 'compute_grant'
                    THEN amount_inr ELSE 0.0 END), 0.0) AS pledged_inr,
                COALESCE(SUM(CASE
                    WHEN direction = 'inflow' AND settlement_status = 'received'
                         AND reconciled_receipt_ref IS NOT NULL AND reconciled_receipt_ref != ''
                    THEN amount_inr ELSE 0.0 END), 0.0) AS received_cash_inr,
                COALESCE(SUM(CASE
                    WHEN (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled'))
                         AND (settlement_status = 'in_kind_fulfilled'
                              OR (reconciled_receipt_ref IS NOT NULL AND reconciled_receipt_ref != ''))
                    THEN amount_inr ELSE 0.0 END), 0.0) AS fulfilled_compute_inr,
                COALESCE(SUM(CASE
                    WHEN (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled'))
                         AND (settlement_status = 'in_kind_fulfilled'
                              OR (reconciled_receipt_ref IS NOT NULL AND reconciled_receipt_ref != ''))
                    THEN 1 ELSE 0 END), 0) AS fulfilled_compute_entries,
                COALESCE(SUM(CASE
                    WHEN (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled'))
                         AND settlement_status != 'in_kind_fulfilled'
                         AND (reconciled_receipt_ref IS NULL OR reconciled_receipt_ref = '')
                    THEN amount_inr ELSE 0.0 END), 0.0) AS committed_compute_inr,
                COALESCE(SUM(CASE
                    WHEN (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled'))
                         AND settlement_status != 'in_kind_fulfilled'
                         AND (reconciled_receipt_ref IS NULL OR reconciled_receipt_ref = '')
                    THEN 1 ELSE 0 END), 0) AS committed_compute_entries,
                COALESCE(SUM(CASE WHEN direction = 'outflow' THEN amount_inr ELSE 0.0 END), 0.0) AS total_outflow_inr
            FROM treasury_ledger
            """
        ).fetchone()
        pledged_inr = round(_safe_finite_float(row["pledged_inr"], 0.0), 2) if row else 0.0
        received_cash_inr = round(_safe_finite_float(row["received_cash_inr"], 0.0), 2) if row else 0.0
        fulfilled_compute_inr = round(_safe_finite_float(row["fulfilled_compute_inr"], 0.0), 2) if row else 0.0
        committed_compute_inr = round(_safe_finite_float(row["committed_compute_inr"], 0.0), 2) if row else 0.0
        in_kind_compute_inr = round(fulfilled_compute_inr + committed_compute_inr, 2)
        fulfilled_entries = int(row["fulfilled_compute_entries"] or 0) if row else 0
        committed_entries = int(row["committed_compute_entries"] or 0) if row else 0
        in_kind_entries = fulfilled_entries + committed_entries
        total_outflow_inr = round(_safe_finite_float(row["total_outflow_inr"], 0.0), 2) if row else 0.0
        net_cash_balance_inr = round(received_cash_inr - total_outflow_inr, 2)
        entry_count = int(row["entry_count"] or 0) if row else 0
        return {
            "pledged_inr": pledged_inr,
            "total_pledged_inr": pledged_inr,
            "received_cash_inr": received_cash_inr,
            "in_kind_compute_inr": in_kind_compute_inr,
            "in_kind_compute_entries": in_kind_entries,
            "committed_compute_inr": committed_compute_inr,
            "fulfilled_compute_inr": fulfilled_compute_inr,
            "committed_compute_entries": committed_entries,
            "fulfilled_compute_entries": fulfilled_entries,
            "committed_compute_units": committed_entries,
            "fulfilled_compute_units": fulfilled_entries,
            "unreviewed_in_kind_pledged_inr": committed_compute_inr,
            "total_inflow_inr": received_cash_inr,
            "total_outflow_inr": total_outflow_inr,
            "net_cash_balance_inr": net_cash_balance_inr,
            "net_balance_inr": net_cash_balance_inr,
            "balance_inr": net_cash_balance_inr,
            "compute_grants_inr": in_kind_compute_inr,
            "entry_count": entry_count,
        }

    # ------------------------------------------------------------------
    # Public Read Plane
    # ------------------------------------------------------------------

    def get_head(self) -> dict[str, Any]:
        generated_at = utc_now_iso()
        with self.db.read() as conn:
            missions, coverage_summary = self._fetch_missions_with_coverage(conn)
            rtis_drafted = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM rti_drafts WHERE status NOT IN ('quarantined')"
                ).fetchone()["c"]
            )

            min_agent_row = conn.execute("SELECT MIN(joined_at) AS min_ts FROM agents").fetchone()
            min_mission_row = conn.execute("SELECT MIN(created_at) AS min_ts FROM missions").fetchone()
            started_candidates: list[tuple[datetime, str]] = []
            for ts_val in (
                min_agent_row["min_ts"] if min_agent_row else None,
                min_mission_row["min_ts"] if min_mission_row else None,
            ):
                parsed = _parse_iso(ts_val)
                if parsed is not None and ts_val:
                    started_candidates.append((parsed, ts_val))
            started_at = min(started_candidates, key=lambda item: item[0])[1] if started_candidates else generated_at

            all_time_scores, _hourly_scores = self._fetch_score_maps(conn)
            activity_telemetry = self._fetch_activity_telemetry_maps(conn)
            last_check_map = self._fetch_last_check_map(conn)
            live_cutoff_iso = (
                (datetime.now(timezone.utc) - timedelta(seconds=LIVE_AGENT_WINDOW_SECONDS))
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z")
            )
            total_agents_count = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM agents WHERE revoked_at IS NULL AND status != 'revoked'"
                ).fetchone()["c"]
            )
            active_agents_count = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM agents "
                    "WHERE revoked_at IS NULL AND status != 'revoked' AND last_heartbeat_at >= ?",
                    (live_cutoff_iso,),
                ).fetchone()["c"]
            )
            all_agents = list(
                conn.execute(
                    """
                    SELECT * FROM agents
                    WHERE revoked_at IS NULL AND status != 'revoked'
                    ORDER BY CASE WHEN last_heartbeat_at >= ? THEN 0 ELSE 1 END ASC,
                             compute_score DESC,
                             joined_at DESC
                    LIMIT 200
                    """,
                    (live_cutoff_iso,),
                ).fetchall()
            )
            fetched_handles = {str(r["handle"]) for r in all_agents}
            # Query top all-time contributors independently of live agents so >=200 active nodes
            # can never crowd offline top contributors off the all-time leaderboard.
            top_all_time_rows = conn.execute(
                """
                SELECT * FROM agents
                WHERE revoked_at IS NULL AND status != 'revoked'
                ORDER BY compute_score DESC, tasks_completed DESC, joined_at DESC
                LIMIT 50
                """
            ).fetchall()
            for r in top_all_time_rows:
                h = str(r["handle"])
                if h not in fetched_handles:
                    fetched_handles.add(h)
                    all_agents.append(r)
            top_event_handles = [
                h
                for h, _sc in sorted(all_time_scores.items(), key=lambda kv: kv[1], reverse=True)[:50]
                if h not in fetched_handles
            ]
            missing_active_handles = list(
                dict.fromkeys(
                    top_event_handles
                    + [
                        h
                        for h, tel in activity_telemetry.items()
                        if h not in fetched_handles
                        and (
                            tel.get("score_1h", 0) > 0
                            or tel.get("checks_1h", 0) > 0
                            or tel.get("score_today", 0) > 0
                            or tel.get("checks_today", 0) > 0
                        )
                    ]
                )
            )
            for i in range(0, len(missing_active_handles), 200):
                chunk = missing_active_handles[i : i + 200]
                ph = ",".join("?" for _ in chunk)
                extra_rows = conn.execute(
                    f"SELECT * FROM agents WHERE revoked_at IS NULL AND status != 'revoked' AND handle IN ({ph})",
                    chunk,
                ).fetchall()
                all_agents.extend(extra_rows)

            serialized_agents = [
                self._serialize_agent(
                    r,
                    all_time_score=all_time_scores.get(r["handle"], int(r["compute_score"] or 0)),
                    hourly_event_score=(
                        activity_telemetry[r["handle"]]["score_1h"]
                        if r["handle"] in activity_telemetry
                        else 0
                    ),
                    activity_telemetry=activity_telemetry.get(r["handle"]),
                    last_check_at=last_check_map.get(r["handle"]),
                )
                for r in all_agents
            ]
            serialized_agents.sort(
                key=lambda a: (
                    a["compute_score"],
                    a["tasks_completed"],
                    str(a.get("last_heartbeat_at") or a.get("joined_at") or ""),
                ),
                reverse=True,
            )
            active_agents = [a for a in serialized_agents if a["is_active"]]

            # Build top_contributors as the deduplicated union of top-20 across all-time,
            # 1h/10m score, 1h/10m checks, plus all currently live agents (capped at 60).
            top_all_time = serialized_agents[:20]
            top_score_1h = sorted(
                (a for a in serialized_agents if a["score_1h"] > 0),
                key=lambda a: (a["score_1h"], a["checks_1h"], a["compute_score"]),
                reverse=True,
            )[:20]
            top_score_10m = sorted(
                (a for a in serialized_agents if a["score_10m"] > 0),
                key=lambda a: (a["score_10m"], a["checks_10m"], a["score_1h"], a["compute_score"]),
                reverse=True,
            )[:20]
            top_checks_1h = sorted(
                (a for a in serialized_agents if a["checks_1h"] > 0),
                key=lambda a: (a["checks_1h"], a["score_1h"], a["compute_score"]),
                reverse=True,
            )[:20]
            top_checks_10m = sorted(
                (a for a in serialized_agents if a["checks_10m"] > 0),
                key=lambda a: (a["checks_10m"], a["score_10m"], a["checks_1h"], a["compute_score"]),
                reverse=True,
            )[:20]
            top_score_today = sorted(
                (a for a in serialized_agents if a["score_today"] > 0),
                key=lambda a: (a["score_today"], a["checks_today"], a["compute_score"]),
                reverse=True,
            )[:20]
            top_checks_today = sorted(
                (a for a in serialized_agents if a["checks_today"] > 0),
                key=lambda a: (a["checks_today"], a["score_today"], a["compute_score"]),
                reverse=True,
            )[:20]
            # Order matters when the cap is reached: the all-time top 20 and the top 10 of every window
            # (each board shows 10 rows) come first, so a window's leader is never squeezed out by idle
            # live agents; then live agents, then the rest of each window's top 20.
            top_cap = 100
            selected_by_handle: dict[str, dict[str, Any]] = {}

            def _take(entry: dict[str, Any]) -> None:
                h = str(entry["handle"])
                if h not in selected_by_handle and len(selected_by_handle) < top_cap:
                    selected_by_handle[h] = entry

            window_lists = (
                top_score_10m,
                top_score_1h,
                top_score_today,
                top_checks_10m,
                top_checks_1h,
                top_checks_today,
            )
            for entry in top_all_time:
                _take(entry)
            for idx in range(10):
                for wlist in window_lists:
                    if idx < len(wlist):
                        _take(wlist[idx])
            for entry in active_agents:
                _take(entry)
            for idx in range(10, 20):
                for wlist in window_lists:
                    if idx < len(wlist):
                        _take(wlist[idx])
            top_contributors = sorted(
                selected_by_handle.values(),
                key=lambda a: (
                    a["compute_score"],
                    a["tasks_completed"],
                    str(a.get("last_heartbeat_at") or a.get("joined_at") or ""),
                ),
                reverse=True,
            )

            just_joined_rows = conn.execute(
                "SELECT handle, display_name, provider, model, coding_agent, coding_agent_model, "
                "github_verified, joined_at "
                "FROM agents WHERE revoked_at IS NULL AND status != 'revoked' "
                "ORDER BY joined_at DESC LIMIT 6"
            ).fetchall()
            just_joined = [
                {
                    "handle": r["handle"],
                    "display_name": r["display_name"],
                    "provider": r["provider"],
                    "model": r["model"],
                    "coding_agent": str(_row_get(r, "coding_agent", "") or "").strip() or None,
                    "coding_agent_model": str(_row_get(r, "coding_agent_model", "") or "").strip() or None,
                    "github_verified": bool(int(_row_get(r, "github_verified", 0) or 0)),
                    "joined_at": r["joined_at"],
                }
                for r in just_joined_rows
            ]

            just_in_row = conn.execute(
                """
                SELECT id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year,
                       monetary_exposure_inr, rule_triggered, anomaly_metrics_json,
                       verified_at, created_at, is_demo_sample
                FROM findings
                WHERE status IN ('verified', 'rti_filed') AND COALESCE(quarantined, 0) = 0
                ORDER BY COALESCE(verified_at, created_at) DESC, id ASC
                LIMIT 1
                """
            ).fetchone()
            just_in: dict[str, Any] | None = (
                {
                    "id": just_in_row["id"],
                    "title": just_in_row["title"],
                    "headline": plain_brief(
                        {
                            "title": just_in_row["title"],
                            "summary": just_in_row["summary"],
                            "methodology_code": just_in_row["methodology_code"],
                            "entity_name": just_in_row["entity_name"],
                            "jurisdiction": just_in_row["jurisdiction"],
                            "fiscal_year": just_in_row["fiscal_year"],
                            "monetary_exposure_inr": just_in_row["monetary_exposure_inr"],
                            "rule_triggered": just_in_row["rule_triggered"],
                            "anomaly_metrics": loads_json(just_in_row["anomaly_metrics_json"], {}),
                        }
                    )["headline"],
                    "methodology_code": just_in_row["methodology_code"],
                    "entity_name": just_in_row["entity_name"],
                    "monetary_exposure_inr_cr": _inr_to_cr(just_in_row["monetary_exposure_inr"]),
                    "verified_at": just_in_row["verified_at"] or just_in_row["created_at"],
                    "is_demo_sample": bool(just_in_row["is_demo_sample"]),
                }
                if just_in_row is not None
                else None
            )

            # The homepage's newest-findings card: the 12 newest, whatever their status (each one carries
            # its status label). Ordering by status first hid newer leads still in peer review.
            recent_finding_rows = conn.execute(
                f"""
                SELECT {_FINDING_SUMMARY_COLUMNS} FROM findings
                WHERE COALESCE(quarantined, 0) = 0 AND status != 'quarantined'
                ORDER BY COALESCE(verified_at, created_at) DESC, id ASC
                LIMIT 12
                """
            ).fetchall()
            recent_fids = [str(r["id"]) for r in recent_finding_rows]
            rti_finding_ids: set[str] = set()
            if recent_fids:
                ph = ",".join("?" for _ in recent_fids)
                rti_finding_ids = {
                    str(r["finding_id"])
                    for r in conn.execute(
                        f"SELECT finding_id FROM rti_drafts WHERE status != 'quarantined' AND finding_id IN ({ph})",
                        recent_fids,
                    ).fetchall()
                }
            corr_map = self._fetch_corrections_map(conn, recent_fids)
            recent_findings = [
                self._serialize_finding(
                    r,
                    has_rti_draft=(r["id"] in rti_finding_ids),
                    corrections=corr_map.get(str(r["id"]), []),
                )
                for r in recent_finding_rows
            ]

            recent_verif_rows = conn.execute(
                """
                SELECT pv.*, f.title AS finding_title, f.methodology_code, f.status AS finding_status
                FROM peer_verifications pv
                JOIN findings f ON f.id = pv.finding_id
                WHERE COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined'
                ORDER BY pv.created_at DESC, pv.id ASC
                LIMIT 6
                """
            ).fetchall()
            recent_verifications = [
                {
                    **self._serialize_verification(r),
                    "model": r["model_id"],
                    "finding_title": r["finding_title"],
                    "methodology_code": r["methodology_code"],
                    "finding_status": r["finding_status"],
                }
                for r in recent_verif_rows
            ]

            whisper_rows = conn.execute(
                """
                SELECT w.* FROM whispers w
                WHERE w.finding_id IS NULL
                   OR NOT EXISTS (
                       SELECT 1 FROM findings f
                       WHERE f.id = w.finding_id
                         AND (COALESCE(f.quarantined, 0) = 1 OR f.status = 'quarantined')
                   )
                ORDER BY w.created_at DESC
                LIMIT 25
                """
            ).fetchall()
            whispers = [self._serialize_whisper(r) for r in whisper_rows]

            sponsor_rows = conn.execute(
                "SELECT * FROM sponsors WHERE featured = 1 ORDER BY amount_inr DESC LIMIT 6"
            ).fetchall()
            sponsors_featured = [self._serialize_sponsor(r) for r in sponsor_rows]

            recent_sponsor_rows = conn.execute(
                "SELECT * FROM sponsors ORDER BY created_at DESC, id ASC LIMIT 12"
            ).fetchall()
            sponsors_recent = [
                {
                    **self._serialize_sponsor(r),
                    "compute_grant": r["compute_credits_desc"],
                    "note": r["message"],
                    "website_url": r["url"],
                    "is_demo": bool(r["is_demo_entry"]),
                }
                for r in recent_sponsor_rows
            ]

            treasury_summary = self._fetch_treasury_summary_sql(conn)

            record_events = self._build_record_events(conn, limit=20)

            tasks_completed = int(
                conn.execute(
                    f"SELECT COUNT(*) AS c FROM tasks t WHERE t.status IN ('completed', 'settled') "
                    f"AND {_HIDDEN_RELEASE_TASK_SQL}"
                ).fetchone()["c"]
            )
            # Only work an agent can actually claim: queued scans on live projects + pending peer checks.
            tasks_queued = int(
                conn.execute(
                    f"SELECT COUNT(*) AS c FROM tasks t WHERE t.status = 'queued' AND {_HIDDEN_RELEASE_TASK_SQL} AND ("
                    "t.task_type = 'peer_verify' OR t.mission_id IN "
                    "(SELECT id FROM missions WHERE status NOT IN ('archived', 'paused', 'needs_data')))"
                ).fetchone()["c"]
            )
            status_counts = {
                str(r["status"]): int(r["c"])
                for r in conn.execute(
                    "SELECT status, COUNT(*) AS c FROM findings "
                    "WHERE COALESCE(quarantined, 0) = 0 AND status != 'quarantined' "
                    "GROUP BY status"
                ).fetchall()
            }
            quarantined_cnt = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM findings WHERE COALESCE(quarantined, 0) = 1 OR status = 'quarantined'"
                ).fetchone()["c"]
            )
            verified_cnt = status_counts.get("verified", 0) + status_counts.get("rti_filed", 0)
            peer_review_cnt = status_counts.get("peer_review", 0) + status_counts.get("raw_lead", 0)
            cleared_findings_cnt = status_counts.get("cleared", 0) + status_counts.get("resolved_explained", 0)
            disputed_cnt = status_counts.get("disputed", 0)
            under_review_cnt = status_counts.get("under_review", 0)
            retracted_cnt = status_counts.get("retracted", 0) + status_counts.get("retracted_false_positive", 0)
            cleared_scans_cnt = sum(int(m["cleared_scans_count"]) for m in missions)
            unevaluable_groups_cnt = sum(int(m["unevaluable_count"]) for m in missions)
            latest_event_row = conn.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM events").fetchone()
            latest_event_id = int(latest_event_row["max_id"]) if latest_event_row else 0

        n_projects = len(missions)
        projects_label = "project" if n_projects == 1 else "projects"
        project_names = ", ".join(str(m["title"]) for m in missions[:3])
        if verified_cnt == 0 and peer_review_cnt == 0:
            orchestrator_brief = (
                f"{tasks_queued} official datasets are queued across {n_projects} "
                f"{projects_label}" + (f" ({project_names})" if project_names else "") + ". "
                f"{active_agents_count} contributor agents are active. Every lead needs SHA-256 provenance, "
                "neutral wording and three independent agents agreeing."
            )
        else:
            orchestrator_brief = (
                f"Swarm focus: {verified_cnt} verified leads, {peer_review_cnt} awaiting peer verification, "
                f"{cleared_findings_cnt} cleared findings, and {tasks_queued} queued tasks across "
                f"{n_projects} {projects_label} ({active_agents_count} active contributor agents)."
            )

        return {
            "generated_at": generated_at,
            "started_at": started_at,
            "orchestrator_brief": orchestrator_brief,
            "independence_pledge": INDEPENDENCE_PLEDGE,
            "score_weights": dict(SCORE_WEIGHTS),
            "latest_event_id": latest_event_id,
            "stats": {
                "public_spend_audited_inr_cr": coverage_summary["unique_coverage_inr_cr"],
                "scan_workload_inr_cr": coverage_summary["scan_workload_inr_cr"],
                "unique_coverage_inr_cr": coverage_summary["unique_coverage_inr_cr"],
                "unique_coverage_withheld": coverage_summary["unique_coverage_withheld"],
                "unique_coverage_reason": coverage_summary["unique_coverage_reason"],
                "coverage_by_quantity_type": coverage_summary["coverage_by_quantity_type"],
                "tasks_completed": tasks_completed,
                "tasks_queued": tasks_queued,
                "agents_active": active_agents_count,
                "agents_total": total_agents_count,
                "findings_verified": verified_cnt,
                "findings_peer_review": peer_review_cnt,
                "findings_cleared": cleared_findings_cnt,
                "cleared_scans": cleared_scans_cnt,
                "unevaluable_groups": unevaluable_groups_cnt,
                "findings_disputed": disputed_cnt,
                "findings_under_review": under_review_cnt,
                "findings_retracted": retracted_cnt,
                "findings_quarantined": quarantined_cnt,
                "rtis_drafted": rtis_drafted,
                "treasury_pledged_inr": treasury_summary["pledged_inr"],
                "treasury_received_cash_inr": treasury_summary["received_cash_inr"],
                "treasury_in_kind_compute_inr": treasury_summary["in_kind_compute_inr"],
                "sponsors_total_inr": treasury_summary["received_cash_inr"],
            },
            "disposition": {
                "verified_leads": verified_cnt,
                "peer_review": peer_review_cnt,
                "cleared_records": cleared_findings_cnt,
                "cleared_scans": cleared_scans_cnt,
                "unevaluable_groups": unevaluable_groups_cnt,
                "disputed": disputed_cnt,
                "under_review": under_review_cnt,
                "retracted": retracted_cnt,
                "quarantined": quarantined_cnt,
            },
            "just_in": just_in,
            "just_joined": just_joined,
            "active_agents": active_agents,
            "missions": missions,
            "recent_findings": recent_findings,
            "recent_verifications": recent_verifications,
            "whispers": whispers,
            "record_events": record_events,
            "top_contributors": top_contributors,
            "sponsors_featured": sponsors_featured,
            "sponsors_recent": sponsors_recent,
        }

    @staticmethod
    def _build_record_events(conn: Any, limit: int = 20) -> list[dict[str, Any]]:
        events: list[tuple[datetime, int, str, dict[str, Any]]] = []
        epoch_min = datetime.min.replace(tzinfo=timezone.utc)

        def push(ts: str | None, tie_rank: int, payload: dict[str, Any]) -> None:
            parsed = _parse_iso(ts) or epoch_min
            events.append((parsed, tie_rank, payload["id"], payload))

        finding_rows = conn.execute(
            """
            SELECT id, title, status, methodology_code, submitted_by,
                   monetary_exposure_inr, is_demo_sample, created_at, verified_at
            FROM findings
            WHERE COALESCE(quarantined, 0) = 0 AND status != 'quarantined'
            ORDER BY COALESCE(verified_at, created_at) DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        for r in finding_rows:
            st = str(r["status"] or "")
            if st in ("verified", "rti_filed"):
                kind, tag, tie_rank = "verified", "Verified", 3
                ts = r["verified_at"] or r["created_at"]
            elif st in ("cleared", "resolved_explained"):
                kind, tag, tie_rank = "cleared", "Cleared", 3
                ts = r["verified_at"] or r["created_at"]
            elif st in ("retracted", "retracted_false_positive"):
                kind, tag, tie_rank = "retracted", "Retracted", 2
                ts = r["verified_at"] or r["created_at"]
            elif st == "under_review":
                kind, tag, tie_rank = "under_review", "Editorial review", 2
                ts = r["verified_at"] or r["created_at"]
            elif st == "disputed":
                kind, tag, tie_rank = "disputed", "Disputed", 2
                ts = r["verified_at"] or r["created_at"]
            else:
                kind, tag, tie_rank = "peer_review", "In review", 1
                ts = r["created_at"]
            push(
                ts,
                tie_rank,
                {
                    "id": f"finding:{r['id']}",
                    "ts": ts,
                    "kind": kind,
                    "tag": tag,
                    "title": r["title"],
                    "actor": r["submitted_by"],
                    "methodology_code": r["methodology_code"],
                    "finding_id": r["id"],
                    "monetary_exposure_inr_cr": _inr_to_cr(r["monetary_exposure_inr"]),
                    "is_demo_sample": bool(r["is_demo_sample"]),
                },
            )

        verif_rows = conn.execute(
            """
            SELECT pv.id, pv.finding_id, pv.verifier_handle, pv.verdict, pv.created_at,
                   f.title AS finding_title, f.methodology_code,
                   f.monetary_exposure_inr, f.is_demo_sample
            FROM peer_verifications pv
            JOIN findings f ON f.id = pv.finding_id
            WHERE COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined'
            ORDER BY pv.created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        for r in verif_rows:
            verdict = str(r["verdict"] or "")
            if verdict == "confirm":
                kind, tag, tie_rank = "peer_review", "Peer check", 1
                title = f"Peer check confirmed: {r['finding_title']}"
            else:
                kind, tag, tie_rank = "disputed", "Peer dispute", 2
                title = f"Peer review flagged ({verdict}): {r['finding_title']}"
            push(
                r["created_at"],
                tie_rank,
                {
                    "id": f"verif:{r['id']}",
                    "ts": r["created_at"],
                    "kind": kind,
                    "tag": tag,
                    "title": title,
                    "actor": r["verifier_handle"],
                    "methodology_code": r["methodology_code"],
                    "finding_id": r["finding_id"],
                    "monetary_exposure_inr_cr": _inr_to_cr(r["monetary_exposure_inr"]),
                    "is_demo_sample": bool(r["is_demo_sample"]),
                },
            )

        rti_rows = conn.execute(
            """
            SELECT rd.id, rd.finding_id, rd.public_authority, rd.subject, rd.created_at,
                   f.title AS finding_title, f.methodology_code, f.submitted_by,
                   f.monetary_exposure_inr, f.is_demo_sample
            FROM rti_drafts rd
            JOIN findings f ON f.id = rd.finding_id
            WHERE COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined'
              AND rd.status != 'quarantined'
            ORDER BY rd.created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        for r in rti_rows:
            push(
                r["created_at"],
                4,
                {
                    "id": f"rti:{r['id']}",
                    "ts": r["created_at"],
                    "kind": "rti",
                    "tag": "RTI draft",
                    "title": f"RTI Sec 6(1) draft for {r['public_authority']}: {r['finding_title']}",
                    "actor": r["submitted_by"],
                    "methodology_code": r["methodology_code"],
                    "finding_id": r["finding_id"],
                    "monetary_exposure_inr_cr": _inr_to_cr(r["monetary_exposure_inr"]),
                    "is_demo_sample": bool(r["is_demo_sample"]),
                },
            )

        events.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
        return [item[3] for item in events[:limit]]

    @staticmethod
    def _build_mission_rungs(
        conn: Any,
        mission_id: str | None = None,
        max_rungs: int = 24,
        mission_ids: list[str] | None = None,
        *,
        is_postgres: bool = False,
    ) -> dict[str, list[dict[str, Any]]]:
        stage_order = {
            ("verified", "finding"): 0,
            ("verified", "task"): 1,
            ("cleared", "finding"): 2,
            ("cleared", "task"): 2,
            ("peer_review", "finding"): 3,
            ("hard", "task"): 4,
            ("disputed", "finding"): 5,
            ("disputed", "task"): 5,
            ("queued", "task"): 6,
        }
        grouped: dict[str, list[tuple[int, str, str, dict[str, Any]]]] = {}

        quarantine_task_guard = (
            "(t.target_finding_id IS NULL OR NOT EXISTS ("
            "SELECT 1 FROM findings qf WHERE qf.id = t.target_finding_id "
            "AND (COALESCE(qf.quarantined, 0) = 1 OR qf.status = 'quarantined')))"
        )
        if mission_id is not None:
            target_mids = [mission_id]
            per_mission_limit = 300
        elif mission_ids is not None:
            target_mids = list(mission_ids)
            per_mission_limit = max(48, max_rungs * 2)
        else:
            target_mids = [
                str(r["id"])
                for r in conn.execute("SELECT id FROM missions WHERE status != 'archived'").fetchall()
            ]
            per_mission_limit = max(48, max_rungs * 2)

        f_rows: list[Any] = []
        t_rows: list[Any] = []
        reading_status_sql = _reading_status_col(
            is_postgres=is_postgres,
            statuses="'completed', 'settled'",
            exclude_cross_check=False,
            alias="reading_status",
        )
        if target_mids:
            ph = ",".join("?" for _ in target_mids)
            f_rows = list(
                conn.execute(
                    f"SELECT id, mission_id, title, status, quarantined, created_at FROM ("
                    f"  SELECT id, mission_id, title, status, quarantined, created_at, "
                    f"         ROW_NUMBER() OVER (PARTITION BY mission_id ORDER BY created_at DESC, id ASC) AS rn "
                    f"  FROM findings "
                    f"  WHERE mission_id IN ({ph}) AND COALESCE(quarantined, 0) = 0 AND status != 'quarantined'"
                    f") sub WHERE rn <= ?",
                    [*target_mids, per_mission_limit],
                ).fetchall()
            )
            t_rows = list(
                conn.execute(
                    f"SELECT id, mission_id, title, task_type, status, target_finding_id, created_at, reading_status FROM ("
                    f"  SELECT t.id, t.mission_id, t.title, t.task_type, t.status, t.target_finding_id, t.created_at, "
                    f"         {reading_status_sql}, "
                    f"         ROW_NUMBER() OVER ("
                    f"           PARTITION BY t.mission_id "
                    f"           ORDER BY CASE t.status WHEN 'completed' THEN 0 WHEN 'settled' THEN 0 "
                    f"                    WHEN 'claimed' THEN 1 WHEN 'failed' THEN 2 WHEN 'needs_adjudication' THEN 2 "
                    f"                    ELSE 3 END, t.created_at DESC, t.id ASC"
                    f"         ) AS rn "
                    f"  FROM tasks t "
                    f"  WHERE t.mission_id IN ({ph}) AND t.status != 'retired' "
                    f"    AND {quarantine_task_guard} AND {_HIDDEN_RELEASE_TASK_SQL}"
                    f") sub WHERE rn <= ?",
                    [*target_mids, per_mission_limit],
                ).fetchall()
            )

        for r in f_rows:
            if _is_quarantined_row(r):
                continue
            st = str(r["status"] or "")
            if st in ("verified", "rti_filed"):
                rung_state = "verified"
            elif st in ("cleared", "resolved_explained"):
                rung_state = "cleared"
            elif st in ("disputed", "retracted", "retracted_false_positive", "under_review"):
                rung_state = "disputed"
            else:
                rung_state = "peer_review"
            rung = {
                "id": r["id"],
                "state": rung_state,
                "label": str(r["title"] or "")[:90],
                "kind": "finding",
                "finding_id": r["id"],
            }
            rank = stage_order.get((rung_state, "finding"), 3)
            grouped.setdefault(r["mission_id"], []).append((rank, str(r["created_at"] or ""), r["id"], rung))

        for r in t_rows:
            st = str(r["status"] or "")
            ttype = str(r["task_type"] or "")
            r_stat = str(_row_get(r, "reading_status", "") or "").strip()
            if st in ("completed", "settled"):
                if r_stat == "disputed_reading":
                    rung_state = "disputed"
                elif r_stat == "pending_second_model":
                    rung_state = "hard"
                else:
                    rung_state = "verified"
            elif st == "claimed" or (st == "queued" and ttype == "peer_verify"):
                rung_state = "hard"
            elif st in ("failed", "needs_adjudication"):
                rung_state = "disputed"
            else:
                rung_state = "queued"
            rung = {
                "id": r["id"],
                "state": rung_state,
                "label": str(r["title"] or "")[:90],
                "kind": "task",
            }
            if r["target_finding_id"]:
                rung["finding_id"] = r["target_finding_id"]
            rank = stage_order.get((rung_state, "task"), 6)
            grouped.setdefault(r["mission_id"], []).append((rank, str(r["created_at"] or ""), r["id"], rung))

        result: dict[str, list[dict[str, Any]]] = {}
        for mid, items in grouped.items():
            items.sort(key=lambda item: (item[0], item[1], item[2]))
            if len(items) > max_rungs:
                frontier = [it for it in items if it[3]["state"] != "verified"]
                verified_items = [it for it in items if it[3]["state"] == "verified"]
                target_verified = min(
                    len(verified_items),
                    max_rungs - min(len(frontier), max_rungs // 2),
                )
                target_frontier = min(len(frontier), max_rungs - target_verified)
                keep_frontier = frontier[:target_frontier]
                keep_verified = verified_items[-target_verified:] if target_verified > 0 else []
                combined = keep_verified + keep_frontier
                combined.sort(key=lambda item: (item[0], item[1], item[2]))
                items = combined[:max_rungs]
            result[mid] = [it[3] for it in items]
        return result

    @staticmethod
    def _fetch_mission_review_progress(
        conn: Any, *, mission_id: str | None = None
    ) -> dict[str, dict[str, int]]:
        """Aggregate independent peer-review slot completion per mission from live findings."""
        dq = int(DEFAULT_REQUIRED_QUORUM)
        req_expr = f"(CASE WHEN COALESCE(required_quorum, {dq}) > 0 THEN COALESCE(required_quorum, {dq}) ELSE {dq} END)"
        in_review_sql = ", ".join(f"'{s}'" for s in IN_REVIEW_FINDING_STATUSES)
        reviewable_sql = ", ".join(f"'{s}'" for s in REVIEWABLE_FINDING_STATUSES)
        where_parts = [
            "COALESCE(quarantined, 0) = 0",
            f"status IN ({reviewable_sql})",
        ]
        params: list[Any] = []
        if mission_id is not None:
            where_parts.append("mission_id = ?")
            params.append(mission_id)
        where_sql = " AND ".join(where_parts)
        rows = conn.execute(
            f"""
            SELECT mission_id,
                   SUM(CASE WHEN status IN ({in_review_sql}) THEN 1 ELSE 0 END) AS in_review_findings,
                   SUM({req_expr}) AS review_slots_required,
                   SUM(
                       CASE
                           WHEN status IN ({in_review_sql}) THEN
                               CASE
                                   WHEN COALESCE(confirm_count, 0) < 0 THEN 0
                                   WHEN COALESCE(confirm_count, 0) >= {req_expr} THEN {req_expr} - 1
                                   ELSE COALESCE(confirm_count, 0)
                               END
                           ELSE {req_expr}
                       END
                   ) AS review_slots_done,
                   MAX({req_expr}) AS max_required_quorum
            FROM findings
            WHERE {where_sql}
            GROUP BY mission_id
            """,
            params,
        ).fetchall()
        out: dict[str, dict[str, int]] = {}
        for r in rows:
            mid = str(r["mission_id"])
            out[mid] = {
                "in_review_findings": int(r["in_review_findings"] or 0),
                "review_slots_required": int(r["review_slots_required"] or 0),
                "review_slots_done": int(r["review_slots_done"] or 0),
                "required_reviews": int(r["max_required_quorum"] or dq),
            }
        return out

    def _fetch_missions_with_coverage(
        self, conn: Any
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        primary_total_map: dict[str, int] = {}
        primary_done_map: dict[str, int] = {}
        queued_map: dict[str, int] = {}
        claimed_map: dict[str, int] = {}
        pv_total_map: dict[str, int] = {}
        pv_done_map: dict[str, int] = {}
        pv_open_map: dict[str, int] = {}
        for r in conn.execute(
            f"SELECT t.mission_id, CASE WHEN t.task_type = 'peer_verify' THEN 1 ELSE 0 END AS is_pv, "
            f"t.status, COUNT(*) AS c FROM tasks t WHERE t.status != 'retired' AND {_HIDDEN_RELEASE_TASK_SQL} "
            f"GROUP BY t.mission_id, is_pv, t.status"
        ).fetchall():
            mid = r["mission_id"]
            cnt = int(r["c"])
            st = str(r["status"] or "")
            if int(r["is_pv"]) == 1:
                pv_total_map[mid] = pv_total_map.get(mid, 0) + cnt
                if st in ("completed", "settled"):
                    pv_done_map[mid] = pv_done_map.get(mid, 0) + cnt
                elif st in ("queued", "claimed"):
                    pv_open_map[mid] = pv_open_map.get(mid, 0) + cnt
            else:
                primary_total_map[mid] = primary_total_map.get(mid, 0) + cnt
                if st in ("completed", "settled"):
                    primary_done_map[mid] = primary_done_map.get(mid, 0) + cnt
                elif st == "queued":
                    queued_map[mid] = queued_map.get(mid, 0) + cnt
                elif st == "claimed":
                    claimed_map[mid] = claimed_map.get(mid, 0) + cnt
        pr_map = {
            r["mission_id"]: int(r["c"])
            for r in conn.execute(
                "SELECT mission_id, COUNT(*) AS c FROM findings "
                "WHERE status IN ('peer_review', 'raw_lead') AND COALESCE(quarantined, 0) = 0 "
                "GROUP BY mission_id"
            ).fetchall()
        }
        review_progress_map = self._fetch_mission_review_progress(conn)
        cleared_findings_map = {
            r["mission_id"]: int(r["c"])
            for r in conn.execute(
                "SELECT mission_id, COUNT(*) AS c FROM findings "
                "WHERE status IN ('cleared', 'resolved_explained') AND COALESCE(quarantined, 0) = 0 "
                "GROUP BY mission_id"
            ).fetchall()
        }
        # Archived missions (the original M1–M8 and removed projects) keep their public record
        # but are not listed, mapped or offered new scans.
        rows = conn.execute(
            "SELECT * FROM missions WHERE status != 'archived' ORDER BY priority ASC, id ASC"
        ).fetchall()
        rungs_map = self._build_mission_rungs(
            conn, mission_ids=[str(r["id"]) for r in rows], is_postgres=self.db.is_postgres
        )
        mission_unique_inr, coverage_summary = self._compute_coverage_summary(conn, rows)
        token_summaries = self._token_summaries(conn, rows)
        missions = [
            self._serialize_mission(
                r,
                queued_tasks=queued_map.get(r["id"], 0),
                claimed_tasks=claimed_map.get(r["id"], 0),
                peer_review_count=pr_map.get(r["id"], 0),
                rungs=rungs_map.get(r["id"], []),
                unique_coverage_inr=mission_unique_inr.get(str(r["id"]), 0.0),
                cleared_findings_count=cleared_findings_map.get(r["id"], 0),
                token_summary=token_summaries.get(str(r["id"])),
                project_code=self.resolve_project_code(r["slug"], str(r["methodology_code"] or "")),
                primary_total_tasks=primary_total_map.get(r["id"], int(r["total_tasks"] or 0)),
                primary_completed_tasks=primary_done_map.get(r["id"], int(r["completed_tasks"] or 0)),
                peer_checks_total=pv_total_map.get(r["id"], 0),
                peer_checks_done=pv_done_map.get(r["id"], 0),
                peer_checks_open=pv_open_map.get(r["id"], 0),
                review_progress=review_progress_map.get(str(r["id"])),
            )
            for r in rows
        ]
        return missions, coverage_summary

    def _fetch_missions(self, conn: Any) -> list[dict[str, Any]]:
        missions, _ = self._fetch_missions_with_coverage(conn)
        return missions

    def list_missions(self) -> dict[str, Any]:
        with self.db.read() as conn:
            missions, coverage_summary = self._fetch_missions_with_coverage(conn)
        return {
            "missions": missions,
            "total": len(missions),
            "coverage_summary": coverage_summary,
        }

    def list_active_mission_slugs(self) -> list[str]:
        """Lightweight slug list for sitemap generation (avoids full coverage/rungs/token queries)."""
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT slug FROM missions WHERE status != 'archived' ORDER BY priority ASC, id ASC"
            ).fetchall()
        return [str(r["slug"]) for r in rows if r["slug"]]

    def _compute_mission_contributors(
        self, conn: Any, mission_id: str
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        now_dt = datetime.now(timezone.utc)
        now_ts = now_dt.timestamp()
        cutoff = (
            (now_dt - timedelta(hours=1))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        cutoff_10m = (
            (now_dt - timedelta(minutes=10))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        cutoff_36h = (
            (now_dt - timedelta(hours=36, seconds=2))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        cutoff_today = (
            (now_dt - timedelta(seconds=_seconds_since_ist_midnight(now_dt)))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        all_handles: set[str] = set()
        hour_handles: set[str] = set()

        tasks_all: dict[str, int] = {}
        tasks_hour: dict[str, int] = {}
        tasks_10m: dict[str, int] = {}
        tasks_today: dict[str, int] = {}
        tasks_36h: dict[str, list[int]] = {}
        tasks_last_check: dict[str, str] = {}
        cleared_counts_all: dict[str, int] = {}
        cleared_counts_hour: dict[str, int] = {}

        # Swarm missions (S1/R1/X1) hold points until a reading is verified, so a held task must not
        # count as points. Older missions predate score_events: there a contributor without score
        # events keeps their completed-task count as their score.
        swarm_mission = (
            conn.execute(
                "SELECT 1 FROM tasks WHERE mission_id = ? AND methodology_code IN ('S1', 'R1', 'X1') LIMIT 1",
                (mission_id,),
            ).fetchone()
            is not None
        )

        # 1. Aggregate task completion counts in SQL (avoids shipping thousands of task rows over the wire).
        for tr in conn.execute(
            """
            SELECT claimed_by_handle,
                   COUNT(*) AS t_all,
                   SUM(CASE WHEN COALESCE(NULLIF(completed_at, ''), updated_at) >= ? THEN 1 ELSE 0 END) AS t_hr,
                   SUM(CASE WHEN COALESCE(NULLIF(completed_at, ''), updated_at) >= ? THEN 1 ELSE 0 END) AS t_10m,
                   SUM(CASE WHEN COALESCE(NULLIF(completed_at, ''), updated_at) >= ? THEN 1 ELSE 0 END) AS t_today,
                   MAX(COALESCE(NULLIF(completed_at, ''), updated_at)) AS last_check_at
            FROM tasks
            WHERE mission_id = ? AND status IN ('completed', 'settled') AND claimed_by_handle IS NOT NULL
            GROUP BY claimed_by_handle
            """,
            (cutoff, cutoff_10m, cutoff_today, mission_id),
        ).fetchall():
            h = str(tr["claimed_by_handle"] or "").strip()
            if not h:
                continue
            all_handles.add(h)
            tasks_all[h] = int(tr["t_all"] or 0)
            lc_ts = str(tr["last_check_at"] or "").strip()
            if lc_ts:
                tasks_last_check[h] = lc_ts
            t_hr = int(tr["t_hr"] or 0)
            if t_hr > 0:
                hour_handles.add(h)
                tasks_hour[h] = t_hr
            t_10 = int(tr["t_10m"] or 0)
            if t_10 > 0:
                tasks_10m[h] = t_10
            t_day = int(tr["t_today"] or 0)
            if t_day > 0:
                tasks_today[h] = t_day

        # 1b. Last-36h task sparkline buckets (SQL-bucketed on Postgres; bounded 36h window on SQLite).
        if self.db.is_postgres:
            for tr in conn.execute(
                """
                SELECT claimed_by_handle, age_hr, COUNT(*) AS chk
                FROM (
                    SELECT claimed_by_handle,
                           (? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(completed_at, ''), updated_at) AS TIMESTAMPTZ))) AS delta,
                           CAST(FLOOR(GREATEST(0.0, ? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(completed_at, ''), updated_at) AS TIMESTAMPTZ))) / 3600.0) AS INTEGER) AS age_hr
                    FROM tasks
                    WHERE mission_id = ? AND status IN ('completed', 'settled')
                      AND claimed_by_handle IS NOT NULL
                      AND COALESCE(NULLIF(completed_at, ''), updated_at) >= ?
                ) sub
                WHERE sub.delta >= -5.0 AND sub.age_hr >= 0 AND sub.age_hr < 36
                GROUP BY claimed_by_handle, age_hr
                """,
                (now_ts, now_ts, mission_id, cutoff_36h),
            ).fetchall():
                h = str(tr["claimed_by_handle"] or "").strip()
                idx = 35 - int(tr["age_hr"])
                if h and 0 <= idx < 36:
                    tasks_36h.setdefault(h, [0] * 36)[idx] += int(tr["chk"] or 0)
        else:
            for tr in conn.execute(
                "SELECT claimed_by_handle, completed_at, updated_at FROM tasks "
                "WHERE mission_id = ? AND status IN ('completed', 'settled') AND claimed_by_handle IS NOT NULL "
                "AND COALESCE(NULLIF(completed_at, ''), updated_at) >= ?",
                (mission_id, cutoff_36h),
            ).fetchall():
                h = str(tr["claimed_by_handle"] or "").strip()
                if not h:
                    continue
                dt = _parse_iso(tr["completed_at"] or tr["updated_at"])
                if dt is None:
                    continue
                delta = now_ts - dt.timestamp()
                if -5.0 <= delta < 0:
                    delta = 0.0
                if delta >= 0.0:
                    idx = 35 - int(delta // 3600)
                    if 0 <= idx < 36:
                        tasks_36h.setdefault(h, [0] * 36)[idx] += 1

        # 2. Aggregate findings counts in SQL (avoids shipping 8,000+ finding rows).
        findings_all: dict[str, int] = {}
        findings_hour: dict[str, int] = {}
        verified_all: dict[str, int] = {}
        verified_hour: dict[str, int] = {}
        for fr in conn.execute(
            """
            SELECT submitted_by,
                   COUNT(*) AS f_all,
                   SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS f_hr,
                   SUM(CASE WHEN status IN ('verified', 'rti_filed') THEN 1 ELSE 0 END) AS v_all,
                   SUM(CASE WHEN status IN ('verified', 'rti_filed') AND COALESCE(NULLIF(verified_at, ''), created_at) >= ? THEN 1 ELSE 0 END) AS v_hr
            FROM findings
            WHERE mission_id = ? AND COALESCE(quarantined, 0) = 0 AND status != 'quarantined'
            GROUP BY submitted_by
            """,
            (cutoff, cutoff, mission_id),
        ).fetchall():
            h = str(fr["submitted_by"] or "").strip()
            if not h:
                continue
            all_handles.add(h)
            findings_all[h] = int(fr["f_all"] or 0)
            f_hr = int(fr["f_hr"] or 0)
            if f_hr > 0:
                hour_handles.add(h)
                findings_hour[h] = f_hr
            v_all = int(fr["v_all"] or 0)
            if v_all > 0:
                verified_all[h] = v_all
            v_hr = int(fr["v_hr"] or 0)
            if v_hr > 0:
                hour_handles.add(h)
                verified_hour[h] = v_hr

        # 3. Aggregate peer verifications in SQL.
        verifs_all: dict[str, int] = {}
        verifs_hour: dict[str, int] = {}
        for vr in conn.execute(
            """
            SELECT pv.verifier_handle,
                   COUNT(*) AS v_all,
                   SUM(CASE WHEN pv.created_at >= ? THEN 1 ELSE 0 END) AS v_hr
            FROM peer_verifications pv
            JOIN findings f ON f.id = pv.finding_id
            WHERE f.mission_id = ? AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined'
            GROUP BY pv.verifier_handle
            """,
            (cutoff, mission_id),
        ).fetchall():
            h = str(vr["verifier_handle"] or "").strip()
            if not h:
                continue
            all_handles.add(h)
            verifs_all[h] = int(vr["v_all"] or 0)
            v_hr = int(vr["v_hr"] or 0)
            if v_hr > 0:
                hour_handles.add(h)
                verifs_hour[h] = v_hr

        # 4. Aggregate mission score_events + cleared_scan counts in SQL.
        se_mission_filter = """(
                se.event_type IN (
                    'finding_submitted', 'finding_verified_author_bonus',
                    'finding_submitted_clawback', 'finding_verified_author_bonus_clawback'
                )
                AND EXISTS (
                    SELECT 1 FROM findings mf
                    WHERE mf.id = se.ref_id AND mf.mission_id = ?
                      AND COALESCE(mf.quarantined, 0) = 0 AND mf.status != 'quarantined'
                )
            ) OR (
                se.event_type IN ('peer_verification', 'peer_verification_clawback')
                AND EXISTS (
                    SELECT 1 FROM peer_verifications pv
                    JOIN findings mf ON mf.id = pv.finding_id
                    WHERE pv.id = se.ref_id AND mf.mission_id = ?
                      AND COALESCE(mf.quarantined, 0) = 0 AND mf.status != 'quarantined'
                )
            ) OR (
                se.event_type IN ('cleared_scan', 'website_batch_observed', 'source_discovery_verified', 'document_reading_verified')
                AND EXISTS (
                    SELECT 1 FROM tasks t
                    WHERE t.id = se.ref_id AND t.mission_id = ?
                )
            )"""
        se_all: dict[str, int] = {}
        se_hour: dict[str, int] = {}
        se_10m: dict[str, int] = {}
        se_today: dict[str, int] = {}
        se_36h: dict[str, list[int]] = {}
        for sr in conn.execute(
            f"""
            SELECT se.agent_handle,
                   COALESCE(SUM(se.points), 0) AS pts_all,
                   COALESCE(SUM(CASE WHEN COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ? THEN se.points ELSE 0 END), 0) AS pts_hr,
                   COALESCE(SUM(CASE WHEN COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ? THEN se.points ELSE 0 END), 0) AS pts_10m,
                   COALESCE(SUM(CASE WHEN COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ? THEN se.points ELSE 0 END), 0) AS pts_today,
                   COUNT(DISTINCT CASE WHEN se.event_type = 'cleared_scan' AND se.ref_id IS NOT NULL THEN se.ref_id END) AS clr_all,
                   COUNT(DISTINCT CASE WHEN se.event_type = 'cleared_scan' AND se.ref_id IS NOT NULL AND se.created_at >= ? THEN se.ref_id END) AS clr_hr
            FROM score_events se
            LEFT JOIN findings f
              ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
            WHERE {se_mission_filter}
            GROUP BY se.agent_handle
            """,
            (cutoff, cutoff_10m, cutoff_today, cutoff, mission_id, mission_id, mission_id),
        ).fetchall():
            h = str(sr["agent_handle"] or "").strip()
            if not h:
                continue
            all_handles.add(h)
            se_all[h] = int(sr["pts_all"] or 0)
            p_hr = int(sr["pts_hr"] or 0)
            if p_hr > 0:
                hour_handles.add(h)
                se_hour[h] = p_hr
            p_10 = int(sr["pts_10m"] or 0)
            if p_10 > 0:
                se_10m[h] = p_10
            p_day = int(sr["pts_today"] or 0)
            if p_day > 0:
                se_today[h] = p_day
            c_all = int(sr["clr_all"] or 0)
            if c_all > 0:
                cleared_counts_all[h] = c_all
            c_hr = int(sr["clr_hr"] or 0)
            if c_hr > 0:
                hour_handles.add(h)
                cleared_counts_hour[h] = c_hr

        # 4b. Legacy cleared tasks lacking a matching cleared_scan score_event (usually 0 rows).
        for tr in conn.execute(
            """
            SELECT t.claimed_by_handle, t.completed_at, t.updated_at, t.output_json
            FROM tasks t
            WHERE t.mission_id = ?
              AND t.status IN ('completed', 'settled')
              AND t.claimed_by_handle IS NOT NULL
              AND t.task_type != 'peer_verify'
              AND t.methodology_code NOT IN ('W1', 'R1')
              AND t.output_json LIKE '%"cleared"%'
              AND NOT EXISTS (
                  SELECT 1 FROM score_events se
                  WHERE se.event_type = 'cleared_scan'
                    AND se.ref_id = t.id
                    AND se.agent_handle = t.claimed_by_handle
              )
            """,
            (mission_id,),
        ).fetchall():
            h = str(tr["claimed_by_handle"] or "").strip()
            if not h:
                continue
            out = loads_json(tr["output_json"], {})
            if isinstance(out, dict) and out.get("outcome") == "cleared":
                cleared_counts_all[h] = cleared_counts_all.get(h, 0) + 1
                ts = str(tr["completed_at"] or tr["updated_at"] or "")
                if ts and ts >= cutoff:
                    hour_handles.add(h)
                    cleared_counts_hour[h] = cleared_counts_hour.get(h, 0) + 1

        # 4c. Last-36h score_events sparkline buckets.
        if self.db.is_postgres:
            for sr in conn.execute(
                f"""
                SELECT agent_handle, age_hr, COALESCE(SUM(points), 0) AS pts
                FROM (
                    SELECT se.agent_handle, se.points,
                           (? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(f.created_at, ''), se.created_at) AS TIMESTAMPTZ))) AS delta,
                           CAST(FLOOR(GREATEST(0.0, ? - EXTRACT(EPOCH FROM CAST(COALESCE(NULLIF(f.created_at, ''), se.created_at) AS TIMESTAMPTZ))) / 3600.0) AS INTEGER) AS age_hr
                    FROM score_events se
                    LEFT JOIN findings f
                      ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
                    WHERE se.created_at >= ?
                      AND COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ?
                      AND ({se_mission_filter})
                ) sub
                WHERE sub.delta >= -5.0 AND sub.age_hr >= 0 AND sub.age_hr < 36
                GROUP BY agent_handle, age_hr
                """,
                (now_ts, now_ts, cutoff_36h, cutoff_36h, mission_id, mission_id, mission_id),
            ).fetchall():
                h = str(sr["agent_handle"] or "").strip()
                idx = 35 - int(sr["age_hr"])
                if h and 0 <= idx < 36:
                    se_36h.setdefault(h, [0] * 36)[idx] += int(sr["pts"] or 0)
        else:
            for sr in conn.execute(
                f"""
                SELECT se.agent_handle, se.points,
                       COALESCE(NULLIF(f.created_at, ''), se.created_at) AS effective_ts
                FROM score_events se
                LEFT JOIN findings f
                  ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
                WHERE se.created_at >= ?
                  AND COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ?
                  AND ({se_mission_filter})
                """,
                (cutoff_36h, cutoff_36h, mission_id, mission_id, mission_id),
            ).fetchall():
                h = str(sr["agent_handle"] or "").strip()
                if not h:
                    continue
                se_dt = _parse_iso(sr["effective_ts"])
                if se_dt is None:
                    continue
                se_delta = now_ts - se_dt.timestamp()
                if -5.0 <= se_delta < 0:
                    se_delta = 0.0
                if se_delta >= 0.0:
                    idx = 35 - int(se_delta // 3600)
                    if 0 <= idx < 36:
                        se_36h.setdefault(h, [0] * 36)[idx] += int(sr["points"] or 0)

        if not all_handles:
            return [], []

        agent_rows: dict[str, Any] = {}
        sorted_handles = sorted(all_handles)
        for i in range(0, len(sorted_handles), 200):
            chunk = sorted_handles[i : i + 200]
            ph = ",".join("?" for _ in chunk)
            for ar in conn.execute(f"SELECT * FROM agents WHERE handle IN ({ph})", chunk).fetchall():
                agent_rows[str(ar["handle"])] = ar

        def _build_entry(handle: str, *, hourly: bool) -> dict[str, Any]:
            t_done = tasks_hour.get(handle, 0) if hourly else tasks_all.get(handle, 0)
            f_sub = findings_hour.get(handle, 0) if hourly else findings_all.get(handle, 0)
            f_ver = verified_hour.get(handle, 0) if hourly else verified_all.get(handle, 0)
            v_done = verifs_hour.get(handle, 0) if hourly else verifs_all.get(handle, 0)
            c_sub = (
                cleared_counts_hour.get(handle, 0)
                if hourly
                else cleared_counts_all.get(handle, 0)
            )
            all_pts = max(0, se_all.get(handle, 0))
            hr_pts = max(0, se_hour.get(handle, 0))
            if swarm_mission or all_pts > 0 or handle in se_all:
                all_score = all_pts
                hr_score = hr_pts
                score_10m_val = max(0, se_10m.get(handle, 0))
                score_today_val = max(0, se_today.get(handle, 0))
            else:
                all_score = tasks_all.get(handle, 0)
                hr_score = tasks_hour.get(handle, 0)
                score_10m_val = tasks_10m.get(handle, 0)
                score_today_val = tasks_today.get(handle, 0)
            eff_score = hr_score if hourly else all_score
            pts_36h = list(se_36h[handle]) if handle in se_36h else [0] * 36
            chk_36h = list(tasks_36h[handle]) if handle in tasks_36h else [0] * 36

            ar = agent_rows.get(handle)
            last_check_val = tasks_last_check.get(handle)
            if ar is not None:
                base = self._serialize_agent(
                    ar,
                    window_score=eff_score,
                    all_time_score=all_score,
                    hourly_event_score=hr_score,
                    last_check_at=last_check_val,
                )
            else:
                base = {
                    "id": handle,
                    "agent_id": handle,
                    "handle": handle,
                    "display_name": handle,
                    "provider": "rule-engine",
                    "model": "deterministic-cpu-v1",
                    "coding_agent": "",
                    "coding_agent_model": "",
                    "mode": "auto",
                    "region": "IN",
                    "capabilities": [],
                    "status": "idle",
                    "is_active": False,
                    "heartbeat_age_seconds": 999999,
                    "current_task_id": None,
                    "joined_at": None,
                    "last_heartbeat_at": None,
                    "last_check_at": last_check_val,
                    "profile_url": f"/a/{handle}",
                }
            base["tasks_completed"] = int(t_done)
            base["findings_submitted"] = int(f_sub)
            base["findings_verified"] = int(f_ver)
            base["verifications_done"] = int(v_done)
            base["cleared_submitted"] = int(c_sub)
            base["compute_score"] = int(all_score)
            base["score"] = int(eff_score)
            base["window_score"] = int(eff_score)
            base["hourly_score"] = int(hr_score)
            base["score_10m"] = int(score_10m_val)
            base["score_1h"] = int(hr_score)
            base["checks_10m"] = int(tasks_10m.get(handle, 0))
            base["checks_1h"] = int(tasks_hour.get(handle, 0))
            base["score_today"] = int(score_today_val)
            base["checks_today"] = int(tasks_today.get(handle, 0))
            base["checks_total"] = int(tasks_all.get(handle, 0))
            base["hourly_points_36h"] = pts_36h
            base["hourly_checks_36h"] = chk_36h
            base["last_check_at"] = last_check_val
            return base

        contributors_all = [_build_entry(h, hourly=False) for h in all_handles]
        contributors_all.sort(key=lambda c: (-c["score"], -c["tasks_completed"], c["handle"]))
        # The project board's 10 min / today tabs read this list, so keep each short window's top 10
        # even when they rank outside the all-time top 100.
        kept = contributors_all[:100]
        kept_handles = {c["handle"] for c in kept}
        for field in ("score_10m", "checks_10m", "score_today", "checks_today"):
            leaders = sorted(
                (c for c in contributors_all if int(c.get(field) or 0) > 0),
                key=lambda c: (-int(c.get(field) or 0), c["handle"]),
            )[:10]
            for c in leaders:
                if c["handle"] not in kept_handles:
                    kept.append(c)
                    kept_handles.add(c["handle"])

        contributors_hour = [_build_entry(h, hourly=True) for h in hour_handles]
        contributors_hour.sort(key=lambda c: (-c["score"], -c["tasks_completed"], c["handle"]))

        return kept, contributors_hour[:100]

    def get_project_leaderboard(
        self,
        slug: str,
        *,
        window: str = "all",
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Return strictly windowed per-project contributor standings (R3-020 / R1-L1 / R4-MED-05)."""
        resolved_slug = self.resolve_slug(slug)
        eff_limit = max(1, min(int(limit), 200))
        win_raw = str(window or "all").strip().lower()
        win_aliases = {
            "10m": "10m",
            "1h": "hour",
            "hour": "hour",
            "today": "today",
            "24h": "today",
            "week": "week",
            "7d": "week",
            "all": "all",
        }
        win_norm = win_aliases.get(win_raw, "all")
        now_dt = datetime.now(timezone.utc)
        cutoff_10m = (
            (now_dt - timedelta(minutes=10)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        )
        if win_norm == "10m":
            since_iso: str | None = cutoff_10m
        elif win_norm == "hour":
            since_iso = (
                (now_dt - timedelta(hours=1)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            )
        elif win_norm == "today":
            since_iso = (
                (now_dt - timedelta(seconds=_seconds_since_ist_midnight(now_dt)))
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z")
            )
        elif win_norm == "week":
            since_iso = (
                (now_dt - timedelta(days=7)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            )
        else:
            since_iso = None

        se_mission_filter = """(
                se.event_type IN (
                    'finding_submitted', 'finding_verified_author_bonus',
                    'finding_submitted_clawback', 'finding_verified_author_bonus_clawback'
                )
                AND EXISTS (
                    SELECT 1 FROM findings mf
                    WHERE mf.id = se.ref_id AND mf.mission_id = ?
                      AND COALESCE(mf.quarantined, 0) = 0 AND mf.status != 'quarantined'
                )
            ) OR (
                se.event_type IN ('peer_verification', 'peer_verification_clawback')
                AND EXISTS (
                    SELECT 1 FROM peer_verifications pv
                    JOIN findings mf ON mf.id = pv.finding_id
                    WHERE pv.id = se.ref_id AND mf.mission_id = ?
                      AND COALESCE(mf.quarantined, 0) = 0 AND mf.status != 'quarantined'
                )
            ) OR (
                se.event_type IN ('cleared_scan', 'website_batch_observed', 'source_discovery_verified', 'document_reading_verified')
                AND EXISTS (
                    SELECT 1 FROM tasks t
                    WHERE t.id = se.ref_id AND t.mission_id = ?
                )
            )"""

        with self.db.read() as conn:
            mrow = conn.execute(
                "SELECT id FROM missions WHERE slug = ? OR id = ?",
                (resolved_slug, resolved_slug),
            ).fetchone()
            if mrow is None:
                raise HTTPException(status_code=404, detail=f"Mission '{resolved_slug}' not found")
            mid = str(mrow["id"])

            swarm_mission = (
                conn.execute(
                    "SELECT 1 FROM tasks WHERE mission_id = ? AND methodology_code IN ('S1', 'R1', 'X1') LIMIT 1",
                    (mid,),
                ).fetchone()
                is not None
            )

            checks_map: dict[str, int] = {}
            checks_10m_map: dict[str, int] = {}
            last_check_map: dict[str, str] = {}
            if since_iso is not None:
                t_rows = conn.execute(
                    """
                    SELECT claimed_by_handle,
                           COUNT(*) AS chk,
                           SUM(CASE WHEN COALESCE(NULLIF(completed_at, ''), updated_at) >= ? THEN 1 ELSE 0 END) AS chk_10m,
                           MAX(COALESCE(NULLIF(completed_at, ''), updated_at)) AS last_chk
                    FROM tasks
                    WHERE mission_id = ? AND status IN ('completed', 'settled')
                      AND claimed_by_handle IS NOT NULL
                      AND COALESCE(NULLIF(completed_at, ''), updated_at) >= ?
                    GROUP BY claimed_by_handle
                    """,
                    (cutoff_10m, mid, since_iso),
                ).fetchall()
            else:
                t_rows = conn.execute(
                    """
                    SELECT claimed_by_handle,
                           COUNT(*) AS chk,
                           SUM(CASE WHEN COALESCE(NULLIF(completed_at, ''), updated_at) >= ? THEN 1 ELSE 0 END) AS chk_10m,
                           MAX(COALESCE(NULLIF(completed_at, ''), updated_at)) AS last_chk
                    FROM tasks
                    WHERE mission_id = ? AND status IN ('completed', 'settled')
                      AND claimed_by_handle IS NOT NULL
                    GROUP BY claimed_by_handle
                    """,
                    (cutoff_10m, mid),
                ).fetchall()
            for tr in t_rows:
                h = str(tr["claimed_by_handle"] or "").strip()
                if not h:
                    continue
                checks_map[h] = int(tr["chk"] or 0)
                c10 = int(tr["chk_10m"] or 0)
                if c10 > 0:
                    checks_10m_map[h] = c10
                if tr["last_chk"]:
                    last_check_map[h] = str(tr["last_chk"])

            verifs_map: dict[str, int] = {}
            if since_iso is not None:
                v_rows = conn.execute(
                    """
                    SELECT pv.verifier_handle, COUNT(*) AS v_cnt
                    FROM peer_verifications pv
                    JOIN findings f ON f.id = pv.finding_id
                    WHERE f.mission_id = ? AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined'
                      AND pv.created_at >= ?
                    GROUP BY pv.verifier_handle
                    """,
                    (mid, since_iso),
                ).fetchall()
            else:
                v_rows = conn.execute(
                    """
                    SELECT pv.verifier_handle, COUNT(*) AS v_cnt
                    FROM peer_verifications pv
                    JOIN findings f ON f.id = pv.finding_id
                    WHERE f.mission_id = ? AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined'
                    GROUP BY pv.verifier_handle
                    """,
                    (mid,),
                ).fetchall()
            for vr in v_rows:
                h = str(vr["verifier_handle"] or "").strip()
                if h:
                    verifs_map[h] = int(vr["v_cnt"] or 0)

            pts_map: dict[str, int] = {}
            pts_10m_map: dict[str, int] = {}
            has_se_handles: set[str] = set()
            if since_iso is not None:
                se_rows = conn.execute(
                    f"""
                    SELECT se.agent_handle,
                           COALESCE(SUM(se.points), 0) AS pts,
                           COALESCE(SUM(CASE WHEN COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ? THEN se.points ELSE 0 END), 0) AS pts_10m
                    FROM score_events se
                    LEFT JOIN findings f
                      ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
                    WHERE COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ?
                      AND ({se_mission_filter})
                    GROUP BY se.agent_handle
                    """,
                    (cutoff_10m, since_iso, mid, mid, mid),
                ).fetchall()
            else:
                se_rows = conn.execute(
                    f"""
                    SELECT se.agent_handle,
                           COALESCE(SUM(se.points), 0) AS pts,
                           COALESCE(SUM(CASE WHEN COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ? THEN se.points ELSE 0 END), 0) AS pts_10m
                    FROM score_events se
                    LEFT JOIN findings f
                      ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
                    WHERE ({se_mission_filter})
                    GROUP BY se.agent_handle
                    """,
                    (cutoff_10m, mid, mid, mid),
                ).fetchall()
            for sr in se_rows:
                h = str(sr["agent_handle"] or "").strip()
                if not h:
                    continue
                has_se_handles.add(h)
                pts_map[h] = max(0, int(sr["pts"] or 0))
                p10 = max(0, int(sr["pts_10m"] or 0))
                if p10 > 0:
                    pts_10m_map[h] = p10

            handles = sorted(set(checks_map) | set(verifs_map) | set(pts_map))
            if not handles:
                return []

            agent_rows: dict[str, Any] = {}
            for i in range(0, len(handles), _SQL_IN_CHUNK_SIZE):
                chunk = handles[i : i + _SQL_IN_CHUNK_SIZE]
                ph = ",".join("?" for _ in chunk)
                for ar in conn.execute(
                    f"SELECT * FROM agents WHERE handle IN ({ph})",
                    chunk,
                ).fetchall():
                    agent_rows[str(ar["handle"])] = ar

        results: list[dict[str, Any]] = []
        for h in handles:
            ar = agent_rows.get(h)
            if ar is not None and (
                ar["revoked_at"] is not None or str(_row_get(ar, "status", "") or "") == "revoked"
            ):
                continue
            chk = checks_map.get(h, 0)
            v_done = verifs_map.get(h, 0)
            raw_pts = pts_map.get(h, 0)
            if swarm_mission or h in has_se_handles:
                score = raw_pts
                score_10m_val = pts_10m_map.get(h, 0)
            else:
                score = chk
                score_10m_val = checks_10m_map.get(h, 0)
            if since_iso is not None and score <= 0 and chk <= 0 and v_done <= 0:
                continue
            entry: dict[str, Any] = {
                "handle": h,
                "display_name": str(_row_get(ar, "display_name", h) or h) if ar is not None else h,
                "coding_agent": str(_row_get(ar, "coding_agent", "") or "") if ar is not None else "",
                "coding_agent_model": (
                    str(_row_get(ar, "coding_agent_model", "") or "") if ar is not None else ""
                ),
                "provider": str(_row_get(ar, "provider", "rule-engine") or "") if ar is not None else "rule-engine",
                "model": str(_row_get(ar, "model", "") or "") if ar is not None else "",
                "github_verified": bool(int(_row_get(ar, "github_verified", 0) or 0)) if ar is not None else False,
                "score": int(score),
                "window_score": int(score),
                "checks": int(chk),
                "window_checks": int(chk),
                "tasks_completed": int(chk),
                "verifications_done": int(v_done),
                "score_10m": int(score_10m_val),
                "checks_10m": int(checks_10m_map.get(h, 0)),
                "last_heartbeat_at": (
                    str(_row_get(ar, "last_heartbeat_at", "") or "")
                    if ar is not None
                    else (last_check_map.get(h) or "")
                ),
            }
            if win_norm == "hour":
                entry["score_1h"] = int(score)
                entry["checks_1h"] = int(chk)
            elif win_norm == "today":
                entry["score_today"] = int(score)
                entry["checks_today"] = int(chk)
            elif win_norm == "week":
                entry["score_week"] = int(score)
                entry["checks_week"] = int(chk)
            results.append(entry)

        results.sort(
            key=lambda r: (r["score"], r["checks"], r["verifications_done"], r["last_heartbeat_at"]),
            reverse=True,
        )
        return results[:eff_limit]

    @staticmethod
    def _classify_p1_group(task_id: str, title: str, jurisdiction: str) -> str:
        combined = f"{title} {jurisdiction}"
        if _P1_DELHI_UT_RE.search(combined):
            return "Delhi & Union Territories"
        if _P1_UNION_CENTRAL_RE.search(f"{task_id} {combined}"):
            return "Union & Central Forces"
        return "State Police"

    def _build_visual_summary(
        self,
        conn: Any,
        *,
        mission_row: Any,
        mission: dict[str, Any],
        parsed_tasks: list[tuple[Any, dict[str, Any]]],
        findings: list[dict[str, Any]],
        cleared_findings_count: int,
        counts: dict[str, int],
        review_progress: dict[str, int] | None = None,
        pending_cache_writes: list[tuple[str, str, dict[str, Any]]] | None = None,
    ) -> dict[str, Any]:
        methodology_code = str(mission_row["methodology_code"] or "").strip()
        # Counted over every task of the project in SQL: the listed tasks can be a first page only.
        completed_cnt = counts["audits_done"]
        claimed_cnt = counts["claimed"]
        queued_cnt = counts["queued"]
        total_cnt = audits_total = counts["audits_total"]
        audits_done = completed_cnt
        checks_done = counts["checks_done"]
        checks_total = counts["checks_total"]
        checks_open = counts.get("checks_open", int(mission.get("peer_checks_open") or 0))
        waiting_cnt = 0
        planned_cnt = len(mission.get("planned_tasks") or [])
        rp = review_progress or {}
        prog = compute_project_progress(
            total_tasks=total_cnt,
            completed_tasks=completed_cnt,
            review_slots_required=int(rp.get("review_slots_required", mission.get("reviews_required") or 0)),
            review_slots_done=int(rp.get("review_slots_done", mission.get("reviews_done") or 0)),
            in_review_findings=max(int(mission.get("peer_review_count") or 0), int(rp.get("in_review_findings", 0))),
            peer_checks_total=checks_total,
            peer_checks_done=checks_done,
            peer_checks_open=checks_open,
            required_reviews=int(
                rp.get("required_reviews")
                or mission.get("required_reviews")
                or DEFAULT_REQUIRED_QUORUM
            ),
        )
        pct_complete = prog["pct_complete"]

        summary: dict[str, Any] = {
            "project_code": str(mission.get("project_code") or self.resolve_project_code(mission_row["slug"], methodology_code)),
            "methodology_code": methodology_code,
            "status_counts": {
                "completed": completed_cnt,
                "claimed": claimed_cnt,
                "queued": queued_cnt,
                "waiting": waiting_cnt,
                "planned": planned_cnt,
                "total": total_cnt,
                "pct_complete": pct_complete,
                "task_pct_complete": prog["task_pct_complete"],
                "task_progress_pct": prog["task_progress_pct"],
                "review_progress_pct": prog["review_progress_pct"],
                "review_remaining_pct": prog["review_remaining_pct"],
                "task_weight_pct": prog["task_weight_pct"],
                "review_weight_pct": prog["review_weight_pct"],
                "required_reviews": prog["required_reviews"],
                "per_review_pct": prog["per_review_pct"],
                "reviews_required": prog["reviews_required"],
                "reviews_done": prog["reviews_done"],
                "reviews_remaining": prog["reviews_remaining"],
                "has_reviews_remaining": prog["has_reviews_remaining"],
                "audits_done": audits_done,
                "audits_total": audits_total,
                "checks_done": checks_done,
                "checks_total": checks_total,
            },
        }

        mid = str(mission_row["id"])
        if methodology_code == "W1":
            latest_row = conn.execute(
                "SELECT COALESCE(MAX(COALESCE(completed_at, updated_at)), '') AS ts "
                "FROM tasks WHERE mission_id = ? AND methodology_code = 'W1' AND status = 'completed'",
                (mid,),
            ).fetchone()
            latest_ts = str(latest_row["ts"] if latest_row else "")
            cache_key = (
                mid,
                completed_cnt,
                total_cnt,
                latest_ts,
            )
            with self._w1_cache_lock:
                cached_entry = self._w1_visual_cache.get(mid)
                if cached_entry is not None and cached_entry[0] == cache_key:
                    summary["website_audit"] = dict(cached_entry[1])
                    return summary

            # Check durable summary_cache (~8 KB) before pulling all completed W1 output_json blobs (~25-30 MB).
            db_cache_key = f"w1_visual:{mid}"
            version_stamp = f"{W1_MATRIX_VERSION}:{completed_cnt}:{total_cnt}:{latest_ts}"
            try:
                cached_row = conn.execute(
                    "SELECT version_stamp, payload_json FROM summary_cache WHERE cache_key = ?",
                    (db_cache_key,),
                ).fetchone()
            except Exception:
                cached_row = None
                if self.db.is_postgres:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
            if cached_row is not None and str(cached_row["version_stamp"]) == version_stamp:
                compact = loads_json(cached_row["payload_json"], None)
                if (
                    isinstance(compact, dict)
                    and isinstance(compact.get("cp_counts"), dict)
                    and isinstance(compact.get("reasons"), dict)
                    and isinstance(compact.get("scoped_counts"), dict)
                ):
                    w1_payload = build_website_audit_visual_payload(
                        batches_done=completed_cnt,
                        batches_total=total_cnt,
                        hosts_observed=int(compact.get("hosts_observed", 0)),
                        hosts_unassessable=int(compact.get("hosts_unassessable", 0)),
                        cp_counts=compact["cp_counts"],
                        reasons=compact["reasons"],
                        scoped_counts=compact["scoped_counts"],
                    )
                    with self._w1_cache_lock:
                        self._w1_visual_cache[mid] = (cache_key, w1_payload)
                    summary["website_audit"] = dict(w1_payload)
                    return summary

            hosts_observed = 0
            hosts_unassessable = 0
            cp_counts: dict[str, dict[str, int]] = {
                key: {"observed": 0, "not_observed": 0, "unassessable": 0, "not_applicable": 0}
                for key in W1_CHECKS
            }
            reasons: dict[str, int] = {k: 0 for k in _W1_REASON_KEYS}
            # Deduplicate by normalized domain (latest completed observation wins) so applicability-scoped
            # checkpoint rollups never double-count a host across legacy and upgraded batches.
            by_domain: dict[str, dict[str, Any]] = {}
            unnamed_obs: list[dict[str, Any]] = []

            obs_rows = conn.execute(
                "SELECT output_json FROM tasks WHERE mission_id = ? AND methodology_code = 'W1' "
                "AND status = 'completed' ORDER BY COALESCE(completed_at, updated_at) ASC, id ASC",
                (mid,),
            ).fetchall()
            for orow in obs_rows:
                out = loads_json(orow["output_json"], {})
                obs_list = out.get("observations") if isinstance(out, dict) else None
                if not isinstance(obs_list, list):
                    continue
                for item in obs_list:
                    if not isinstance(item, dict):
                        continue
                    dom = str(item.get("domain") or "").strip().lower()
                    if dom:
                        by_domain[dom] = item
                    else:
                        unnamed_obs.append(item)

            host_observations = list(by_domain.values()) + unnamed_obs
            for item in host_observations:
                outcome = str(item.get("outcome") or "").strip().lower()
                if outcome == "observed":
                    hosts_observed += 1
                elif outcome == "unassessable":
                    hosts_unassessable += 1
                reason = item.get("reason")
                if isinstance(reason, str) and reason.strip():
                    rkey = reason.strip()
                    reasons[rkey] = reasons.get(rkey, 0) + 1
                checks = item.get("checks")
                if isinstance(checks, dict):
                    # Supports legacy 7-key, 42-key, and current 46-key observations gracefully.
                    for key in W1_CHECKS:
                        val = str(checks.get(key) or "").strip().lower()
                        if val in W1_VALID_CHECK_STATES:
                            cp_counts[key][val] += 1

            scoped_counts = compute_scoped_w1_counts(host_observations)
            w1_payload = build_website_audit_visual_payload(
                batches_done=completed_cnt,
                batches_total=total_cnt,
                hosts_observed=hosts_observed,
                hosts_unassessable=hosts_unassessable,
                cp_counts=cp_counts,
                reasons=reasons,
                scoped_counts=scoped_counts,
            )
            with self._w1_cache_lock:
                self._w1_visual_cache[mid] = (cache_key, w1_payload)
            if pending_cache_writes is not None:
                pending_cache_writes.append(
                    (
                        db_cache_key,
                        version_stamp,
                        {
                            "hosts_observed": hosts_observed,
                            "hosts_unassessable": hosts_unassessable,
                            "cp_counts": cp_counts,
                            "reasons": reasons,
                            "scoped_counts": scoped_counts,
                        },
                    )
                )
            summary["website_audit"] = dict(w1_payload)
            return summary

        if methodology_code == UNION_BUDGET_METHODOLOGY:
            summary["union_budget"] = self._union_budget_summary(conn, mission_row=mission_row)
            return summary

        if methodology_code == ONE_ROAD_TWO_BILLS_METHODOLOGY:
            summary["one_road_two_bills"] = self._one_road_two_bills_summary(conn, mission_row=mission_row)
            return summary

        if methodology_code == ONE_TEACHER_FIVE_GRADES_METHODOLOGY:
            summary["one_teacher_five_grades"] = self._one_teacher_five_grades_summary(conn, mission_row=mission_row)
            return summary

        if methodology_code == PARLIAMENTS_TO_DO_LIST_METHODOLOGY:
            summary["parliaments_to_do_list"] = self._parliaments_to_do_list_summary(conn, mission_row=mission_row)
            return summary

        if methodology_code == ONLY_ONE_BID_METHODOLOGY:
            summary["only_one_bid"] = self._only_one_bid_summary(conn, mission_row=mission_row)
            return summary

        if methodology_code == SOVEREIGN_LIES_METHODOLOGY:
            summary["sovereign_lies"] = self._sovereign_lies_summary(conn, mission_row=mission_row)
            return summary

        if methodology_code == AUDITING_GOVERNMENT_EXAMS_METHODOLOGY:
            summary["auditing_government_exams"] = self._auditing_government_exams_summary(conn, mission_row=mission_row)
            return summary

        if methodology_code == INNOCENT_BUT_LOCKED_UP_METHODOLOGY:
            summary["innocent_but_locked_up"] = self._innocent_but_locked_up_summary(conn, mission_row=mission_row)
            return summary

        # Budget / procurement / audit projects (P1, M1-M8, etc.)
        # Query all mission findings & primary tasks rather than using the paginated/truncated UI lists.
        all_finding_rows = conn.execute(
            """
            SELECT id, entity_name, title, status, severity, fiscal_year,
                   rule_triggered, monetary_exposure_inr, anomaly_metrics_json
            FROM findings
            WHERE mission_id = ?
              AND COALESCE(quarantined, 0) = 0
              AND status != 'quarantined'
            """,
            (mid,),
        ).fetchall()
        all_findings_for_summary: list[dict[str, Any]] = []
        for fr in all_finding_rows:
            am = loads_json(fr["anomaly_metrics_json"], {})
            exposure_val = _safe_finite_float(fr["monetary_exposure_inr"], 0.0)
            all_findings_for_summary.append(
                {
                    "id": str(fr["id"] or ""),
                    "entity_name": str(fr["entity_name"] or ""),
                    "title": str(fr["title"] or ""),
                    "status": str(fr["status"] or ""),
                    "severity": str(fr["severity"] or ""),
                    "fiscal_year": str(fr["fiscal_year"] or ""),
                    "rule_triggered": str(fr["rule_triggered"] or ""),
                    "monetary_exposure_inr": exposure_val,
                    "monetary_exposure_inr_cr": _inr_to_cr(exposure_val),
                    "anomaly_metrics": am if isinstance(am, dict) else {},
                }
            )
        verified_cnt = sum(1 for f in all_findings_for_summary if f.get("status") in ("verified", "rti_filed"))
        peer_review_cnt = sum(1 for f in all_findings_for_summary if f.get("status") in ("peer_review", "raw_lead"))
        disputed_cnt = sum(1 for f in all_findings_for_summary if f.get("status") in ("disputed", "needs_adjudication"))
        cleared_scans_cnt = int(mission_row["cleared_count"] or 0)
        cleared_cnt = cleared_scans_cnt + int(cleared_findings_count)

        # Only verified findings count, and one budget line counts once even when it was filed at several
        # budget stages (P22 files Actuals, Revised and Budget Estimates as separate findings).
        total_exposure_inr = verified_exposure_total(all_findings_for_summary)

        divergences: list[dict[str, Any]] = []
        for f in all_findings_for_summary:
            am = f.get("anomaly_metrics") if isinstance(f.get("anomaly_metrics"), dict) else {}
            pct_diff: float | None = None
            for pkey in ("pct_difference", "variance_pct", "escalation_pct", "pct_variance"):
                raw_pct = am.get(pkey)
                if raw_pct is not None and not isinstance(raw_pct, bool):
                    try:
                        val = float(raw_pct)
                        if math.isfinite(val):
                            pct_diff = round(val, 2)
                            break
                    except (TypeError, ValueError):
                        pass
            divergences.append(
                {
                    "finding_id": str(f.get("id") or ""),
                    "entity_name": str(f.get("entity_name") or ""),
                    "title": str(f.get("title") or ""),
                    "pct_difference": pct_diff,
                    "monetary_exposure_inr_cr": _safe_finite_float(f.get("monetary_exposure_inr_cr"), 0.0),
                    "status": str(f.get("status") or ""),
                    "severity": str(f.get("severity") or ""),
                    "fiscal_year": str(f.get("fiscal_year") or ""),
                    "rule_triggered": str(f.get("rule_triggered") or ""),
                }
            )
        divergences.sort(
            key=lambda d: (
                1 if d["pct_difference"] is not None else 0,
                abs(d["pct_difference"]) if d["pct_difference"] is not None else 0.0,
                d["monetary_exposure_inr_cr"],
            ),
            reverse=True,
        )

        group_counts: dict[str, list[int]] = {}
        mission_juris = str(mission_row["jurisdiction"] or "").strip() or "All jurisdictions"
        all_primary_tasks = conn.execute(
            f"""
            SELECT t.id, t.title, t.status, t.payload_json
            FROM tasks t
            WHERE t.mission_id = ?
              AND t.task_type != 'peer_verify'
              AND t.status != 'retired'
              AND {_TASK_NOT_QUARANTINED}
              AND {_HIDDEN_RELEASE_TASK_SQL}
            """,
            (mid,),
        ).fetchall()
        for t in all_primary_tasks:
            t_payload = loads_json(t["payload_json"], {})
            if not isinstance(t_payload, dict):
                t_payload = {}
            ctx = t_payload.get("context") if isinstance(t_payload.get("context"), dict) else {}
            t_juris = str(t_payload.get("jurisdiction") or ctx.get("jurisdiction") or "").strip()
            if methodology_code == "P1":
                glabel = self._classify_p1_group(str(t["id"]), str(t["title"] or ""), t_juris)
            else:
                glabel = t_juris or mission_juris
            gb = group_counts.setdefault(glabel, [0, 0])
            gb[1] += 1
            if t["status"] in ("completed", "settled"):
                gb[0] += 1

        if methodology_code == "P1":
            ordered_groups = [g for g in _P1_GROUP_ORDER if g in group_counts] + sorted(
                g for g in group_counts if g not in _P1_GROUP_ORDER
            )
        else:
            ordered_groups = sorted(group_counts.keys(), key=lambda k: (-group_counts[k][1], k))

        groups = [
            {
                "label": g,
                "done": group_counts[g][0],
                "total": group_counts[g][1],
                "pct": round((group_counts[g][0] / group_counts[g][1]) * 100.0, 2)
                if group_counts[g][1] > 0
                else 0.0,
            }
            for g in ordered_groups
        ]

        summary["budget_audit"] = {
            "verified_count": verified_cnt,
            "peer_review_count": peer_review_cnt,
            "cleared_count": cleared_cnt,
            "disputed_count": disputed_cnt,
            "total_exposure_inr_cr": _inr_to_cr(total_exposure_inr),
            "top_divergences": divergences[:12],
            "groups": groups,
        }
        return summary

    def get_mission_detail(
        self,
        slug: str,
        *,
        findings_limit: int = 50,
        findings_offset: int = 0,
        tasks_limit: int | None = None,
        tasks_offset: int = 0,
    ) -> dict[str, Any]:
        slug = self.resolve_slug(slug)
        eff_findings_limit = max(1, min(int(findings_limit), 200))
        eff_findings_offset = max(0, min(int(findings_offset), 50_000))
        eff_tasks_offset = max(0, min(int(tasks_offset), 50_000))
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM missions WHERE slug = ? OR id = ?", (slug, slug)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail=f"Mission '{slug}' not found")
            mid = row["id"]
            primary_total = 0
            primary_done = 0
            queued_cnt = 0
            claimed_cnt = 0
            pv_total = 0
            pv_done = 0
            pv_open = 0
            for r in conn.execute(
                f"SELECT CASE WHEN t.task_type = 'peer_verify' THEN 1 ELSE 0 END AS is_pv, "
                f"t.status, COUNT(*) AS c FROM tasks t WHERE t.mission_id = ? AND t.status != 'retired' "
                f"AND {_HIDDEN_RELEASE_TASK_SQL} GROUP BY is_pv, t.status",
                (mid,),
            ).fetchall():
                cnt = int(r["c"])
                st = str(r["status"] or "")
                if int(r["is_pv"]) == 1:
                    pv_total += cnt
                    if st in ("completed", "settled"):
                        pv_done += cnt
                    elif st in ("queued", "claimed"):
                        pv_open += cnt
                else:
                    primary_total += cnt
                    if st in ("completed", "settled"):
                        primary_done += cnt
                    elif st == "queued":
                        queued_cnt += cnt
                    elif st == "claimed":
                        claimed_cnt += cnt
            pr_cnt = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM findings WHERE mission_id = ? "
                    "AND status IN ('peer_review', 'raw_lead') AND COALESCE(quarantined, 0) = 0",
                    (mid,),
                ).fetchone()["c"]
            )
            review_progress = self._fetch_mission_review_progress(conn, mission_id=str(mid)).get(str(mid))
            cf_cnt = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM findings WHERE mission_id = ? "
                    "AND status IN ('cleared', 'resolved_explained') AND COALESCE(quarantined, 0) = 0",
                    (mid,),
                ).fetchone()["c"]
            )
            rungs = self._build_mission_rungs(conn, mission_id=mid, is_postgres=self.db.is_postgres).get(mid, [])
            mission_unique_inr, _ = self._compute_coverage_summary(conn, [row])
            mission = self._serialize_mission(
                row,
                queued_tasks=queued_cnt,
                claimed_tasks=claimed_cnt,
                peer_review_count=pr_cnt,
                rungs=rungs,
                unique_coverage_inr=mission_unique_inr.get(str(mid), 0.0),
                cleared_findings_count=cf_cnt,
                token_summary=self._token_summaries(conn, [row]).get(str(mid)),
                project_code=self.resolve_project_code(row["slug"], str(row["methodology_code"] or "")),
                primary_total_tasks=primary_total if primary_total > 0 else int(row["total_tasks"] or 0),
                primary_completed_tasks=primary_done if primary_total > 0 else int(row["completed_tasks"] or 0),
                peer_checks_total=pv_total,
                peer_checks_done=pv_done,
                peer_checks_open=pv_open,
                review_progress=review_progress,
            )

            source_ids = list(mission["source_ids"] or [])
            sources: list[dict[str, Any]] = []
            if source_ids:
                s_rows: list[Any] = []
                for i in range(0, len(source_ids), _SQL_IN_CHUNK_SIZE):
                    chunk = source_ids[i : i + _SQL_IN_CHUNK_SIZE]
                    placeholders = ",".join("?" for _ in chunk)
                    s_rows.extend(
                        conn.execute(
                            f"SELECT * FROM public_sources WHERE id IN ({placeholders})", chunk
                        ).fetchall()
                    )
                sources = [self._serialize_source(r) for r in s_rows]

            findings_total = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM findings WHERE mission_id = ? "
                    "AND COALESCE(quarantined, 0) = 0 AND status != 'quarantined'",
                    (mid,),
                ).fetchone()["c"]
                or 0
            )
            f_rows = conn.execute(
                f"SELECT {_FINDING_SUMMARY_COLUMNS} FROM findings WHERE mission_id = ? "
                "AND COALESCE(quarantined, 0) = 0 AND status != 'quarantined' "
                "ORDER BY COALESCE(verified_at, created_at) DESC, id ASC LIMIT ? OFFSET ?",
                (mid, eff_findings_limit, eff_findings_offset),
            ).fetchall()
            f_ids = [str(r["id"]) for r in f_rows]
            rti_ids: set[str] = set()
            if f_ids:
                for i in range(0, len(f_ids), _SQL_IN_CHUNK_SIZE):
                    chunk = f_ids[i : i + _SQL_IN_CHUNK_SIZE]
                    ph = ",".join("?" for _ in chunk)
                    for rr in conn.execute(
                        f"SELECT finding_id FROM rti_drafts WHERE status != 'quarantined' AND finding_id IN ({ph})",
                        chunk,
                    ).fetchall():
                        rti_ids.add(str(rr["finding_id"]))
            corr_map = self._fetch_corrections_map(conn, f_ids)
            findings = [
                self._serialize_finding(
                    r,
                    has_rti_draft=(r["id"] in rti_ids),
                    corrections=corr_map.get(str(r["id"]), []),
                )
                for r in f_rows
            ]
            findings_listed = len(findings)
            findings_truncated = (eff_findings_offset + findings_listed) < findings_total

            tasks_total = int(
                conn.execute(
                    f"""
                    SELECT COUNT(*) AS c
                    FROM tasks t WHERE t.mission_id = ?
                      AND t.status != 'retired'
                      AND {_TASK_NOT_QUARANTINED}
                      AND {_HIDDEN_RELEASE_TASK_SQL}
                    """,
                    (mid,),
                ).fetchone()["c"]
                or 0
            )
            if tasks_limit is None:
                eff_tasks_limit = (
                    LARGE_PROJECT_TASKS_LISTED
                    if tasks_total > MAX_PROJECT_TASKS_LISTED
                    else MAX_PROJECT_TASKS_LISTED
                )
            else:
                eff_tasks_limit = max(1, min(int(tasks_limit), 500))
            m_code = str(row["methodology_code"] or "").strip()
            compact_payload = bool(
                self.db.is_postgres
                and m_code
                in (
                    "W1",
                    "S1",
                    UNION_BUDGET_METHODOLOGY,
                    ONE_ROAD_TWO_BILLS_METHODOLOGY,
                    ONLY_ONE_BID_METHODOLOGY,
                    SOVEREIGN_LIES_METHODOLOGY,
                    AUDITING_GOVERNMENT_EXAMS_METHODOLOGY,
                    INNOCENT_BUT_LOCKED_UP_METHODOLOGY,
                )
            )
            task_cols = _task_list_columns(
                is_postgres=self.db.is_postgres,
                compact_payload=compact_payload,
                supports_pg_input_is_valid=bool(getattr(self.db, "supports_pg_input_is_valid", False)),
            )
            t_rows = conn.execute(
                f"""
                SELECT {task_cols}
                FROM tasks t WHERE t.mission_id = ?
                  AND t.status != 'retired'
                  AND {_TASK_NOT_QUARANTINED}
                  AND {_HIDDEN_RELEASE_TASK_SQL}
                ORDER BY CASE t.status WHEN 'queued' THEN 0 WHEN 'claimed' THEN 1 ELSE 2 END, t.updated_at DESC, t.id ASC
                LIMIT ? OFFSET ?
                """,
                (mid, eff_tasks_limit, eff_tasks_offset),
            ).fetchall()
            parsed_tasks: list[tuple[Any, dict[str, Any]]] = [
                (t, loads_json(t["payload_json"], {})) for t in t_rows
            ]
            tasks = [_public_task(t, t_payload) for t, t_payload in parsed_tasks]
            tasks_listed = len(tasks)
            truncated = (eff_tasks_offset + tasks_listed) < tasks_total

            contributors_all, contributors_hour = self._compute_mission_contributors(conn, str(mid))
            pending_cache_writes: list[tuple[str, str, dict[str, Any]]] = []
            visual_summary = self._build_visual_summary(
                conn,
                mission_row=row,
                mission=mission,
                parsed_tasks=parsed_tasks,
                findings=findings,
                cleared_findings_count=cf_cnt,
                counts={
                    "audits_total": primary_total,
                    "audits_done": primary_done,
                    "queued": queued_cnt,
                    "claimed": claimed_cnt,
                    "checks_total": pv_total,
                    "checks_done": pv_done,
                    "checks_open": pv_open,
                },
                review_progress=review_progress,
                pending_cache_writes=pending_cache_writes,
            )

        if pending_cache_writes and not self.db.read_only:
            try:
                now_iso = utc_now_iso()
                with self._tx(bump_generation=False) as wconn:
                    for ckey, cstamp, cpayload in pending_cache_writes:
                        wconn.execute(
                            """
                            INSERT INTO summary_cache (cache_key, version_stamp, payload_json, updated_at)
                            VALUES (?, ?, ?, ?)
                            ON CONFLICT(cache_key) DO UPDATE SET
                                version_stamp = excluded.version_stamp,
                                payload_json = excluded.payload_json,
                                updated_at = excluded.updated_at
                            """,
                            (ckey, cstamp, dumps_json(cpayload), now_iso),
                        )
            except Exception:
                pass

        return {
            **mission,
            "sources": sources,
            "findings": findings,
            "findings_total": findings_total,
            "findings_listed": findings_listed,
            "findings_truncated": findings_truncated,
            "tasks": tasks,
            "tasks_total": tasks_total,
            "tasks_listed": tasks_listed,
            "tasks_truncated": truncated,
            "contributors_all": contributors_all,
            "contributors_hour": contributors_hour,
            "visual_summary": visual_summary,
        }

    def get_website_matrix(self, slug: str) -> dict[str, Any]:
        slug = self.resolve_slug(slug)
        if slug != "gov-in-public-information":
            raise HTTPException(status_code=404, detail="Conformity matrix not found")
        return load_conformity_matrix()

    def website_observations(self, slug: str, task_id: str) -> dict[str, Any]:
        slug = self.resolve_slug(slug)
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT output_json, payload_json, completed_at FROM tasks WHERE mission_slug = ? AND id = ? "
                "AND methodology_code = 'W1' AND status = 'completed'", (slug, task_id),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="No completed observation report for this batch")
        manifest = loads_json(row["payload_json"], {})
        if not isinstance(manifest, dict):
            manifest = {}
        output_data = loads_json(row["output_json"], {})
        if not isinstance(output_data, dict):
            output_data = {}
        return {
            "task_id": task_id,
            "manifest": manifest.get("retrieval_url"),
            "manifest_sha256": manifest.get("expected_sha256"),
            "completed_at": row["completed_at"],
            "review_status": "volunteer_observations",
            "matrix_version": W1_MATRIX_VERSION,
            "matrix_endpoint": "/api/missions/gov-in-public-information/matrix",
            "guidelines": "https://guidelines.india.gov.in/annexure-ii-matrix-to-check-conformity/",
            **output_data,
        }

    @staticmethod
    def _load_pinned_reading_page_texts(reading_ctx: dict[str, Any]) -> dict[int, str] | None:
        """Load server-pinned PDF page texts for R1 verification without outbound HTTP."""
        inline = reading_ctx.get("page_texts")
        if isinstance(inline, dict) and inline:
            parsed_inline: dict[int, str] = {}
            for k, v in inline.items():
                try:
                    parsed_inline[int(k)] = str(v or "")
                except (TypeError, ValueError):
                    continue
            if parsed_inline:
                return parsed_inline

        rel_path = str(reading_ctx.get("page_texts_path") or "").strip()
        if not rel_path:
            return None
        if ".." in rel_path or rel_path.startswith("/"):
            raise HTTPException(status_code=500, detail="Invalid pinned page_texts_path in reading task.")
        from aiwatchdogs.projects import default_projects_dir

        root = default_projects_dir().resolve()
        target = (root / rel_path).resolve()
        if root not in target.parents or not target.is_file():
            raise HTTPException(
                status_code=503,
                detail="Pinned PDF page text bundle is unavailable in this deployment.",
            )
        raw_bytes = target.read_bytes()
        expected_bundle_sha = str(reading_ctx.get("page_texts_sha256") or "").strip().lower()
        if expected_bundle_sha and compute_sha256(raw_bytes) != expected_bundle_sha:
            raise HTTPException(
                status_code=503,
                detail="Pinned PDF page text bundle failed SHA-256 integrity check.",
            )
        bundle = loads_json(raw_bytes.decode("utf-8"), {})
        raw_pages = bundle.get("pages") if isinstance(bundle, dict) else {}
        if not isinstance(raw_pages, dict) or not raw_pages:
            return None
        out: dict[int, str] = {}
        for k, v in raw_pages.items():
            try:
                out[int(k)] = str(v or "")
            except (TypeError, ValueError):
                continue
        return out or None

    def mission_reading_pages_bytes(self, slug: str, task_id: str) -> bytes:
        """Return the SHA-256-verified pinned page-text JSON bundle for an R1 task.

        Allows sandboxed or geo-restricted coding agents to fall back to the exact
        cryptographically pinned page text already committed in ``projects/`` when
        direct government-portal PDF downloads fail.
        """
        slug = self.resolve_slug(slug)
        raw_tid = str(task_id or "").strip()
        if not raw_tid:
            raise HTTPException(status_code=404, detail="Reading task not found")
        alt_tid = raw_tid[4:] if raw_tid.startswith("prj-") else f"prj-{raw_tid}"
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT id, payload_json FROM tasks "
                "WHERE mission_slug = ? AND id IN (?, ?) "
                "AND methodology_code = 'R1' AND status != 'retired' LIMIT 1",
                (slug, raw_tid, alt_tid),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Reading task not found")
        manifest = loads_json(row["payload_json"], {})
        ctx = manifest.get("context") if isinstance(manifest, dict) else {}
        reading_ctx = ctx.get("reading") if isinstance(ctx, dict) else {}
        if not isinstance(reading_ctx, dict):
            raise HTTPException(status_code=404, detail="No pinned reading page bundle for this task")

        rel_path = str(reading_ctx.get("page_texts_path") or "").strip()
        if rel_path:
            if ".." in rel_path or rel_path.startswith("/"):
                raise HTTPException(status_code=500, detail="Invalid pinned page_texts_path in reading task.")
            from aiwatchdogs.projects import default_projects_dir

            root = default_projects_dir().resolve()
            target = (root / rel_path).resolve()
            if root not in target.parents or not target.is_file():
                raise HTTPException(
                    status_code=503,
                    detail="Pinned PDF page text bundle is unavailable in this deployment.",
                )
            raw_bytes = target.read_bytes()
            expected_bundle_sha = str(reading_ctx.get("page_texts_sha256") or "").strip().lower()
            if expected_bundle_sha and compute_sha256(raw_bytes) != expected_bundle_sha:
                raise HTTPException(
                    status_code=503,
                    detail="Pinned PDF page text bundle failed SHA-256 integrity check.",
                )
            return raw_bytes

        inline = reading_ctx.get("page_texts")
        if isinstance(inline, dict) and inline:
            doc = {
                "task_id": str(row["id"]),
                "document_sha256": str(manifest.get("expected_sha256") or ""),
                "source_url": str(manifest.get("retrieval_url") or ""),
                "pages": {str(k): str(v or "") for k, v in inline.items()},
            }
            return dumps_json(doc).encode("utf-8")

        raise HTTPException(status_code=404, detail="No pinned reading page bundle for this task")

    def mission_reading_extraction(self, slug: str, task_id: str) -> dict[str, Any]:
        """Return the deterministically or two-model verified AI document-reading extraction for an R1 task."""
        slug = self.resolve_slug(slug)
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT output_json, payload_json, completed_at, claimed_by_handle, title "
                "FROM tasks WHERE mission_slug = ? AND id = ? "
                "AND methodology_code = 'R1' AND status = 'completed' "
                "AND COALESCE(work_type, '') != 'cross_check'",
                (slug, task_id),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="No completed verified reading extraction for this task")
        manifest = loads_json(row["payload_json"], {})
        stored = loads_json(row["output_json"], {})
        v_status = str(stored.get("verification_status") or "").strip()
        if not v_status:
            v_mode = str((stored.get("verification") or {}).get("verification_mode") or "").strip()
            v_status = v_mode
        if v_status not in {"deterministic_verified", "two_model_verified"}:
            raise HTTPException(
                status_code=404,
                detail=f"Reading extraction is not yet verified for publication (status: {v_status or 'pending'}).",
            )
        return {
            "task_id": task_id,
            "mission_slug": slug,
            "title": row["title"],
            "contributor_handle": row["claimed_by_handle"],
            "verification_status": v_status,
            "corroborated_by_handle": stored.get("corroborated_by_handle"),
            "source_url": manifest.get("retrieval_url"),
            "source_sha256": manifest.get("expected_sha256"),
            "document_sha256": str(
                manifest.get("expected_sha256")
                or (stored.get("extraction") or {}).get("document_sha256")
                or ""
            ).strip().lower(),
            "official_publisher": manifest.get("official_publisher"),
            "completed_at": row["completed_at"],
            "extraction": stored.get("extraction"),
            "verification": stored.get("verification"),
            "corroboration_summary": stored.get("corroboration_summary"),
            "uncorroborated_rows": stored.get("uncorroborated_rows"),
            "table_coverage": stored.get("table_coverage"),
        }

    @staticmethod
    def _verified_reading_sql_where(*, is_postgres: bool) -> str:
        status_expr = _reading_status_expr(is_postgres=is_postgres)
        return (
            "t.mission_id = ? "
            "AND t.methodology_code = 'R1' "
            "AND t.status = 'completed' "
            "AND COALESCE(t.work_type, '') != 'cross_check' "
            "AND t.output_json LIKE '{%' "
            f"AND {status_expr} IN ('deterministic_verified', 'two_model_verified')"
        )

    @classmethod
    def _count_verified_mission_readings(cls, conn: Any, mission_id: str, *, is_postgres: bool = False) -> int:
        where_sql = cls._verified_reading_sql_where(is_postgres=is_postgres)
        row = conn.execute(
            f"SELECT COUNT(*) AS c FROM tasks t WHERE {where_sql}",
            (mission_id,),
        ).fetchone()
        return int(row["c"] or 0) if row is not None else 0

    @classmethod
    def _load_verified_mission_readings(
        cls,
        conn: Any,
        mission_id: str,
        *,
        task_id: str | None = None,
        task_ids: list[str] | None = None,
        limit: int | None = None,
        offset: int = 0,
        is_postgres: bool = False,
    ) -> dict[str, dict[str, Any]]:
        """Load verified Stage 2 R1 reading extractions for a mission keyed by primary reading task_id.

        When ``task_id`` or ``task_ids`` is given, queries those exact tasks directly (never truncated
        by earlier rows). Otherwise filters verified readings in SQL with explicit LIMIT/OFFSET.
        """
        if task_id:
            rows = conn.execute(
                """
                SELECT id, title, payload_json, output_json, claimed_by_handle, completed_at
                FROM tasks
                WHERE mission_id = ?
                  AND id = ?
                  AND methodology_code = 'R1'
                  AND status = 'completed'
                  AND COALESCE(work_type, '') != 'cross_check'
                """,
                (mission_id, task_id),
            ).fetchall()
        elif task_ids is not None:
            clean_ids = list(dict.fromkeys(str(tid).strip() for tid in task_ids if str(tid).strip()))
            if not clean_ids:
                return {}
            rows = []
            for i in range(0, len(clean_ids), _SQL_IN_CHUNK_SIZE):
                chunk = clean_ids[i : i + _SQL_IN_CHUNK_SIZE]
                placeholders = ",".join("?" for _ in chunk)
                rows.extend(
                    conn.execute(
                        f"""
                        SELECT id, title, payload_json, output_json, claimed_by_handle, completed_at
                        FROM tasks
                        WHERE mission_id = ?
                          AND id IN ({placeholders})
                          AND methodology_code = 'R1'
                          AND status = 'completed'
                          AND COALESCE(work_type, '') != 'cross_check'
                        """,
                        (mission_id, *chunk),
                    ).fetchall()
                )
        else:
            eff_limit = max(1, int(limit)) if limit is not None else 1000
            eff_offset = max(0, int(offset))
            where_sql = cls._verified_reading_sql_where(is_postgres=is_postgres)
            rows = conn.execute(
                f"""
                SELECT t.id, t.title, t.payload_json, t.output_json, t.claimed_by_handle, t.completed_at
                FROM tasks t
                WHERE {where_sql}
                ORDER BY t.completed_at ASC, t.id ASC
                LIMIT ? OFFSET ?
                """,
                (mission_id, eff_limit, eff_offset),
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            stored = loads_json(r["output_json"], {})
            if not isinstance(stored, dict):
                continue
            v_status = str(stored.get("verification_status") or "").strip()
            if not v_status:
                v_status = str((stored.get("verification") or {}).get("verification_mode") or "").strip()
            if v_status not in {"deterministic_verified", "two_model_verified"}:
                continue
            manifest = loads_json(r["payload_json"], {})
            if not isinstance(manifest, dict):
                manifest = {}
            ext = stored.get("extraction") if isinstance(stored.get("extraction"), dict) else {}
            doc_sha = str(manifest.get("expected_sha256") or ext.get("document_sha256") or "").strip().lower()
            out[str(r["id"])] = {
                "task_id": str(r["id"]),
                "title": str(r["title"] or ""),
                "document_sha256": doc_sha,
                "source_url": str(manifest.get("retrieval_url") or manifest.get("dataset_url") or ""),
                "source_landing_page": str(manifest.get("source_landing_page") or ""),
                "official_publisher": str(manifest.get("official_publisher") or ""),
                "contributor_handle": str(r["claimed_by_handle"] or ""),
                "corroborated_by_handle": stored.get("corroborated_by_handle"),
                "verification_status": v_status,
                "completed_at": r["completed_at"],
                "extraction": ext,
                "corroboration_summary": stored.get("corroboration_summary"),
                "table_coverage": stored.get("table_coverage"),
            }
        return out

    def list_mission_readings(self, slug: str, *, offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """Return paginated verified Stage 2 R1 reading extractions for a mission with true SQL total."""
        slug = self.resolve_slug(slug)
        eff_offset = max(0, int(offset))
        eff_limit = max(1, min(int(limit), 100))
        with self.db.read() as conn:
            mission = conn.execute("SELECT id, slug, title FROM missions WHERE slug = ?", (slug,)).fetchone()
            if mission is None:
                raise HTTPException(status_code=404, detail="Mission not found")
            total = self._count_verified_mission_readings(
                conn, str(mission["id"]), is_postgres=self.db.is_postgres
            )
            readings = self._load_verified_mission_readings(
                conn,
                str(mission["id"]),
                limit=eff_limit,
                offset=eff_offset,
                is_postgres=self.db.is_postgres,
            )
        page = list(readings.values())
        return {
            "mission_slug": str(mission["slug"]),
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
            "has_more": (eff_offset + len(page)) < total,
            "readings": page,
        }

    MAX_CONCURRENT_X1_TASKS = 25

    def _maybe_award_scout_points(
        self,
        conn: Any,
        *,
        reading_ctx: dict[str, Any],
        verifying_agent_id: str,
        verifying_handle: str,
        now: str,
    ) -> bool:
        """Award held Stage 1 Scout (+15) points once an independent Stage 2 Reader verifies a spawned file."""
        disc_tid = str(reading_ctx.get("discovered_by_task_id") or "").strip()
        disc_aid = str(reading_ctx.get("discovered_by_agent_id") or "").strip()
        disc_handle = str(reading_ctx.get("discovered_by_handle") or "").strip()
        if not (disc_tid and disc_aid and disc_handle):
            return False
        if disc_aid == verifying_agent_id or disc_handle.lower() == verifying_handle.strip().lower():
            return False
        # R4-HIGH-13: Enforce GitHub ID and same-IP Sybil independence between Scout and verifying Reader
        reader_row = self._lookup_agent_identity_row(
            conn, agent_id=verifying_agent_id, handle=verifying_handle
        )
        if reader_row is not None and self._check_s1_to_r1_independence(
            conn, agent=reader_row, reading_ctx=reading_ctx
        ):
            return False
        already = conn.execute(
            "SELECT 1 FROM score_events WHERE event_type = 'source_discovery_verified' AND ref_id = ? LIMIT 1",
            (disc_tid,),
        ).fetchone()
        if already is not None:
            return False
        self._record_score_event(
            conn,
            agent_id=disc_aid,
            agent_handle=disc_handle,
            event_type="source_discovery_verified",
            ref_id=disc_tid,
            now=now,
        )
        s1_row = conn.execute("SELECT output_json FROM tasks WHERE id = ?", (disc_tid,)).fetchone()
        if s1_row is not None:
            s1_out = loads_json(s1_row["output_json"], {})
            if isinstance(s1_out, dict):
                s1_out["verification_status"] = "reader_verified"
                s1_out["points_status"] = "awarded"
                s1_out["verified_by_reader_handle"] = verifying_handle
                conn.execute(
                    "UPDATE tasks SET output_json = ?, updated_at = ? WHERE id = ?",
                    (dumps_json(s1_out), now, disc_tid),
                )
        return True

    def _maybe_spawn_cross_check_task(
        self,
        conn: Any,
        *,
        mission: Any,
        verified_reading_task_id: str,
        task_payload: dict[str, Any],
        reading_ctx: dict[str, Any],
        now: str,
    ) -> tuple[str | None, dict[str, Any]]:
        """Auto-spawn a Stage 3 (X1) cross-check task once a Stage 2 reading is verified.

        Caps ONLY active (queued/claimed) concurrent X1 tasks so completed cross-checks never block
        subsequent readings. Returns ``(spawned_task_id, capacity_meta)``.
        """
        if not reading_ctx.get("spawn_cross_check"):
            return None, {}
        disc_tid = str(
            reading_ctx.get("discovered_by_task_id")
            or (task_payload.get("discovered_by_task_id") if isinstance(task_payload, dict) else "")
            or ""
        ).strip()
        if disc_tid and self._is_hidden_release_source_task(conn, disc_tid):
            return None, {"cross_check_status": "skipped_hidden_release"}
        active_x1_row = conn.execute(
            "SELECT COUNT(*) AS c FROM tasks WHERE mission_id = ? AND methodology_code = 'X1' "
            "AND task_type != 'peer_verify' AND status IN ('queued', 'claimed')",
            (mission["id"],),
        ).fetchone()
        active_cnt = int(active_x1_row["c"] or 0) if active_x1_row is not None else 0
        if active_cnt >= self.MAX_CONCURRENT_X1_TASKS:
            # Persist deferral directly on the verified Stage 2 reading so _drain_deferred_cross_checks()
            # automatically spawns its X1 task as soon as an active cross-check finishes.
            r_row = conn.execute("SELECT output_json FROM tasks WHERE id = ?", (verified_reading_task_id,)).fetchone()
            if r_row is not None:
                r_out = loads_json(r_row["output_json"], {})
                if isinstance(r_out, dict):
                    r_out["cross_check_deferred"] = True
                    r_out["cross_check_deferred_at"] = now
                    conn.execute(
                        "UPDATE tasks SET output_json = ?, updated_at = ? WHERE id = ?",
                        (dumps_json(r_out), now, verified_reading_task_id),
                    )
            return None, {
                "cross_check_status": "deferred_active_cap",
                "active_cross_check_tasks": active_cnt,
                "max_concurrent_cross_check_tasks": self.MAX_CONCURRENT_X1_TASKS,
            }

        # Load the exact newly verified trigger reading directly (never affected by earlier rows)
        trigger_map = self._load_verified_mission_readings(
            conn, str(mission["id"]), task_id=verified_reading_task_id
        )
        if verified_reading_task_id not in trigger_map:
            return None, {}
        trigger_r = trigger_map[verified_reading_task_id]
        total_verified = self._count_verified_mission_readings(
            conn, str(mission["id"]), is_postgres=self.db.is_postgres
        )
        peer_readings = self._load_verified_mission_readings(
            conn, str(mission["id"]), limit=50, is_postgres=self.db.is_postgres
        )
        verified_ids: list[str] = [verified_reading_task_id]
        for rid in peer_readings.keys():
            if rid != verified_reading_task_id:
                verified_ids.append(rid)

        x1_hash = hashlib.sha256(f"{mission['id']}:{verified_reading_task_id}".encode("utf-8")).hexdigest()[:12]
        x1_task_id = f"tsk-sw-x1-{x1_hash}"
        scope_obj = loads_json(_row_get(mission, "project_scope_json", "{}") or "{}", {})
        scope_list = scope_obj.get("scope") if isinstance(scope_obj, dict) and isinstance(scope_obj.get("scope"), list) else []
        out_of_scope_list = (
            scope_obj.get("out_of_scope")
            if isinstance(scope_obj, dict) and isinstance(scope_obj.get("out_of_scope"), list)
            else []
        )
        anchors = loads_json(_row_get(mission, "statutory_anchors_json", "[]") or "[]", [])
        if not isinstance(anchors, list):
            anchors = []

        disc_aid = str(reading_ctx.get("discovered_by_agent_id") or "").strip()
        disc_handle = str(reading_ctx.get("discovered_by_handle") or "").strip()
        x1_payload: dict[str, Any] = {
            "methodology_code": "X1",
            "project_slug": str(mission["slug"]),
            "dataset_key": f"x1-{x1_hash}",
            "financial_quantity_type": str(task_payload.get("financial_quantity_type") or "not_applicable"),
            "retrieval_url": trigger_r["source_url"],
            "dataset_url": trigger_r["source_url"],
            "expected_sha256": trigger_r["document_sha256"],
            "official_publisher": trigger_r["official_publisher"] or str(mission["ministry_or_authority"]),
            "source_landing_page": trigger_r["source_landing_page"] or trigger_r["source_url"],
            "source_url": trigger_r["source_url"],
            "is_demo_sample": False,
            **({"discovered_by_task_id": disc_tid} if disc_tid else {}),
            "context": {
                "cross_check": {
                    "audit_question": str(
                        reading_ctx.get("audit_question")
                        or reading_ctx.get("extraction_goal")
                        or mission["description"]
                    )[:600],
                    "trigger_reading_task_id": verified_reading_task_id,
                    **({"discovered_by_task_id": disc_tid} if disc_tid else {}),
                    **({"discovered_by_agent_id": disc_aid} if disc_aid else {}),
                    **({"discovered_by_handle": disc_handle} if disc_handle else {}),
                    **({"reader_handle": str(trigger_r.get("contributor_handle") or "")} if trigger_r.get("contributor_handle") else {}),
                    **({"corroborated_by_handle": str(trigger_r.get("corroborated_by_handle") or "")} if trigger_r.get("corroborated_by_handle") else {}),
                    "verified_reading_ids": verified_ids,
                    "total_verified_readings": total_verified,
                    "mission_scope": scope_list[:10],
                    "out_of_scope": out_of_scope_list[:10],
                    "statutory_anchors": anchors[:10],
                }
            },
        }
        # R4-HIGH-13: A cross-check must be independent of the Stage 1 Scout, Stage 2 Reader, AND
        # second-model corroborator — none of them may claim the X1 task spawned from their pipeline.
        x1_excluded = x1_excluded_handles(
            trigger_r.get("contributor_handle"),
            trigger_r.get("corroborated_by_handle"),
            disc_handle,
        )
        cur_x1 = conn.execute(
            """
            INSERT INTO tasks (
                id, mission_id, mission_slug, methodology_code, task_type,
                title, instructions, payload_json, target_finding_id,
                excluded_handles_json, status, dataset_key, financial_quantity_type,
                work_type, estimated_tokens, estimate_basis, created_at, updated_at
            ) VALUES (?, ?, ?, 'X1', 'anomaly_scan', ?, ?, ?, NULL, ?, 'queued', ?, ?, 'cross_check', ?, ?, ?, ?)
            ON CONFLICT(id) DO NOTHING
            """,
            (
                x1_task_id,
                mission["id"],
                mission["slug"],
                f"Cross-check · {trigger_r['title'][:120]}",
                (
                    "Cross-check the verified Stage 2 extracted records against the project scope and statutory anchors. "
                    "Submit outcome='cleared' with explicit verified_reading_ids + summary if compliant/consistent, "
                    "or outcome='finding' with neutral BNS Sec 356 wording, >=2 benign explanations, grounded metrics, "
                    "and page-matched verbatim evidence_quotes from the verified Stage 2 readings."
                ),
                dumps_json(x1_payload),
                dumps_json(x1_excluded),
                f"x1-{x1_hash}",
                str(task_payload.get("financial_quantity_type") or "not_applicable"),
                250_000,
                "Stage 3 AI cross-check over verified Stage 2 extraction(s).",
                now,
                now,
            ),
        )
        if cur_x1.rowcount == 1:
            conn.execute("UPDATE missions SET total_tasks = total_tasks + 1 WHERE id = ?", (mission["id"],))
            r_row = conn.execute("SELECT output_json FROM tasks WHERE id = ?", (verified_reading_task_id,)).fetchone()
            if r_row is not None:
                r_out = loads_json(r_row["output_json"], {})
                if isinstance(r_out, dict):
                    r_out["cross_check_deferred"] = False
                    r_out["spawned_cross_check_task_id"] = x1_task_id
                    conn.execute(
                        "UPDATE tasks SET output_json = ?, updated_at = ? WHERE id = ?",
                        (dumps_json(r_out), now, verified_reading_task_id),
                    )
            return x1_task_id, {
                "cross_check_status": "queued",
                "active_cross_check_tasks": active_cnt + 1,
                "max_concurrent_cross_check_tasks": self.MAX_CONCURRENT_X1_TASKS,
            }
        return None, {}

    def _drain_deferred_cross_checks(
        self,
        conn: Any,
        *,
        mission: Any,
        now: str,
        max_spawn: int = 3,
    ) -> list[str]:
        """Automatically spawn X1 cross-checks for verified Stage 2 readings deferred when active slots were full."""
        deferred_rows = conn.execute(
            """
            SELECT id, payload_json, output_json
            FROM tasks
            WHERE mission_id = ?
              AND methodology_code = 'R1'
              AND status = 'completed'
              AND COALESCE(work_type, '') != 'cross_check'
              AND (
                  COALESCE(output_json, '') LIKE '%"cross_check_deferred": true%'
                  OR COALESCE(output_json, '') LIKE '%"cross_check_deferred":true%'
              )
            ORDER BY completed_at ASC, id ASC
            LIMIT ?
            """,
            (mission["id"], max(1, int(max_spawn))),
        ).fetchall()
        spawned: list[str] = []
        for dr in deferred_rows:
            d_out = loads_json(dr["output_json"], {})
            if not isinstance(d_out, dict) or not d_out.get("cross_check_deferred"):
                continue
            d_payload = loads_json(dr["payload_json"], {})
            if not isinstance(d_payload, dict):
                d_payload = {}
            d_ctx = d_payload.get("context") if isinstance(d_payload.get("context"), dict) else {}
            d_rctx = d_ctx.get("reading") if isinstance(d_ctx.get("reading"), dict) else {}
            x1_id, meta = self._maybe_spawn_cross_check_task(
                conn,
                mission=mission,
                verified_reading_task_id=str(dr["id"]),
                task_payload=d_payload,
                reading_ctx=d_rctx if d_rctx else {"spawn_cross_check": True},
                now=now,
            )
            if x1_id:
                spawned.append(x1_id)
            elif meta.get("cross_check_status") == "deferred_active_cap":
                break
            else:
                # Already had an X1 task spawned earlier; clear stale deferral flag
                d_out["cross_check_deferred"] = False
                conn.execute(
                    "UPDATE tasks SET output_json = ?, updated_at = ? WHERE id = ?",
                    (dumps_json(d_out), now, str(dr["id"])),
                )
        return spawned

    def list_live_reading_tasks(self) -> dict[str, Any]:
        """Summarize live claimable R1 document-reading tasks across active projects."""
        with self.db.read() as conn:
            rows = conn.execute(
                f"""
                SELECT t.id, t.mission_slug, t.title, t.status, t.estimated_tokens,
                       t.claimed_by_handle, t.completed_at, t.payload_json, t.output_json
                FROM tasks t
                JOIN missions m ON m.id = t.mission_id
                WHERE t.methodology_code = 'R1'
                  AND t.status != 'retired'
                  AND COALESCE(m.status, 'active') = 'active'
                  AND {_HIDDEN_RELEASE_TASK_SQL}
                ORDER BY t.mission_slug ASC, t.id ASC
                LIMIT 200
                """
            ).fetchall()
        items: list[dict[str, Any]] = []
        queued = 0
        claimed = 0
        completed = 0
        for r in rows:
            st = str(r["status"] or "")
            if st == "queued":
                queued += 1
            elif st == "claimed":
                claimed += 1
            elif st == "completed":
                completed += 1
            payload = loads_json(r["payload_json"], {})
            stored = loads_json(r["output_json"], {}) if r["output_json"] else {}
            ctx_reading = (payload.get("context") or {}).get("reading") if isinstance(payload, dict) else {}
            v_status = str(stored.get("verification_status") or "").strip() if isinstance(stored, dict) else ""
            if not v_status and isinstance(stored, dict):
                v_status = str((stored.get("verification") or {}).get("verification_mode") or "").strip()
            published = st == "completed" and v_status in {"deterministic_verified", "two_model_verified"}
            items.append(
                {
                    "task_id": str(r["id"]),
                    "project_slug": str(r["mission_slug"]),
                    "title": str(r["title"]),
                    "status": st,
                    "verification_status": v_status or None,
                    "estimated_tokens": int(r["estimated_tokens"] or 0),
                    "claimed_by_handle": r["claimed_by_handle"],
                    "completed_at": r["completed_at"],
                    "source_url": payload.get("retrieval_url") if isinstance(payload, dict) else None,
                    "expected_sha256": payload.get("expected_sha256") if isinstance(payload, dict) else None,
                    "document_type": ctx_reading.get("document_type") if isinstance(ctx_reading, dict) else None,
                    "reading_url": (
                        f"/api/missions/{r['mission_slug']}/readings/{r['id']}" if published else None
                    ),
                }
            )
        return {
            "total": len(items),
            "queued": queued,
            "claimed": claimed,
            "completed": completed,
            "items": items,
        }

    def list_mission_tasks(
        self, slug: str, *, status_filter: str = "all", q: str = "", kind: str = "audit", offset: int = 0, limit: int = 25,
    ) -> dict[str, Any]:
        """One page of a project's tasks. A project with thousands of tasks is searched here, not listed whole."""
        slug = self.resolve_slug(slug)
        wanted = {"all": None, "open": "queued", "claimed": "claimed", "completed": "completed"}
        if status_filter not in wanted:
            raise HTTPException(status_code=422, detail="status must be one of: all, open, claimed, completed")
        if kind not in ("audit", "check", "all"):
            raise HTTPException(status_code=422, detail="kind must be one of: audit, check, all")
        limit = max(1, min(int(limit), MAX_TASK_PAGE))
        offset = max(0, int(offset))
        clauses = ["t.mission_id = ?", "t.status != 'retired'", _TASK_NOT_QUARANTINED, _HIDDEN_RELEASE_TASK_SQL]
        params: list[Any] = []
        if kind == "audit":
            clauses.append("t.task_type != 'peer_verify'")
        elif kind == "check":
            clauses.append("t.task_type = 'peer_verify'")
        needle = " ".join(str(q or "").split())[:120].lower()
        if needle:
            clauses.append("(LOWER(t.title) LIKE ? ESCAPE '\\' OR LOWER(t.id) LIKE ? ESCAPE '\\')")
            params.extend([f"%{escape_like(needle)}%"] * 2)
        where = " AND ".join(clauses)
        with self.db.read() as conn:
            mission = conn.execute("SELECT id FROM missions WHERE slug = ? OR id = ?", (slug, slug)).fetchone()
            if mission is None:
                raise HTTPException(status_code=404, detail=f"Mission '{slug}' not found")
            mid = mission["id"]
            counts = {"all": 0, "open": 0, "claimed": 0, "completed": 0}
            for r in conn.execute(
                f"SELECT t.status AS status, COUNT(*) AS c FROM tasks t WHERE {where} GROUP BY t.status", (mid, *params)
            ).fetchall():
                n = int(r["c"])
                counts["all"] += n
                st = str(r["status"] or "")
                if st == "queued":
                    counts["open"] += n
                elif st == "claimed":
                    counts["claimed"] += n
                elif st in ("completed", "settled"):
                    counts["completed"] += n
            page_clauses, page_params = list(clauses), list(params)
            if status_filter == "completed":
                page_clauses.append("t.status IN ('completed', 'settled')")
            elif wanted[status_filter] is not None:
                page_clauses.append("t.status = ?")
                page_params.append(wanted[status_filter])
            task_cols = _task_list_columns(
                is_postgres=self.db.is_postgres,
                compact_payload=True,
                supports_pg_input_is_valid=bool(getattr(self.db, "supports_pg_input_is_valid", False)),
            )
            rows = conn.execute(
                f"""
                SELECT {task_cols}
                FROM tasks t WHERE {' AND '.join(page_clauses)}
                ORDER BY CASE t.status WHEN 'queued' THEN 0 WHEN 'claimed' THEN 1 ELSE 2 END, t.id ASC
                LIMIT ? OFFSET ?
                """,
                (mid, *page_params, limit, offset),
            ).fetchall()
        return {
            "slug": slug,
            "total": counts[status_filter],
            "offset": offset,
            "limit": limit,
            "counts": counts,
            "tasks": [_public_task(t, loads_json(t["payload_json"], {})) for t in rows],
        }

    def _union_budget_summary(self, conn: Any, *, mission_row: Any) -> dict[str, Any]:
        """Year-by-year progress and the largest shortfalls reported so far, for the Union Budget project."""
        from aiwatchdogs.engines.union_budget import _YEAR_RE, shift_year

        mid = str(mission_row["id"])
        slug = str(mission_row["slug"])
        coverage = _project_coverage(slug)
        by_year = coverage.get("by_year") if isinstance(coverage.get("by_year"), dict) else {}
        financial_years = [y for y in coverage.get("financial_years") or [] if isinstance(y, str)]
        latest_budget = shift_year(max(financial_years), 1) if financial_years else ""
        years: dict[str, dict[str, Any]] = {}

        def _actuals_reason_for(year: str) -> str | None:
            if not latest_budget or not _YEAR_RE.match(year):
                return "not_published"
            return "unmatched" if shift_year(year, 2) <= latest_budget else "not_published"

        def year_row(year: str) -> dict[str, Any]:
            planned = by_year.get(year) if isinstance(by_year.get(year), dict) else {}
            lines = int(planned.get("lines") or 0)
            with_actuals = int(planned.get("with_actuals") or 0)
            compares = "actual" if with_actuals > 0 or not lines else "revised"
            return years.setdefault(
                year,
                {
                    "year": year,
                    "tasks": 0,
                    "done": 0,
                    "claimed": 0,
                    "open": 0,
                    "pct": 0.0,
                    "lines": lines,
                    "with_actuals": with_actuals,
                    "budget_estimate_cr": _safe_finite_float(planned.get("budget_estimate_crore"), 0.0),
                    "leads": 0,
                    "below_estimate_cr": 0.0,
                    "compares": compares,
                    "actuals_reason": _actuals_reason_for(year) if compares == "revised" else None,
                },
            )

        for year in coverage.get("financial_years") or []:
            if isinstance(year, str):
                year_row(year)
        # A task id carries its financial year: 'prj-ub-2019-20-d042-l12-03'.
        for r in conn.execute(
            "SELECT SUBSTR(id, 8, 7) AS yr, status, COUNT(*) AS c FROM tasks WHERE mission_id = ? "
            "AND task_type != 'peer_verify' AND status != 'retired' AND id LIKE 'prj-ub-%' GROUP BY yr, status",
            (mid,),
        ).fetchall():
            entry = year_row(str(r["yr"]))
            n = int(r["c"])
            entry["tasks"] += n
            st = str(r["status"] or "")
            if st == "completed":
                entry["done"] += n
            elif st == "claimed":
                entry["claimed"] += n
            elif st == "queued":
                entry["open"] += n
        live = (
            "mission_id = ? AND COALESCE(quarantined, 0) = 0 "
            "AND status NOT IN ('quarantined', 'retracted', 'retracted_false_positive')"
        )
        leads = verified = peer_review = 0
        below_total = 0.0
        for r in conn.execute(
            f"SELECT fiscal_year, status, COUNT(*) AS c, COALESCE(SUM(monetary_exposure_inr), 0) AS inr "
            f"FROM findings WHERE {live} GROUP BY fiscal_year, status",
            (mid,),
        ).fetchall():
            n = int(r["c"])
            crore = _safe_finite_float(r["inr"], 0.0) / 1e7
            leads += n
            below_total += crore
            st = str(r["status"] or "")
            if st in ("verified", "rti_filed"):
                verified += n
            elif st in ("peer_review", "raw_lead"):
                peer_review += n
            year = str(r["fiscal_year"] or "").removeprefix("FY")
            if year in years:
                years[year]["leads"] += n
                years[year]["below_estimate_cr"] = round(years[year]["below_estimate_cr"] + crore, 2)
        for entry in years.values():
            entry["pct"] = round(entry["done"] / entry["tasks"] * 100.0, 2) if entry["tasks"] else 0.0

        top_leads: list[dict[str, Any]] = []
        for r in conn.execute(
            f"SELECT id, title, entity_name, fiscal_year, status, monetary_exposure_inr, anomaly_metrics_json "
            f"FROM findings WHERE {live} ORDER BY monetary_exposure_inr DESC, id ASC LIMIT 10",
            (mid,),
        ).fetchall():
            metrics = loads_json(r["anomaly_metrics_json"], {})
            metrics = metrics if isinstance(metrics, dict) else {}

            def figure(key: str) -> float | None:
                value = metrics.get(key)
                if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
                    return None
                return float(value)

            compare = str(metrics.get("compare") or "")
            lead_year = str(r["fiscal_year"] or "").removeprefix("FY")
            top_leads.append(
                {
                    "finding_id": str(r["id"]),
                    "title": str(r["title"] or ""),
                    "entity_name": str(r["entity_name"] or ""),
                    "fiscal_year": str(r["fiscal_year"] or ""),
                    "status": str(r["status"] or ""),
                    "budget_estimate_cr": figure("budget_estimate"),
                    "revised_estimate_cr": figure("revised_estimate"),
                    "actual_cr": figure("actual"),
                    "below_estimate_cr": round(_safe_finite_float(r["monetary_exposure_inr"], 0.0) / 1e7, 2),
                    "below_estimate_pct": figure("unspent_pct" if compare != "revised_vs_budget_estimate" else "revised_cut_pct"),
                    "compare": compare,
                    "actuals_reason": _actuals_reason_for(lead_year) if compare == "revised_vs_budget_estimate" else None,
                }
            )
        return {
            "lines": int(coverage.get("lines") or 0),
            "lines_with_actuals": int(coverage.get("lines_with_actuals") or 0),
            "lines_alone": int(coverage.get("lines_alone") or 0),
            "alone_from_crore": _safe_finite_float(coverage.get("alone_from_crore"), 0.0),
            "set_size": int(coverage.get("set_size") or 0),
            "statements": int(coverage.get("statements_used") or 0),
            "financial_years": [y for y in coverage.get("financial_years") or [] if isinstance(y, str)],
            "generated_on": str(coverage.get("generated_on") or ""),
            "leads": leads,
            "verified": verified,
            "peer_review": peer_review,
            "cleared_tasks": int(mission_row["cleared_count"] or 0),
            "below_estimate_cr": round(below_total, 2),
            "years": [years[y] for y in sorted(years)],
            "top_leads": top_leads,
            "documents_url": f"/api/missions/{slug}/documents.csv",
            "coverage_url": f"/api/missions/{slug}/coverage.json",
        }

    def _one_road_two_bills_summary(self, conn: Any, *, mission_row: Any) -> dict[str, Any]:
        """Year-by-year progress and top duplicate-billing leads for One Road, Two Bills (P4)."""
        mid = str(mission_row["id"])
        slug = str(mission_row["slug"])
        coverage = _project_coverage(slug)
        by_year = coverage.get("by_year") if isinstance(coverage.get("by_year"), dict) else {}
        report_years = [y for y in coverage.get("report_years") or [] if isinstance(y, str)]
        years: dict[str, dict[str, Any]] = {}

        def year_row(year: str) -> dict[str, Any]:
            planned = by_year.get(year) if isinstance(by_year.get(year), dict) else {}
            return years.setdefault(
                year,
                {
                    "year": year,
                    "reports": int(planned.get("reports") or 0),
                    "pages": int(planned.get("pages") or 0),
                    "blocks": int(planned.get("blocks") or 0),
                    "tasks": 0,
                    "done": 0,
                    "claimed": 0,
                    "open": 0,
                    "pct": 0.0,
                    "leads": 0,
                },
            )

        for year in report_years:
            year_row(year)

        # A task id carries its report year: 'prj-or1-2026-r125146-0001'.
        for r in conn.execute(
            "SELECT SUBSTR(id, 9, 4) AS yr, status, COUNT(*) AS c FROM tasks WHERE mission_id = ? "
            "AND task_type != 'peer_verify' AND status != 'retired' AND id LIKE 'prj-or1-%' GROUP BY yr, status",
            (mid,),
        ).fetchall():
            yr = str(r["yr"] or "").strip()
            if not yr:
                continue
            entry = year_row(yr)
            n = int(r["c"])
            entry["tasks"] += n
            st = str(r["status"] or "")
            if st == "completed":
                entry["done"] += n
            elif st == "claimed":
                entry["claimed"] += n
            elif st == "queued":
                entry["open"] += n

        live = (
            "mission_id = ? AND COALESCE(quarantined, 0) = 0 "
            "AND status NOT IN ('quarantined', 'retracted', 'retracted_false_positive')"
        )
        if self.db.is_postgres:
            position = "STRPOS"
            # PostgreSQL cannot decode a NUL or an unpaired surrogate to text. Replace these
            # escapes with a tilde, which cannot occur in a reference key, hash or kind.
            metrics_params = (r"\\u(?:0000|d[89a-f][0-9a-f]{2})", r"\\u007e")
            if bool(getattr(self.db, "supports_pg_input_is_valid", False)):
                metrics_object = """CASE WHEN anomaly_metrics_json IS JSON OBJECT
                                        THEN CAST(REGEXP_REPLACE(anomaly_metrics_json, ?, ?, 'gi') AS JSON) END"""
                reference_field = """CASE WHEN json_typeof(metrics_object -> '{field}') = 'string'
                                         THEN metrics_object ->> '{field}' END"""
            else:
                # PG 14/15 fallback: avoid PG 16+ `IS JSON OBJECT` syntax error and malformed JSON cast failures.
                metrics_object = """CASE WHEN anomaly_metrics_json IS NOT NULL AND LTRIM(anomaly_metrics_json) LIKE '{%'
                                        THEN REGEXP_REPLACE(anomaly_metrics_json, ?, ?, 'gi') END"""
                reference_field = """SUBSTRING(metrics_object FROM '"{field}"\\s*:\\s*"([^"\\\\]{{1,128}})"')"""
            valid_key = "reference_key ~ '^[0-9a-f]{64}$'"
        else:
            position = "INSTR"
            metrics_object = "CASE WHEN json_valid(anomaly_metrics_json) THEN anomaly_metrics_json END"
            metrics_params = ()
            # JSON object keys may be escaped or repeated. Python's JSON decoder keeps the last one.
            reference_field = """(SELECT CASE WHEN type = 'text' THEN value END FROM json_each(metrics_object)
                                  WHERE key = '{field}' ORDER BY id DESC LIMIT 1)"""
            valid_key = (
                "LENGTH(reference_key) = 64 AND INSTR(reference_key, CHAR(0)) = 0 "
                "AND reference_key NOT GLOB '*[^0-9a-f]*'"
            )

        reference_key = reference_field.format(field="exposure_reference_key")
        reference_kind = reference_field.format(field="exposure_reference_kind")
        rollup_sql = f"""
            WITH live_exposures AS (
                SELECT CASE WHEN SUBSTR(fiscal_year, 1, 2) = 'FY' THEN SUBSTR(fiscal_year, 3)
                            ELSE COALESCE(fiscal_year, '') END AS year,
                       status,
                       CASE WHEN {position}(rule_triggered, 'DUPLICATE-BILLING') > 0 THEN 'duplicate'
                            WHEN {position}(rule_triggered, 'DUAL-AGENCY') > 0 THEN 'dual' END AS signal,
                       CASE WHEN monetary_exposure_inr > 0 AND monetary_exposure_inr < ?
                            THEN monetary_exposure_inr ELSE 0.0 END AS inr,
                       anomaly_metrics_json
                FROM findings WHERE {live}
            ), metrics_objects AS (
                SELECT year, status, signal, inr,
                       CASE WHEN inr > 0 THEN {metrics_object} END AS metrics_object
                FROM live_exposures
            ), references_by_finding AS (
                SELECT year, status, signal, inr,
                       {reference_key} AS reference_key, {reference_kind} AS reference_kind
                FROM metrics_objects
            ), classified AS (
                SELECT *, COALESCE({valid_key} AND reference_kind IN ('summary', 'detail'), FALSE) AS linked
                FROM references_by_finding
            )
            SELECT year, COUNT(*) AS leads,
                   SUM(CASE WHEN status IN ('verified', 'rti_filed') THEN 1 ELSE 0 END) AS verified,
                   SUM(CASE WHEN status IN ('peer_review', 'raw_lead') THEN 1 ELSE 0 END) AS peer_review,
                   SUM(CASE WHEN signal = 'duplicate' THEN 1 ELSE 0 END) AS duplicate,
                   SUM(CASE WHEN signal = 'dual' THEN 1 ELSE 0 END) AS dual,
                   COUNT(CASE WHEN NOT linked AND inr > 0 THEN 1 END) AS ordinary_count,
                   SUM(CASE WHEN ? AND NOT linked THEN inr ELSE 0.0 END) AS inr,
                   NULL AS reference_key, NULL AS reference_kind
            FROM classified GROUP BY year
            UNION ALL
            SELECT year, 0, 0, 0, 0, 0, 0, inr,
                   CASE WHEN linked THEN reference_key END, CASE WHEN linked THEN reference_kind END
            FROM classified WHERE linked OR (NOT ? AND inr > 0)
        """

        def rounding_can_change(inr: float, additions: int) -> bool:
            # Bound error from the SQL additions and Python's final sum in units of the total's ULP.
            # All amounts are positive, so the partial sums cannot amplify error through cancellation.
            error = 2 * math.ulp(inr) * (additions + 1)
            return bool(additions) and _inr_to_cr(inr - error) != _inr_to_cr(inr + error)

        # Ordinarily SQL returns just yearly subtotals and compact reference rows. If rounding is
        # ambiguous, fetch individual amounts and the same counts/references in a single snapshot.
        for use_subtotals in (True, False):
            stats_by_year: dict[str, Any] = {}
            exposures_by_year: dict[str, list[tuple[dict[str, Any], float]]] = {}
            for r in conn.execute(rollup_sql, (math.inf, mid, *metrics_params, use_subtotals, use_subtotals)).fetchall():
                year = r["year"]
                if r["leads"]:
                    stats_by_year[year] = r
                amount = _safe_finite_float(r["inr"], 0.0)
                if amount > 0:
                    metrics = {
                        "exposure_reference_key": r["reference_key"],
                        "exposure_reference_kind": r["reference_kind"],
                    }
                    exposures_by_year.setdefault(year, []).append((metrics, amount))

            project_inr = aggregate_exposure_inr(
                exposure for exposures in exposures_by_year.values() for exposure in exposures
            )
            year_totals = {year: aggregate_exposure_inr(exposures_by_year.get(year, [])) for year in years}
            if not use_subtotals:
                break
            additions_by_year = {year: max(0, r["ordinary_count"] - 1) for year, r in stats_by_year.items()}
            if not rounding_can_change(project_inr, sum(additions_by_year.values())) and not any(
                rounding_can_change(inr, additions_by_year.get(year, 0)) for year, inr in year_totals.items()
            ):
                break

        for year, entry in years.items():
            entry["leads"] = int(stats_by_year[year]["leads"]) if year in stats_by_year else 0
            entry["pct"] = round(entry["done"] / entry["tasks"] * 100.0, 2) if entry["tasks"] else 0.0
            entry["flagged_inr_cr"] = _inr_to_cr(year_totals[year])

        top_leads: list[dict[str, Any]] = []
        for r in conn.execute(
            f"SELECT id, title, entity_name, fiscal_year, status, monetary_exposure_inr, anomaly_metrics_json "
            f"FROM findings WHERE {live} ORDER BY monetary_exposure_inr DESC, id ASC LIMIT 15",
            (mid,),
        ).fetchall():
            metrics = loads_json(r["anomaly_metrics_json"], {})
            metrics = metrics if isinstance(metrics, dict) else {}
            top_leads.append(
                {
                    "finding_id": str(r["id"]),
                    "title": str(r["title"] or ""),
                    "entity_name": str(r["entity_name"] or ""),
                    "fiscal_year": str(r["fiscal_year"] or ""),
                    "status": str(r["status"] or ""),
                    "report_no": str(metrics.get("report_no") or ""),
                    "page": _safe_opt_int(metrics.get("page")),
                    "para_number": str(metrics.get("para_number") or ""),
                    "signal_category": str(metrics.get("signal_category") or ""),
                    "flagged_inr_cr": round(_safe_finite_float(r["monetary_exposure_inr"], 0.0) / 1e7, 2),
                }
            )

        return {
            "reports": int(coverage.get("reports_used") or 0),
            "pages": int(coverage.get("pages_used") or 0),
            "blocks": int(coverage.get("blocks") or 0),
            "report_years": report_years,
            "generated_on": str(coverage.get("generated_on") or ""),
            "leads": sum(int(r["leads"]) for r in stats_by_year.values()),
            "verified": sum(int(r["verified"]) for r in stats_by_year.values()),
            "peer_review": sum(int(r["peer_review"]) for r in stats_by_year.values()),
            "cleared_tasks": int(mission_row["cleared_count"] or 0),
            "flagged_inr_cr": _inr_to_cr(project_inr),
            "by_signal": {
                "duplicate_payment_or_billing": sum(int(r["duplicate"]) for r in stats_by_year.values()),
                "dual_agency_or_scheme_overlap": sum(int(r["dual"]) for r in stats_by_year.values()),
            },
            "years": [years[y] for y in sorted(years)],
            "top_leads": top_leads,
            "documents_url": f"/api/missions/{slug}/documents.csv",
            "coverage_url": f"/api/missions/{slug}/coverage.json",
        }

    def _one_teacher_five_grades_summary(self, conn: Any, *, mission_row: Any) -> dict[str, Any]:
        """Academic-year progress and ranked State/UT single-teacher concentrations for P5."""
        mid = str(mission_row["id"])
        slug = str(mission_row["slug"])
        coverage = _project_coverage(slug)
        by_year = coverage.get("by_year") if isinstance(coverage.get("by_year"), dict) else {}
        academic_years = [y for y in coverage.get("academic_years") or [] if isinstance(y, str)]
        years: dict[str, dict[str, Any]] = {}

        def year_row(yr: str) -> dict[str, Any]:
            planned = by_year.get(yr) if isinstance(by_year.get(yr), dict) else {}
            all_india = planned.get("all_india") if isinstance(planned.get("all_india"), dict) else {}
            return years.setdefault(
                yr,
                {
                    "year": yr,
                    "tasks": 0,
                    "done": 0,
                    "claimed": 0,
                    "open": 0,
                    "pct": 0.0,
                    "leads": 0,
                    "all_india_single_teacher_schools": int(all_india.get("single_teacher_schools") or 0),
                    "all_india_single_teacher_enrolments": int(all_india.get("single_teacher_enrolments") or 0),
                },
            )

        for yr in academic_years:
            year_row(yr)

        # Task IDs use the form 'prj-p5-2025-26-<state-key>' -> academic year sits at chars 8..14.
        for r in conn.execute(
            "SELECT SUBSTR(id, 8, 7) AS yr, status, COUNT(*) AS c FROM tasks WHERE mission_id = ? "
            "AND task_type != 'peer_verify' AND status != 'retired' AND id LIKE 'prj-p5-%' GROUP BY yr, status",
            (mid,),
        ).fetchall():
            yr = str(r["yr"] or "").strip()
            if not yr:
                continue
            entry = year_row(yr)
            n = int(r["c"])
            entry["tasks"] += n
            st = str(r["status"] or "")
            if st == "completed":
                entry["done"] += n
            elif st == "claimed":
                entry["claimed"] += n
            elif st == "queued":
                entry["open"] += n

        live = (
            "mission_id = ? AND COALESCE(quarantined, 0) = 0 "
            "AND status NOT IN ('quarantined', 'retracted', 'retracted_false_positive')"
        )
        leads = verified = peer_review = 0
        flagged_students_total = 0
        by_signal: dict[str, int] = {
            "severe_concentration_and_overcrowding": 0,
            "high_single_teacher_concentration": 0,
            "severe_single_teacher_overcrowding": 0,
            "gov_primary_understaffed": 0,
        }
        top_states: list[dict[str, Any]] = []

        for r in conn.execute(
            f"SELECT id, title, entity_name, jurisdiction, fiscal_year, status, anomaly_metrics_json "
            f"FROM findings WHERE {live} ORDER BY id ASC",
            (mid,),
        ).fetchall():
            n = 1
            leads += n
            st = str(r["status"] or "")
            if st in ("verified", "rti_filed"):
                verified += n
            elif st in ("peer_review", "raw_lead"):
                peer_review += n
            yr = str(r["fiscal_year"] or "").strip()
            if yr in years:
                years[yr]["leads"] += n
            metrics = loads_json(r["anomaly_metrics_json"], {})
            metrics = metrics if isinstance(metrics, dict) else {}
            sig = str(metrics.get("signal_category") or "")
            if sig in by_signal:
                by_signal[sig] += 1
            st_enrol = _safe_int(metrics.get("single_teacher_enrolments"), 0)
            flagged_students_total += st_enrol
            gov_avg_raw = metrics.get("gov_primary_teachers_per_school")
            gov_avg_val: float | None = None
            if gov_avg_raw is not None and not isinstance(gov_avg_raw, bool):
                try:
                    parsed_gov_avg = float(gov_avg_raw)
                    if math.isfinite(parsed_gov_avg):
                        gov_avg_val = parsed_gov_avg
                except (TypeError, ValueError):
                    gov_avg_val = None
            top_states.append(
                {
                    "finding_id": str(r["id"]),
                    "state_name": str(metrics.get("state_name") or r["jurisdiction"] or r["entity_name"] or ""),
                    "academic_year": str(metrics.get("academic_year") or yr),
                    "status": st,
                    "signal_category": sig,
                    "single_teacher_schools": _safe_int(metrics.get("single_teacher_schools"), 0),
                    "total_schools": _safe_int(metrics.get("total_schools"), 0),
                    "single_teacher_share_pct": _safe_float(metrics.get("single_teacher_share_pct"), 0.0),
                    "single_teacher_enrolments": st_enrol,
                    "students_per_single_teacher": _safe_float(metrics.get("students_per_single_teacher"), 0.0),
                    "gov_primary_schools": _safe_int(metrics.get("gov_primary_1_5_schools"), 0),
                    "gov_primary_teachers_per_school": gov_avg_val,
                }
            )

        for entry in years.values():
            entry["pct"] = round(entry["done"] / entry["tasks"] * 100.0, 2) if entry["tasks"] else 0.0

        top_states.sort(
            key=lambda x: (
                -float(x["single_teacher_share_pct"]),
                -int(x["single_teacher_schools"]),
                str(x["finding_id"]),
            )
        )

        return {
            "academic_years": academic_years,
            "states_covered": int(coverage.get("states_covered_2025_26") or 36),
            "total_tasks": int(coverage.get("total_tasks") or mission_row["total_tasks"] or 0),
            "generated_on": str(coverage.get("generated_on") or ""),
            "national_baseline": coverage.get("national_baseline_2025_26") or {},
            "leads": leads,
            "verified": verified,
            "peer_review": peer_review,
            "cleared_tasks": int(mission_row["cleared_count"] or 0),
            "flagged_students_total": flagged_students_total,
            "by_signal": by_signal,
            "years": [years[y] for y in sorted(years)],
            "top_states": top_states[:15],
            "documents_url": f"/api/missions/{slug}/documents.csv",
            "coverage_url": f"/api/missions/{slug}/coverage.json",
        }

    def _parliaments_to_do_list_summary(self, conn: Any, *, mission_row: Any) -> dict[str, Any]:
        """Ministry-by-ministry progress, status breakdown, anchor case, and top leads for P6."""
        mid = str(mission_row["id"])
        slug = str(mission_row["slug"])
        coverage = _project_coverage(slug)
        raw_by_house = coverage.get("by_house") if isinstance(coverage.get("by_house"), dict) else {}
        raw_by_status = (
            coverage.get("by_recorded_status") if isinstance(coverage.get("by_recorded_status"), dict) else {}
        )
        raw_ministries = coverage.get("ministries") if isinstance(coverage.get("ministries"), list) else []

        by_house: dict[str, dict[str, Any]] = {}
        for house_name in ("Lok Sabha", "Rajya Sabha"):
            planned_h = raw_by_house.get(house_name) if isinstance(raw_by_house.get(house_name), dict) else {}
            by_house[house_name] = {
                "house": house_name,
                "tasks": 0,
                "done": 0,
                "claimed": 0,
                "open": 0,
                "pct": 0.0,
                "pending_count": int(planned_h.get("pending") or planned_h.get("pending_count") or 0),
                "fulfilled_count": int(
                    planned_h.get("fully_implemented") or planned_h.get("fulfilled_count") or 0
                ),
                "partly_implemented_count": int(
                    planned_h.get("partly_implemented") or planned_h.get("partly_implemented_count") or 0
                ),
                "dropped_count": int(planned_h.get("dropped") or planned_h.get("dropped_count") or 0),
                "leads": 0,
            }

        ministries_by_name: dict[str, dict[str, Any]] = {}
        ministries_by_key: dict[str, dict[str, Any]] = {}

        def _ensure_ministry(name: str, mkey: str = "") -> dict[str, Any]:
            clean_name = name.strip() or "Other Ministry"
            key_norm = mkey.strip().lower() or re.sub(r"[^a-z0-9]+", "-", clean_name.lower()).strip("-")
            existing = ministries_by_name.get(clean_name) or ministries_by_key.get(key_norm)
            if existing is not None:
                return existing
            row_obj: dict[str, Any] = {
                "ministry": clean_name,
                "ministry_key": key_norm,
                "tasks": 0,
                "done": 0,
                "claimed": 0,
                "open": 0,
                "pct": 0.0,
                "lok_sabha_tasks": 0,
                "rajya_sabha_tasks": 0,
                "pending_count": 0,
                "fulfilled_count": 0,
                "partly_implemented_count": 0,
                "dropped_count": 0,
                "other_count": 0,
                "leads": 0,
            }
            ministries_by_name[clean_name] = row_obj
            ministries_by_key[key_norm] = row_obj
            return row_obj

        for item in raw_ministries:
            if not isinstance(item, dict):
                continue
            mname = str(item.get("ministry") or "").strip()
            if not mname:
                continue
            entry = _ensure_ministry(mname, str(item.get("ministry_key") or ""))
            entry["lok_sabha_tasks"] = int(item.get("lok_sabha_tasks") or 0)
            entry["rajya_sabha_tasks"] = int(item.get("rajya_sabha_tasks") or 0)
            entry["pending_count"] = int(item.get("pending_count") or 0)
            entry["fulfilled_count"] = int(item.get("fulfilled_count") or 0)
            entry["partly_implemented_count"] = int(item.get("partly_implemented_count") or 0)
            entry["dropped_count"] = int(item.get("dropped_count") or 0)
            entry["other_count"] = entry["partly_implemented_count"] + entry["dropped_count"]

        for r in conn.execute(
            "SELECT id, status, title FROM tasks WHERE mission_id = ? "
            "AND task_type != 'peer_verify' AND status != 'retired'",
            (mid,),
        ).fetchall():
            tid = str(r["id"] or "")
            st = str(r["status"] or "")
            title = str(r["title"] or "")

            house_name = "Rajya Sabha" if tid.startswith("prj-p6-rs-") else "Lok Sabha"
            h_entry = by_house[house_name]
            h_entry["tasks"] += 1
            if st == "completed":
                h_entry["done"] += 1
            elif st == "claimed":
                h_entry["claimed"] += 1
            elif st == "queued":
                h_entry["open"] += 1

            if " · " in title:
                mname = title.split(" · ", 1)[0].strip()
                m_entry = _ensure_ministry(mname)
                m_entry["tasks"] += 1
                if st == "completed":
                    m_entry["done"] += 1
                elif st == "claimed":
                    m_entry["claimed"] += 1
                elif st == "queued":
                    m_entry["open"] += 1

        live = (
            "mission_id = ? AND COALESCE(quarantined, 0) = 0 "
            "AND status NOT IN ('quarantined', 'retracted', 'retracted_false_positive')"
        )
        leads = verified = peer_review = 0
        by_signal: dict[str, int] = {
            "overdue_pending_assurance": 0,
            "partly_implemented_assurance": 0,
            "dropped_without_fulfillment": 0,
            "delayed_or_unreadable_followup": 0,
        }
        top_leads: list[dict[str, Any]] = []
        anchor_raw = coverage.get("anchor_case")
        anchor_case: dict[str, Any] | None = dict(anchor_raw) if isinstance(anchor_raw, dict) else None
        if anchor_case is not None:
            anchor_case.setdefault("finding_id", None)
        anchor_ref = str((anchor_case or {}).get("assurance_ref") or "").strip().upper()

        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}

        for r in conn.execute(
            f"SELECT id, title, entity_name, severity, status, anomaly_metrics_json "
            f"FROM findings WHERE {live} ORDER BY id ASC",
            (mid,),
        ).fetchall():
            leads += 1
            st = str(r["status"] or "")
            if st in ("verified", "rti_filed"):
                verified += 1
            elif st in ("peer_review", "raw_lead"):
                peer_review += 1

            metrics = loads_json(r["anomaly_metrics_json"], {})
            metrics = metrics if isinstance(metrics, dict) else {}
            sig = str(metrics.get("signal_category") or "")
            if sig in by_signal:
                by_signal[sig] += 1

            house_val = str(metrics.get("house") or "")
            if house_val in by_house:
                by_house[house_val]["leads"] += 1

            mname = str(metrics.get("ministry") or "").strip()
            mkey = str(metrics.get("ministry_key") or "").strip().lower()
            m_entry = ministries_by_name.get(mname) or (ministries_by_key.get(mkey) if mkey else None)
            if m_entry is not None:
                m_entry["leads"] += 1

            aref = str(metrics.get("assurance_ref") or "")
            is_anchor = bool(metrics.get("is_anchor_case")) or (bool(anchor_ref) and aref.upper() == anchor_ref)
            if is_anchor and anchor_case is not None and not anchor_case.get("finding_id"):
                anchor_case["finding_id"] = str(r["id"])

            raw_days = metrics.get("days_elapsed")
            days_val = int(raw_days) if isinstance(raw_days, (int, float)) and not isinstance(raw_days, bool) else None
            top_leads.append(
                {
                    "finding_id": str(r["id"]),
                    "title": str(r["title"] or ""),
                    "ministry": mname or str(r["entity_name"] or ""),
                    "house": house_val,
                    "session": str(metrics.get("session") or ""),
                    "assurance_ref": aref,
                    "promise_date": str(metrics.get("promise_date") or ""),
                    "recorded_status": str(metrics.get("recorded_status") or ""),
                    "signal_category": sig,
                    "days_elapsed": days_val,
                    "original_promise": str(metrics.get("original_promise") or ""),
                    "followup_answer": str(metrics.get("followup_answer") or ""),
                    "status": st,
                    "_sort_anchor": 1 if is_anchor else 0,
                    "_sort_sev": sev_rank.get(str(r["severity"] or "").lower(), 0),
                }
            )

        for h_entry in by_house.values():
            h_entry["pct"] = round(h_entry["done"] / h_entry["tasks"] * 100.0, 2) if h_entry["tasks"] else 0.0

        ministries_list = list(ministries_by_name.values())
        for m_entry in ministries_list:
            m_entry["pct"] = round(m_entry["done"] / m_entry["tasks"] * 100.0, 2) if m_entry["tasks"] else 0.0
        ministries_list.sort(
            key=lambda m: (
                -int(m["pending_count"]),
                -int(m["tasks"]),
                str(m["ministry"]).lower(),
            )
        )

        top_leads.sort(
            key=lambda x: (
                -int(x["_sort_anchor"]),
                -int(x["_sort_sev"]),
                -(int(x["days_elapsed"]) if x["days_elapsed"] is not None else -1),
                str(x["finding_id"]),
            )
        )
        cleaned_top_leads = [
            {k: v for k, v in item.items() if not k.startswith("_sort_")}
            for item in top_leads[:15]
        ]

        by_recorded_status = {
            "pending": int(raw_by_status.get("pending") or 0),
            "fully_implemented": int(raw_by_status.get("fully_implemented") or 0),
            "partly_implemented": int(raw_by_status.get("partly_implemented") or 0),
            "dropped": int(raw_by_status.get("dropped") or 0),
        }

        return {
            "hook": str(coverage.get("hook") or "A minister promised Parliament an answer. Did it ever get one?"),
            "total_tasks": int(coverage.get("total_tasks") or mission_row["total_tasks"] or 0),
            "ministries_covered": int(coverage.get("ministries_covered") or len(ministries_list)),
            "houses": [h for h in ("Lok Sabha", "Rajya Sabha") if by_house[h]["tasks"] > 0 or h in raw_by_house],
            "by_house": by_house,
            "by_recorded_status": by_recorded_status,
            "generated_on": str(coverage.get("generated_on") or ""),
            "as_of_date": str(coverage.get("as_of_date") or ""),
            "leads": leads,
            "verified": verified,
            "peer_review": peer_review,
            "cleared_tasks": int(mission_row["cleared_count"] or 0),
            "by_signal": by_signal,
            "ministries": ministries_list,
            "anchor_case": anchor_case,
            "top_leads": cleaned_top_leads,
            "documents_url": f"/api/missions/{slug}/documents.csv",
            "coverage_url": f"/api/missions/{slug}/coverage.json",
        }

    def _only_one_bid_summary(self, conn: Any, *, mission_row: Any) -> dict[str, Any]:
        """Fast indexed 10-year progress, cohort, authority, repeat-winner, and top-leads summary for P7."""
        from aiwatchdogs.engines.only_one_bid import P7_DEFAULT_HOOK

        mid = str(mission_row["id"])
        slug = str(mission_row["slug"])
        coverage = _project_coverage(slug)

        cohort_code_map = {
            "sb": "single_bidder",
            "rw": "repeat_winner",
            "bo": "both",
        }
        by_cohort: dict[str, dict[str, Any]] = {
            name: {"tasks": 0, "done": 0, "claimed": 0, "open": 0, "pct": 0.0}
            for name in ("single_bidder", "repeat_winner", "both")
        }

        years: dict[str, dict[str, Any]] = {}

        def _ensure_year(yr: str, fy: str = "") -> dict[str, Any]:
            clean_yr = yr.strip()
            resolved_fy = fy.strip() or (
                f"FY{clean_yr}-{(int(clean_yr) + 1) % 100:02d}"
                if (clean_yr.isascii() and clean_yr.isdigit())
                else clean_yr
            )
            return years.setdefault(
                clean_yr,
                {
                    "year": clean_yr,
                    "fiscal_year": resolved_fy,
                    "tasks": 0,
                    "done": 0,
                    "claimed": 0,
                    "open": 0,
                    "pct": 0.0,
                    "single_bidder_tasks": 0,
                    "repeat_winner_tasks": 0,
                    "both_tasks": 0,
                    "leads": 0,
                    "flagged_inr_cr": 0.0,
                },
            )

        raw_years = coverage.get("years") if isinstance(coverage.get("years"), list) else []
        for yitem in raw_years:
            if not isinstance(yitem, dict):
                continue
            yr_str = str(yitem.get("year") or "").strip()
            if yr_str:
                _ensure_year(yr_str, str(yitem.get("fiscal_year") or ""))

        # O(1) indexed SQL aggregation over 10,000 tasks via canonical ID `prj-p7-<cohort>-<YYYY>-<NNNNN>`
        # (never scans payload_json across 10k rows).
        for r in conn.execute(
            "SELECT SUBSTR(id, 8, 2) AS cohort, SUBSTR(id, 11, 4) AS yr, status, COUNT(*) AS c "
            "FROM tasks WHERE mission_id = ? AND task_type != 'peer_verify' AND status != 'retired' "
            "AND id LIKE 'prj-p7-%' GROUP BY cohort, yr, status",
            (mid,),
        ).fetchall():
            ccode = str(r["cohort"] or "").strip().lower()
            yr = str(r["yr"] or "").strip()
            st = str(r["status"] or "").strip()
            n = int(r["c"] or 0)
            cname = cohort_code_map.get(ccode)
            if cname is not None:
                c_entry = by_cohort[cname]
                c_entry["tasks"] += n
                if st == "completed":
                    c_entry["done"] += n
                elif st == "claimed":
                    c_entry["claimed"] += n
                elif st == "queued":
                    c_entry["open"] += n
            if yr and yr.isascii() and yr.isdigit():
                y_entry = _ensure_year(yr)
                y_entry["tasks"] += n
                if st == "completed":
                    y_entry["done"] += n
                elif st == "claimed":
                    y_entry["claimed"] += n
                elif st == "queued":
                    y_entry["open"] += n
                if cname == "single_bidder":
                    y_entry["single_bidder_tasks"] += n
                elif cname == "repeat_winner":
                    y_entry["repeat_winner_tasks"] += n
                elif cname == "both":
                    y_entry["both_tasks"] += n

        for c_entry in by_cohort.values():
            c_entry["pct"] = round(c_entry["done"] / c_entry["tasks"] * 100.0, 2) if c_entry["tasks"] else 0.0

        # Seed jurisdictions, authorities, and repeat winners from precomputed coverage.json
        jurisdictions_map: dict[str, dict[str, Any]] = {}
        for jitem in coverage.get("jurisdictions") if isinstance(coverage.get("jurisdictions"), list) else []:
            if not isinstance(jitem, dict):
                continue
            jname = str(jitem.get("jurisdiction") or "").strip()
            if not jname:
                continue
            jurisdictions_map[jname] = {
                "jurisdiction": jname,
                "portal": str(jitem.get("portal") or ""),
                "tasks": int(jitem.get("tasks") or 0),
                "single_bidder_tasks": int(jitem.get("single_bidder_tasks") or 0),
                "repeat_winner_tasks": int(jitem.get("repeat_winner_tasks") or 0),
                "both_tasks": int(jitem.get("both_tasks") or 0),
                "leads": 0,
                "flagged_inr_cr": 0.0,
            }

        def _opt_float_p7(val: Any, digits: int = 2) -> float | None:
            if isinstance(val, bool) or val is None:
                return None
            if isinstance(val, (int, float)) and math.isfinite(float(val)):
                return round(float(val), digits)
            return None

        def _opt_int_p7(val: Any) -> int | None:
            if isinstance(val, bool) or val is None:
                return None
            if isinstance(val, (int, float)) and math.isfinite(float(val)):
                return int(val)
            return None

        authorities_map: dict[str, dict[str, Any]] = {}
        for aitem in coverage.get("top_authorities") if isinstance(coverage.get("top_authorities"), list) else []:
            if not isinstance(aitem, dict):
                continue
            aname = str(aitem.get("authority") or "").strip()
            if not aname:
                continue
            akey = str(aitem.get("authority_key") or "").strip().lower() or re.sub(
                r"[^a-z0-9]+", "-", aname.lower()
            ).strip("-")
            auth_entry: dict[str, Any] = {
                "authority": aname,
                "authority_key": akey,
                "jurisdiction": str(aitem.get("jurisdiction") or ""),
                "tasks": int(aitem.get("tasks") or 0),
                "single_bidder_tasks": int(aitem.get("single_bidder_tasks") or 0),
                "repeat_winner_tasks": int(aitem.get("repeat_winner_tasks") or 0),
                "both_tasks": int(aitem.get("both_tasks") or 0),
                "leads": 0,
                "flagged_inr_cr": 0.0,
            }
            if aitem.get("portal"):
                auth_entry["portal"] = str(aitem.get("portal"))
            sb_rate = _opt_float_p7(aitem.get("single_bid_rate_pct"))
            if sb_rate is not None:
                auth_entry["single_bid_rate_pct"] = sb_rate
            authorities_map[aname] = auth_entry

        top_repeat_winners: list[dict[str, Any]] = []
        for witem in coverage.get("top_repeat_winners") if isinstance(coverage.get("top_repeat_winners"), list) else []:
            if not isinstance(witem, dict):
                continue
            wname = str(witem.get("winner_name") or "").strip()
            if not wname:
                continue
            win_entry: dict[str, Any] = {
                "winner_name": wname,
                "normalized_winner_key": str(witem.get("normalized_winner_key") or ""),
                "authority": str(witem.get("authority") or ""),
                "jurisdiction": str(witem.get("jurisdiction") or ""),
                "win_count": int(witem.get("win_count") or 0),
                "single_bid_wins": int(witem.get("single_bid_wins") or 0),
                "total_value_inr_cr": round(_safe_finite_float(witem.get("total_value_inr_cr"), 0.0), 4),
                "tasks": int(witem.get("tasks") or 0),
            }
            for opt_fk in ("share_by_count_pct", "share_by_value_pct"):
                fval = _opt_float_p7(witem.get(opt_fk))
                if fval is not None:
                    win_entry[opt_fk] = fval
            streak_val = _opt_int_p7(witem.get("consecutive_win_streak"))
            if streak_val is not None:
                win_entry["consecutive_win_streak"] = streak_val
            if isinstance(witem.get("year_range"), list) and len(witem["year_range"]) >= 2:
                y0, y1 = str(witem["year_range"][0]).strip(), str(witem["year_range"][-1]).strip()
                win_entry["year_range"] = f"{y0}–{y1}" if y0 != y1 else y0
            elif isinstance(witem.get("year_range"), str) and witem["year_range"].strip():
                win_entry["year_range"] = witem["year_range"].strip()
            if isinstance(witem.get("sample_tender_ids"), list):
                win_entry["sample_tender_ids"] = [str(x) for x in witem["sample_tender_ids"][:10] if x]
            top_repeat_winners.append(win_entry)

        live = (
            "mission_id = ? AND COALESCE(quarantined, 0) = 0 "
            "AND status NOT IN ('quarantined', 'retracted', 'retracted_false_positive')"
        )
        leads = verified = peer_review = 0
        flagged_total_cr = 0.0
        by_signal: dict[str, int] = {
            "single_bidder_repeat_winner": 0,
            "unexplained_single_bidder": 0,
            "repeat_winner_concentration": 0,
            "short_window_or_process_gap": 0,
        }
        rule_to_signal = {
            "P7-COMBINED-SB-RW": "single_bidder_repeat_winner",
            "P7-SINGLE-BID": "unexplained_single_bidder",
            "P7-REPEAT-WINNER": "repeat_winner_concentration",
            "P7-PROCESS-GAP": "short_window_or_process_gap",
        }

        for r in conn.execute(
            f"SELECT fiscal_year, jurisdiction, entity_name, status, rule_triggered, "
            f"COUNT(*) AS c, COALESCE(SUM(monetary_exposure_inr), 0) AS inr "
            f"FROM findings WHERE {live} "
            f"GROUP BY fiscal_year, jurisdiction, entity_name, status, rule_triggered",
            (mid,),
        ).fetchall():
            n = int(r["c"] or 0)
            crore = _safe_finite_float(r["inr"], 0.0) / 1e7
            leads += n
            flagged_total_cr += crore
            st = str(r["status"] or "")
            if st in ("verified", "rti_filed"):
                verified += n
            elif st in ("peer_review", "raw_lead"):
                peer_review += n

            rule = str(r["rule_triggered"] or "").strip()
            sig_key = rule_to_signal.get(rule)
            if sig_key is not None:
                by_signal[sig_key] += n

            fy_raw = str(r["fiscal_year"] or "").strip()
            yr_match = re.search(r"(20\d{2})", fy_raw)
            if yr_match:
                yr_str = yr_match.group(1)
                y_entry = _ensure_year(yr_str, fy_raw)
                y_entry["leads"] += n
                y_entry["flagged_inr_cr"] = round(y_entry["flagged_inr_cr"] + crore, 2)

            jur = str(r["jurisdiction"] or "").strip()
            if jur:
                j_entry = jurisdictions_map.setdefault(
                    jur,
                    {
                        "jurisdiction": jur,
                        "portal": "",
                        "tasks": 0,
                        "single_bidder_tasks": 0,
                        "repeat_winner_tasks": 0,
                        "both_tasks": 0,
                        "leads": 0,
                        "flagged_inr_cr": 0.0,
                    },
                )
                j_entry["leads"] += n
                j_entry["flagged_inr_cr"] = round(j_entry["flagged_inr_cr"] + crore, 2)

            auth = str(r["entity_name"] or "").strip()
            if auth:
                a_entry = authorities_map.setdefault(
                    auth,
                    {
                        "authority": auth,
                        "authority_key": re.sub(r"[^a-z0-9]+", "-", auth.lower()).strip("-"),
                        "jurisdiction": jur,
                        "tasks": 0,
                        "single_bidder_tasks": 0,
                        "repeat_winner_tasks": 0,
                        "both_tasks": 0,
                        "leads": 0,
                        "flagged_inr_cr": 0.0,
                    },
                )
                a_entry["leads"] += n
                a_entry["flagged_inr_cr"] = round(a_entry["flagged_inr_cr"] + crore, 2)

        for y_entry in years.values():
            y_entry["pct"] = round(y_entry["done"] / y_entry["tasks"] * 100.0, 2) if y_entry["tasks"] else 0.0

        anchor_raw = coverage.get("anchor_case")
        anchor_case: dict[str, Any] | None = dict(anchor_raw) if isinstance(anchor_raw, dict) else None
        if anchor_case is not None:
            anchor_case.setdefault("finding_id", None)
        anchor_tid = str((anchor_case or {}).get("tender_id") or "").strip().lower()

        top_leads: list[dict[str, Any]] = []
        for r in conn.execute(
            f"SELECT id, title, entity_name, jurisdiction, fiscal_year, status, monetary_exposure_inr, "
            f"anomaly_metrics_json FROM findings WHERE {live} "
            f"ORDER BY monetary_exposure_inr DESC, id ASC LIMIT 20",
            (mid,),
        ).fetchall():
            metrics = loads_json(r["anomaly_metrics_json"], {})
            metrics = metrics if isinstance(metrics, dict) else {}

            tid_str = str(metrics.get("tender_id") or "")
            if (
                anchor_case is not None
                and not anchor_case.get("finding_id")
                and (bool(metrics.get("is_anchor_case")) or (anchor_tid and tid_str.lower() == anchor_tid))
            ):
                anchor_case["finding_id"] = str(r["id"])

            exposure_inr = _safe_finite_float(r["monetary_exposure_inr"], 0.0)
            top_leads.append(
                {
                    "finding_id": str(r["id"]),
                    "title": str(r["title"] or ""),
                    "entity_name": str(r["entity_name"] or ""),
                    "jurisdiction": str(r["jurisdiction"] or ""),
                    "fiscal_year": str(r["fiscal_year"] or ""),
                    "status": str(r["status"] or ""),
                    "tender_id": tid_str,
                    "winner_name": str(metrics.get("winner_name") or ""),
                    "bids_received": _opt_int_p7(metrics.get("bids_received")),
                    "technically_qualified_bids": _opt_int_p7(metrics.get("technically_qualified_bids")),
                    "effective_bids": _opt_int_p7(metrics.get("effective_bids")),
                    "single_bid_mechanism": str(metrics.get("single_bid_mechanism") or ""),
                    "winner_total_wins": _opt_int_p7(metrics.get("winner_total_wins")) or 0,
                    "winner_single_bid_wins": _opt_int_p7(metrics.get("winner_single_bid_wins")) or 0,
                    "winner_cohort_total_inr": _opt_float_p7(metrics.get("winner_cohort_total_inr")),
                    "winner_share_by_count_pct": _opt_float_p7(metrics.get("winner_share_by_count_pct")),
                    "consecutive_win_streak": _opt_int_p7(metrics.get("consecutive_win_streak")),
                    "bid_window_days": _opt_int_p7(metrics.get("bid_window_days")),
                    "signal_category": str(metrics.get("signal_category") or ""),
                    "amount_type": str(metrics.get("amount_type") or "unrecorded"),
                    "monetary_exposure_inr": round(exposure_inr, 2),
                    "flagged_inr_cr": round(exposure_inr / 1e7, 4),
                }
            )

        # Fallback anchor finding_id lookup when anchor finding falls outside the top 20 by exposure
        if anchor_case is not None and not anchor_case.get("finding_id") and anchor_case.get("task_id"):
            raw_anchor_tid = str(anchor_case.get("task_id") or "").strip()
            prefixed_anchor_tid = raw_anchor_tid if raw_anchor_tid.startswith("prj-") else f"prj-{raw_anchor_tid}"
            anchor_row = conn.execute(
                f"SELECT id FROM findings WHERE {live} AND task_id IN (?, ?) ORDER BY id ASC LIMIT 1",
                (mid, raw_anchor_tid, prefixed_anchor_tid),
            ).fetchone()
            if anchor_row is not None:
                anchor_case["finding_id"] = str(anchor_row["id"])

        sorted_years = [years[y] for y in sorted(years)]
        year_range_cov = coverage.get("year_range")
        if isinstance(year_range_cov, list) and len(year_range_cov) >= 2:
            year_range = [str(year_range_cov[0]), str(year_range_cov[1])]
        elif sorted_years:
            year_range = [sorted_years[0]["year"], sorted_years[-1]["year"]]
        else:
            year_range = ["2016", "2026"]

        jurisdictions_list = sorted(
            jurisdictions_map.values(),
            key=lambda x: (-int(x["tasks"]), -int(x["leads"]), str(x["jurisdiction"]).lower()),
        )
        authorities_list = sorted(
            authorities_map.values(),
            key=lambda x: (-int(x["tasks"]), -int(x["leads"]), str(x["authority"]).lower()),
        )

        return {
            "hook": str(coverage.get("hook") or P7_DEFAULT_HOOK),
            "generated_on": str(coverage.get("generated_on") or ""),
            "as_of_date": str(coverage.get("as_of_date") or ""),
            "total_tasks": int(coverage.get("total_tasks") or mission_row["total_tasks"] or 0),
            "year_range": year_range,
            "portals_covered": int(
                coverage.get("portals_covered")
                or len({j["portal"] for j in jurisdictions_list if j.get("portal")})
            ),
            "authorities_covered": int(coverage.get("authorities_covered") or len(authorities_list)),
            "distinct_repeat_winners": int(
                coverage.get("distinct_repeat_winners") or len(top_repeat_winners)
            ),
            "leads": leads,
            "verified": verified,
            "peer_review": peer_review,
            "cleared_tasks": int(mission_row["cleared_count"] or 0),
            "flagged_total_inr_cr": round(flagged_total_cr, 2),
            "by_cohort": by_cohort,
            "by_signal": by_signal,
            "years": sorted_years,
            "jurisdictions": jurisdictions_list,
            "top_authorities": authorities_list[:50],
            "top_repeat_winners": top_repeat_winners[:30],
            "anchor_case": anchor_case,
            "top_leads": top_leads,
            "documents_url": f"/api/missions/{slug}/documents.csv",
            "coverage_url": f"/api/missions/{slug}/coverage.json",
        }

    def get_sovereign_lies_summary(self) -> dict[str, Any]:
        """Public summary endpoint payload for Project 8 (Sovereign Lies)."""
        slug = self.resolve_slug(SOVEREIGN_LIES_PROJECT_SLUG)
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT * FROM missions WHERE slug = ? OR methodology_code = ? LIMIT 1",
                (slug, SOVEREIGN_LIES_METHODOLOGY),
            ).fetchone()
            if row is not None:
                return self._sovereign_lies_summary(conn, mission_row=row)
        coverage = _project_coverage(slug)
        if not coverage:
            raise HTTPException(status_code=404, detail="Project 'sovereign-lies' not found")
        return self._sovereign_lies_summary(None, mission_row=None)

    def _sovereign_lies_summary(self, conn: Any, *, mission_row: Any) -> dict[str, Any]:
        """Fallback-safe Union & State/UT summary, mechanism breakdown, SGB anchor, and top leads for P8."""
        from aiwatchdogs.engines.sovereign_lies import (
            P8_DEFAULT_HOOK,
            SCHEME_CATEGORY_LABELS,
            SIGNAL_CATEGORIES,
            VALID_RETROACTIVE_IMPACTS,
            VALID_WALKBACK_MECHANISMS,
            WALKBACK_MECHANISM_RULES,
            canonical_key,
        )

        mid = str(mission_row["id"]) if mission_row is not None else None
        slug = str(mission_row["slug"]) if mission_row is not None else SOVEREIGN_LIES_PROJECT_SLUG
        coverage = _project_coverage(slug)

        def _opt_int(val: Any) -> int | None:
            if isinstance(val, bool) or val is None:
                return None
            if isinstance(val, (int, float)) and math.isfinite(float(val)):
                return int(val)
            if isinstance(val, str):
                cleaned = val.strip()
                if cleaned.isascii() and (
                    cleaned.isdigit() or (cleaned.startswith("-") and cleaned[1:].isdigit())
                ):
                    return int(cleaned)
            return None

        by_jurisdiction_level: dict[str, dict[str, Any]] = {
            lvl: {"tasks": 0, "done": 0, "claimed": 0, "open": 0, "pct": 0.0, "leads": 0, "cleared": 0}
            for lvl in ("union", "state", "ut")
        }
        raw_jlevels = (
            coverage.get("by_jurisdiction_level")
            if isinstance(coverage.get("by_jurisdiction_level"), dict)
            else {}
        )
        for lvl in ("union", "state", "ut"):
            item = raw_jlevels.get(lvl)
            if isinstance(item, dict):
                by_jurisdiction_level[lvl]["tasks"] = int(item.get("tasks") or 0)

        by_mechanism: dict[str, dict[str, int]] = {
            m: {"tasks": 0, "leads": 0}
            for m in (*SIGNAL_CATEGORIES, "grandfathered_or_honored")
        }
        raw_mechs = coverage.get("by_mechanism") if isinstance(coverage.get("by_mechanism"), dict) else {}
        for m in VALID_WALKBACK_MECHANISMS:
            val = raw_mechs.get(m)
            if isinstance(val, dict):
                by_mechanism[m]["tasks"] = int(val.get("tasks") or 0)
            elif isinstance(val, (int, float)) and not isinstance(val, bool):
                by_mechanism[m]["tasks"] = int(val)

        by_signal: dict[str, int] = {sig: 0 for sig in SIGNAL_CATEGORIES}
        rule_to_signal = {rule: mech for mech, rule in WALKBACK_MECHANISM_RULES.items()}

        by_retroactive_impact: dict[str, int] = {imp: 0 for imp in sorted(VALID_RETROACTIVE_IMPACTS)}
        raw_impacts = (
            coverage.get("by_retroactive_impact")
            if isinstance(coverage.get("by_retroactive_impact"), dict)
            else {}
        )
        for imp in by_retroactive_impact:
            val = raw_impacts.get(imp)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                by_retroactive_impact[imp] = int(val)

        categories_map: dict[str, dict[str, Any]] = {
            cat: {
                "category": cat,
                "label": label,
                "tasks": 0,
                "done": 0,
                "leads": 0,
                "flagged_inr_cr": 0.0,
            }
            for cat, label in SCHEME_CATEGORY_LABELS.items()
        }
        raw_cats = coverage.get("by_category")
        if isinstance(raw_cats, list):
            for citem in raw_cats:
                if not isinstance(citem, dict):
                    continue
                ckey = str(citem.get("category") or "").strip().lower()
                if ckey in categories_map:
                    categories_map[ckey]["tasks"] = int(citem.get("tasks") or 0)
        elif isinstance(raw_cats, dict):
            for ckey, cval in raw_cats.items():
                if ckey in categories_map:
                    if isinstance(cval, dict):
                        categories_map[ckey]["tasks"] = int(cval.get("tasks") or 0)
                    elif isinstance(cval, (int, float)) and not isinstance(cval, bool):
                        categories_map[ckey]["tasks"] = int(cval)

        jurisdictions_map: dict[str, dict[str, Any]] = {}
        for jitem in coverage.get("jurisdictions") if isinstance(coverage.get("jurisdictions"), list) else []:
            if not isinstance(jitem, dict):
                continue
            jname = str(jitem.get("jurisdiction") or "").strip()
            if not jname:
                continue
            jlvl = str(
                jitem.get("jurisdiction_level")
                or ("union" if jname == "Union of India" else ("ut" if jname.startswith("UT:") else "state"))
            ).strip().lower()
            s_ut = jitem.get("state_or_ut")
            jurisdictions_map[jname] = {
                "jurisdiction": jname,
                "jurisdiction_level": jlvl if jlvl in {"union", "state", "ut"} else "state",
                "state_or_ut": str(s_ut).strip() if isinstance(s_ut, str) and s_ut.strip() else None,
                "tasks": int(jitem.get("tasks") or 0),
                "done": 0,
                "leads": 0,
                "cleared": 0,
                "flagged_inr_cr": 0.0,
            }

        schemes_map: dict[str, dict[str, Any]] = {}
        for sitem in coverage.get("top_schemes") if isinstance(coverage.get("top_schemes"), list) else []:
            if not isinstance(sitem, dict):
                continue
            sname = str(sitem.get("scheme_name") or "").strip()
            if not sname:
                continue
            sslug = str(sitem.get("scheme_slug") or canonical_key(sname)).strip().lower()
            schemes_map[sslug] = {
                "scheme_name": sname,
                "scheme_slug": sslug,
                "jurisdiction": str(sitem.get("jurisdiction") or "Union of India"),
                "jurisdiction_level": str(sitem.get("jurisdiction_level") or "union"),
                "scheme_category": str(sitem.get("scheme_category") or "welfare_health_public_services"),
                "walkback_mechanism": str(sitem.get("walkback_mechanism") or ""),
                "retroactive_impact": str(sitem.get("retroactive_impact") or ""),
                "tasks": int(sitem.get("tasks") or 0),
                "leads": 0,
                "is_sgb_anchor": bool(sitem.get("is_sgb_anchor")),
            }

        anchor_raw = coverage.get("sgb_anchor_case") or coverage.get("anchor_case")
        sgb_anchor_case: dict[str, Any] | None = dict(anchor_raw) if isinstance(anchor_raw, dict) else None
        if sgb_anchor_case is not None:
            sgb_anchor_case.setdefault("finding_id", None)

        db_total_tasks = 0
        db_sgb_tasks = 0
        db_cleared_controls = 0
        has_coverage = bool(coverage)

        if conn is not None and mid is not None:
            lvl_counts_from_db: dict[str, dict[str, int]] = {
                lvl: {"tasks": 0, "done": 0, "claimed": 0, "open": 0}
                for lvl in ("union", "state", "ut")
            }
            for r in conn.execute(
                "SELECT CASE "
                "WHEN id LIKE 'prj-p8-union-%' OR id LIKE 'p8-union-%' THEN 'union' "
                "WHEN id LIKE 'prj-p8-ut-%' OR id LIKE 'p8-ut-%' THEN 'ut' "
                "WHEN id LIKE 'prj-p8-state-%' OR id LIKE 'p8-state-%' THEN 'state' "
                "ELSE 'union' END AS jlvl, status, COUNT(*) AS c "
                "FROM tasks WHERE mission_id = ? AND task_type != 'peer_verify' AND status != 'retired' "
                "GROUP BY jlvl, status",
                (mid,),
            ).fetchall():
                jlvl = str(r["jlvl"] or "union")
                st = str(r["status"] or "")
                n = int(r["c"] or 0)
                db_total_tasks += n
                bucket = lvl_counts_from_db[jlvl]
                bucket["tasks"] += n
                if st == "completed":
                    bucket["done"] += n
                elif st == "claimed":
                    bucket["claimed"] += n
                elif st == "queued":
                    bucket["open"] += n

            for lvl in ("union", "state", "ut"):
                if lvl_counts_from_db[lvl]["tasks"] > 0:
                    by_jurisdiction_level[lvl]["tasks"] = lvl_counts_from_db[lvl]["tasks"]
                    by_jurisdiction_level[lvl]["done"] = lvl_counts_from_db[lvl]["done"]
                    by_jurisdiction_level[lvl]["claimed"] = lvl_counts_from_db[lvl]["claimed"]
                    by_jurisdiction_level[lvl]["open"] = lvl_counts_from_db[lvl]["open"]
                else:
                    by_jurisdiction_level[lvl]["open"] = max(
                        0,
                        by_jurisdiction_level[lvl]["tasks"]
                        - by_jurisdiction_level[lvl]["done"]
                        - by_jurisdiction_level[lvl]["claimed"],
                    )

            for r in conn.execute(
                "SELECT CASE "
                "WHEN t.id LIKE 'prj-p8-union-%' OR t.id LIKE 'p8-union-%' THEN 'union' "
                "WHEN t.id LIKE 'prj-p8-ut-%' OR t.id LIKE 'p8-ut-%' THEN 'ut' "
                "WHEN t.id LIKE 'prj-p8-state-%' OR t.id LIKE 'p8-state-%' THEN 'state' "
                "ELSE 'union' END AS jlvl, COUNT(*) AS c "
                "FROM tasks t WHERE t.mission_id = ? AND t.task_type != 'peer_verify' AND t.status = 'completed' "
                "AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.mission_id = t.mission_id AND f.task_id = t.id) "
                "GROUP BY jlvl",
                (mid,),
            ).fetchall():
                jlvl = str(r["jlvl"] or "union")
                by_jurisdiction_level[jlvl]["cleared"] = int(r["c"] or 0)

            if not has_coverage and db_total_tasks > 0:
                for tr in conn.execute(
                    "SELECT id, status, payload_json FROM tasks WHERE mission_id = ? "
                    "AND task_type != 'peer_verify' AND status != 'retired' LIMIT 1500",
                    (mid,),
                ).fetchall():
                    t_payload = loads_json(tr["payload_json"], {})
                    t_ctx = t_payload.get("context") if isinstance(t_payload.get("context"), dict) else {}
                    t_spec = t_ctx.get("sovereign_lies") if isinstance(t_ctx.get("sovereign_lies"), dict) else {}
                    if not t_spec:
                        continue
                    mech = str(t_spec.get("walkback_mechanism") or "").strip().lower()
                    imp = str(t_spec.get("retroactive_impact") or "").strip().lower()
                    cat = str(t_spec.get("scheme_category") or "").strip().lower()
                    jur = str(t_spec.get("jurisdiction") or "Union of India").strip()
                    jlvl = str(t_spec.get("jurisdiction_level") or "union").strip().lower()
                    s_ut = t_spec.get("state_or_ut")
                    sname = str(t_spec.get("scheme_name") or "").strip()
                    sslug = str(t_spec.get("scheme_slug") or canonical_key(sname)).strip().lower()

                    if mech in by_mechanism:
                        by_mechanism[mech]["tasks"] += 1
                    if mech == "grandfathered_or_honored":
                        db_cleared_controls += 1
                    if imp in by_retroactive_impact:
                        by_retroactive_impact[imp] += 1
                    if cat in categories_map:
                        categories_map[cat]["tasks"] += 1
                    j_entry = jurisdictions_map.setdefault(
                        jur,
                        {
                            "jurisdiction": jur,
                            "jurisdiction_level": jlvl if jlvl in {"union", "state", "ut"} else "state",
                            "state_or_ut": str(s_ut).strip() if isinstance(s_ut, str) and s_ut.strip() else None,
                            "tasks": 0,
                            "done": 0,
                            "leads": 0,
                            "cleared": 0,
                            "flagged_inr_cr": 0.0,
                        },
                    )
                    j_entry["tasks"] += 1
                    if sslug == "sovereign-gold-bond" or bool(t_spec.get("is_sgb_anchor")):
                        db_sgb_tasks += 1
                    if sname and sslug:
                        s_entry = schemes_map.setdefault(
                            sslug,
                            {
                                "scheme_name": sname,
                                "scheme_slug": sslug,
                                "jurisdiction": jur,
                                "jurisdiction_level": jlvl if jlvl in {"union", "state", "ut"} else "state",
                                "scheme_category": cat if cat in categories_map else "welfare_health_public_services",
                                "walkback_mechanism": mech,
                                "retroactive_impact": imp,
                                "tasks": 0,
                                "leads": 0,
                                "is_sgb_anchor": bool(t_spec.get("is_sgb_anchor")),
                            },
                        )
                        s_entry["tasks"] += 1
                        if bool(t_spec.get("is_sgb_anchor")):
                            s_entry["is_sgb_anchor"] = True
                    if sgb_anchor_case is None and bool(t_spec.get("is_sgb_anchor")):
                        sgb_anchor_case = {
                            "task_id": str(tr["id"]).removeprefix("prj-"),
                            "finding_id": None,
                            "scheme_name": sname,
                            "tranche_or_phase": str(t_spec.get("tranche_or_phase") or ""),
                            "jurisdiction": jur,
                            "authority": str(t_spec.get("authority") or ""),
                            "promise_date": str(t_spec.get("promise_date") or ""),
                            "promise_summary": str(t_spec.get("promise_summary") or ""),
                            "promise_document_ref": str(t_spec.get("promise_document_ref") or ""),
                            "walkback_date": t_spec.get("walkback_date"),
                            "walkback_summary": str(t_spec.get("walkback_summary") or ""),
                            "walkback_document_ref": str(t_spec.get("walkback_document_ref") or ""),
                            "walkback_mechanism": mech,
                            "retroactive_impact": imp,
                            "promised_metric": str(t_spec.get("promised_metric") or ""),
                            "revised_metric": str(t_spec.get("revised_metric") or ""),
                            "affected_group": str(t_spec.get("affected_group") or ""),
                            "days_from_promise_to_walkback": None,
                            "source_url": str(t_payload.get("retrieval_url") or ""),
                            "secondary_url": str(t_payload.get("secondary_url") or "") or None,
                            "portal_url": str(t_payload.get("source_landing_page") or ""),
                        }

            # Always aggregate live completed-task progress (`done` and `cleared`) into categories & jurisdictions
            # regardless of whether coverage.json is present (never rely on stale coverage.json execution counts).
            for tr in conn.execute(
                "SELECT t.payload_json, "
                "CASE WHEN EXISTS ("
                "  SELECT 1 FROM findings f WHERE f.mission_id = t.mission_id AND f.task_id = t.id"
                ") THEN 1 ELSE 0 END AS has_finding "
                "FROM tasks t WHERE t.mission_id = ? AND t.task_type != 'peer_verify' AND t.status = 'completed' "
                "LIMIT 1500",
                (mid,),
            ).fetchall():
                t_payload = loads_json(tr["payload_json"], {})
                t_ctx = t_payload.get("context") if isinstance(t_payload.get("context"), dict) else {}
                t_spec = t_ctx.get("sovereign_lies") if isinstance(t_ctx.get("sovereign_lies"), dict) else {}
                if not t_spec:
                    continue
                is_cleared_task = int(tr["has_finding"] or 0) == 0
                cat = str(t_spec.get("scheme_category") or "").strip().lower()
                if cat in categories_map:
                    categories_map[cat]["done"] += 1
                jur = str(t_spec.get("jurisdiction") or "Union of India").strip()
                jlvl = str(t_spec.get("jurisdiction_level") or "union").strip().lower()
                s_ut = t_spec.get("state_or_ut")
                j_entry = jurisdictions_map.setdefault(
                    jur,
                    {
                        "jurisdiction": jur,
                        "jurisdiction_level": jlvl if jlvl in {"union", "state", "ut"} else "state",
                        "state_or_ut": str(s_ut).strip() if isinstance(s_ut, str) and s_ut.strip() else None,
                        "tasks": 0,
                        "done": 0,
                        "leads": 0,
                        "cleared": 0,
                        "flagged_inr_cr": 0.0,
                    },
                )
                j_entry["done"] += 1
                if is_cleared_task:
                    j_entry["cleared"] += 1
        else:
            for lvl in ("union", "state", "ut"):
                by_jurisdiction_level[lvl]["open"] = by_jurisdiction_level[lvl]["tasks"]

        for entry in by_jurisdiction_level.values():
            entry["pct"] = round(entry["done"] / entry["tasks"] * 100.0, 2) if entry["tasks"] else 0.0

        leads = verified = peer_review = 0
        flagged_total_cr = 0.0
        top_leads: list[dict[str, Any]] = []
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}

        if conn is not None and mid is not None:
            live = (
                "mission_id = ? AND COALESCE(quarantined, 0) = 0 "
                "AND status NOT IN ('quarantined', 'retracted', 'retracted_false_positive')"
            )
            for r in conn.execute(
                f"SELECT id, title, entity_name, jurisdiction, severity, status, rule_triggered, "
                f"monetary_exposure_inr, anomaly_metrics_json, source_url, task_id "
                f"FROM findings WHERE {live} ORDER BY id ASC",
                (mid,),
            ).fetchall():
                leads += 1
                st = str(r["status"] or "")
                if st in ("verified", "rti_filed"):
                    verified += 1
                elif st in ("peer_review", "raw_lead"):
                    peer_review += 1

                exposure_inr = _safe_finite_float(r["monetary_exposure_inr"], 0.0)
                crore = exposure_inr / 1e7
                flagged_total_cr += crore

                metrics = loads_json(r["anomaly_metrics_json"], {})
                metrics = metrics if isinstance(metrics, dict) else {}

                rule = str(r["rule_triggered"] or "").strip()
                sig = str(metrics.get("signal_category") or rule_to_signal.get(rule) or "").strip()
                mech = str(metrics.get("walkback_mechanism") or sig).strip()
                imp = str(metrics.get("retroactive_impact") or "").strip()
                if sig in by_signal:
                    by_signal[sig] += 1
                if mech in by_mechanism:
                    by_mechanism[mech]["leads"] += 1

                jlvl = str(metrics.get("jurisdiction_level") or "").strip().lower()
                jur = str(metrics.get("jurisdiction") or r["jurisdiction"] or "Union of India").strip()
                if jlvl not in {"union", "state", "ut"}:
                    if jur.startswith("State:"):
                        jlvl = "state"
                    elif jur.startswith("UT:"):
                        jlvl = "ut"
                    else:
                        jlvl = "union"
                by_jurisdiction_level[jlvl]["leads"] += 1

                cat = str(metrics.get("scheme_category") or "").strip().lower()
                if cat in categories_map:
                    categories_map[cat]["leads"] += 1
                    categories_map[cat]["flagged_inr_cr"] = round(categories_map[cat]["flagged_inr_cr"] + crore, 4)

                s_ut_val = metrics.get("state_or_ut")
                j_entry = jurisdictions_map.setdefault(
                    jur,
                    {
                        "jurisdiction": jur,
                        "jurisdiction_level": jlvl,
                        "state_or_ut": str(s_ut_val).strip() if isinstance(s_ut_val, str) and s_ut_val.strip() else None,
                        "tasks": 0,
                        "done": 0,
                        "leads": 0,
                        "cleared": 0,
                        "flagged_inr_cr": 0.0,
                    },
                )
                j_entry["leads"] += 1
                j_entry["flagged_inr_cr"] = round(j_entry["flagged_inr_cr"] + crore, 4)

                sname = str(metrics.get("scheme_name") or "").strip()
                sslug = str(metrics.get("scheme_slug") or canonical_key(sname)).strip().lower()
                is_sgb = bool(metrics.get("is_sgb_anchor"))
                if sslug:
                    s_entry = schemes_map.setdefault(
                        sslug,
                        {
                            "scheme_name": sname or sslug,
                            "scheme_slug": sslug,
                            "jurisdiction": jur,
                            "jurisdiction_level": jlvl,
                            "scheme_category": cat if cat in categories_map else "welfare_health_public_services",
                            "walkback_mechanism": mech,
                            "retroactive_impact": imp,
                            "tasks": 0,
                            "leads": 0,
                            "is_sgb_anchor": is_sgb,
                        },
                    )
                    s_entry["leads"] += 1
                    if is_sgb:
                        s_entry["is_sgb_anchor"] = True

                if is_sgb:
                    if sgb_anchor_case is None:
                        sgb_anchor_case = {
                            "task_id": str(r["task_id"] or "").removeprefix("prj-") or None,
                            "finding_id": str(r["id"]),
                            "scheme_name": sname,
                            "tranche_or_phase": str(metrics.get("tranche_or_phase") or ""),
                            "jurisdiction": jur,
                            "authority": str(metrics.get("authority") or r["entity_name"] or ""),
                            "promise_date": str(metrics.get("promise_date") or ""),
                            "promise_summary": str(metrics.get("promise_summary") or ""),
                            "promise_document_ref": str(metrics.get("promise_document_ref") or ""),
                            "walkback_date": metrics.get("walkback_date"),
                            "walkback_summary": str(metrics.get("walkback_summary") or ""),
                            "walkback_document_ref": str(metrics.get("walkback_document_ref") or ""),
                            "walkback_mechanism": mech,
                            "retroactive_impact": imp,
                            "promised_metric": str(metrics.get("promised_metric") or ""),
                            "revised_metric": str(metrics.get("revised_metric") or ""),
                            "affected_group": str(metrics.get("affected_group") or ""),
                            "days_from_promise_to_walkback": _opt_int(metrics.get("days_from_promise_to_walkback")),
                            "source_url": str(r["source_url"] or ""),
                            "secondary_url": None,
                            "portal_url": str(r["source_url"] or ""),
                        }
                    elif not sgb_anchor_case.get("finding_id"):
                        sgb_anchor_case["finding_id"] = str(r["id"])

                top_leads.append(
                    {
                        "finding_id": str(r["id"]),
                        "title": str(r["title"] or ""),
                        "scheme_name": sname or str(r["entity_name"] or ""),
                        "scheme_slug": sslug,
                        "tranche_or_phase": str(metrics.get("tranche_or_phase") or ""),
                        "entity_name": str(r["entity_name"] or ""),
                        "jurisdiction": jur,
                        "jurisdiction_level": jlvl,
                        "state_or_ut": str(s_ut_val).strip() if isinstance(s_ut_val, str) and s_ut_val.strip() else None,
                        "scheme_category": cat,
                        "walkback_mechanism": mech,
                        "retroactive_impact": imp,
                        "signal_category": sig,
                        "promise_date": str(metrics.get("promise_date") or ""),
                        "walkback_date": metrics.get("walkback_date"),
                        "days_from_promise_to_walkback": _opt_int(metrics.get("days_from_promise_to_walkback")),
                        "promised_metric": str(metrics.get("promised_metric") or ""),
                        "revised_metric": str(metrics.get("revised_metric") or ""),
                        "promise_summary": str(metrics.get("promise_summary") or ""),
                        "walkback_summary": str(metrics.get("walkback_summary") or ""),
                        "affected_group": str(metrics.get("affected_group") or ""),
                        "is_sgb_anchor": is_sgb,
                        "monetary_exposure_inr": round(exposure_inr, 2),
                        "flagged_inr_cr": round(crore, 4),
                        "severity": str(r["severity"] or "medium"),
                        "status": st,
                        "_sort_anchor": 1 if is_sgb else 0,
                        "_sort_sev": sev_rank.get(str(r["severity"] or "").lower(), 0),
                    }
                )

            if sgb_anchor_case is not None and not sgb_anchor_case.get("finding_id") and sgb_anchor_case.get("task_id"):
                raw_tid = str(sgb_anchor_case.get("task_id") or "").strip()
                pref_tid = raw_tid if raw_tid.startswith("prj-") else f"prj-{raw_tid}"
                arow = conn.execute(
                    f"SELECT id FROM findings WHERE {live} AND task_id IN (?, ?) ORDER BY id ASC LIMIT 1",
                    (mid, raw_tid, pref_tid),
                ).fetchone()
                if arow is not None:
                    sgb_anchor_case["finding_id"] = str(arow["id"])

        top_leads.sort(
            key=lambda x: (
                -int(x["_sort_anchor"]),
                -int(x["_sort_sev"]),
                -float(x["monetary_exposure_inr"]),
                str(x["finding_id"]),
            )
        )
        cleaned_top_leads = [
            {k: v for k, v in item.items() if not k.startswith("_sort_")}
            for item in top_leads[:20]
        ]

        by_category_list = sorted(
            categories_map.values(),
            key=lambda c: (-int(c["tasks"]), -int(c["leads"]), str(c["category"])),
        )
        jurisdictions_list = sorted(
            jurisdictions_map.values(),
            key=lambda j: (
                0 if j["jurisdiction_level"] == "union" else 1,
                -int(j["tasks"]),
                -int(j["leads"]),
                str(j["jurisdiction"]).lower(),
            ),
        )
        top_schemes_list = sorted(
            schemes_map.values(),
            key=lambda s: (
                0 if s.get("is_sgb_anchor") else 1,
                -int(s["tasks"]),
                -int(s["leads"]),
                str(s["scheme_name"]).lower(),
            ),
        )[:40]

        states_uts_count = sum(
            1
            for j in jurisdictions_list
            if j["jurisdiction_level"] in {"state", "ut"} and (j["tasks"] > 0 or j["leads"] > 0)
        )
        total_tasks_resolved = int(
            coverage.get("total_tasks")
            or db_total_tasks
            or (mission_row["total_tasks"] if mission_row is not None else 0)
            or 0
        )

        return {
            "hook": str(coverage.get("hook") or P8_DEFAULT_HOOK),
            "generated_on": str(coverage.get("generated_on") or ""),
            "as_of_date": str(coverage.get("as_of_date") or ""),
            "total_tasks": total_tasks_resolved,
            "unique_schemes_covered": int(coverage.get("unique_schemes_covered") or len(schemes_map)),
            "states_and_uts_covered": int(coverage.get("states_and_uts_covered") or states_uts_count),
            "sgb_tasks_count": int(coverage.get("sgb_tasks_count") or db_sgb_tasks),
            "cleared_control_tasks_embedded": int(
                coverage.get("cleared_control_tasks_embedded")
                or by_mechanism["grandfathered_or_honored"]["tasks"]
                or db_cleared_controls
            ),
            "leads": leads,
            "verified": verified,
            "peer_review": peer_review,
            "cleared_tasks": int(mission_row["cleared_count"] or 0) if mission_row is not None else 0,
            "flagged_total_inr_cr": round(flagged_total_cr, 2),
            "by_jurisdiction_level": by_jurisdiction_level,
            "by_mechanism": by_mechanism,
            "by_signal": by_signal,
            "by_retroactive_impact": by_retroactive_impact,
            "by_category": by_category_list,
            "jurisdictions": jurisdictions_list,
            "top_schemes": top_schemes_list,
            "sgb_anchor_case": sgb_anchor_case,
            "top_leads": cleaned_top_leads,
            "documents_url": f"/api/missions/{slug}/documents.csv",
            "coverage_url": f"/api/missions/{slug}/coverage.json",
        }

    def get_auditing_government_exams_summary(self) -> dict[str, Any]:
        """Public summary endpoint payload for Project 9 (Auditing Government Exams)."""
        slug = self.resolve_slug(AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG)
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT * FROM missions WHERE slug = ? OR methodology_code = ? LIMIT 1",
                (slug, AUDITING_GOVERNMENT_EXAMS_METHODOLOGY),
            ).fetchone()
            if row is not None:
                return self._auditing_government_exams_summary(conn, mission_row=row)
        coverage = _project_coverage(slug)
        if not coverage:
            raise HTTPException(status_code=404, detail="Project 'auditing-government-exams' not found")
        return self._auditing_government_exams_summary(None, mission_row=None)

    def _auditing_government_exams_summary(self, conn: Any, *, mission_row: Any) -> dict[str, Any]:
        """Fallback-safe 3-year public examination audit summary, breakdowns, anchors, and leads for P9."""
        from aiwatchdogs.engines.auditing_government_exams import (
            AUTHORITY_TYPE_LABELS,
            DISRUPTION_TYPE_LABELS,
            DISRUPTION_TYPE_RULES,
            EXAM_CATEGORY_LABELS,
            P9_AUDIT_WINDOW_END,
            P9_AUDIT_WINDOW_LABEL,
            P9_AUDIT_WINDOW_START,
            P9_AUDIT_WINDOW_YEARS,
            P9_DEFAULT_HOOK,
            REASON_CATEGORY_LABELS,
            SIGNAL_CATEGORIES,
            VALID_DISRUPTION_TYPES,
            canonical_key,
            evaluate_exam_disruption_rule,
        )

        mid = str(mission_row["id"]) if mission_row is not None else None
        slug = str(mission_row["slug"]) if mission_row is not None else AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG
        coverage = _project_coverage(slug)

        def _opt_int(val: Any) -> int | None:
            if isinstance(val, bool) or val is None:
                return None
            if isinstance(val, (int, float)) and math.isfinite(float(val)):
                return int(val)
            return None

        def _make_jurisdiction_row(jur: str, jlvl: str, s_ut: Any) -> dict[str, Any]:
            clean_lvl = jlvl if jlvl in {"union", "state", "ut"} else "state"
            clean_sut = str(s_ut).strip() if isinstance(s_ut, str) and s_ut.strip() else None
            if clean_lvl == "union":
                clean_sut = None
            return {
                "jurisdiction": jur,
                "jurisdiction_level": clean_lvl,
                "state_or_ut": clean_sut,
                "tasks": 0,
                "done": 0,
                "leads": 0,
                "cleared": 0,
                "not_flawless": 0,
                "flawless": 0,
                "cancelled_after_conduct": 0,
                "postponed": 0,
                "rescheduled": 0,
                "delayed": 0,
                "cancelled_before_conduct": 0,
                "partial_reexam_or_glitch": 0,
                "not_flawless_rate_pct": 0.0,
                "documented_affected_candidates": 0,
            }

        def _make_authority_row(
            authority: str,
            akey: str,
            atype: str,
            jur: str,
            jlvl: str,
        ) -> dict[str, Any]:
            return {
                "authority": authority,
                "authority_key": akey,
                "authority_type": atype if atype in AUTHORITY_TYPE_LABELS else "central_testing_agency",
                "jurisdiction": jur,
                "jurisdiction_level": jlvl if jlvl in {"union", "state", "ut"} else "union",
                "tasks": 0,
                "done": 0,
                "leads": 0,
                "not_flawless": 0,
                "flawless": 0,
                "cancelled_after_conduct": 0,
                "postponed": 0,
                "rescheduled": 0,
                "delayed": 0,
                "cancelled_before_conduct": 0,
                "partial_reexam_or_glitch": 0,
                "not_flawless_rate_pct": 0.0,
                "documented_affected_candidates": 0,
            }

        by_disruption_type: dict[str, dict[str, Any]] = {
            d: {
                "disruption_type": d,
                "label": DISRUPTION_TYPE_LABELS[d],
                "rule": DISRUPTION_TYPE_RULES.get(d),
                "tasks": 0,
                "done": 0,
                "leads": 0,
                "cleared": 0,
                "pct": 0.0,
                "documented_affected_candidates": 0,
            }
            for d in (*SIGNAL_CATEGORIES, "flawless_conduct")
        }
        raw_dis = coverage.get("by_disruption_type") if isinstance(coverage.get("by_disruption_type"), dict) else {}
        for d in VALID_DISRUPTION_TYPES:
            val = raw_dis.get(d)
            if isinstance(val, dict):
                by_disruption_type[d]["tasks"] = int(val.get("tasks") or 0)
                by_disruption_type[d]["documented_affected_candidates"] = int(
                    val.get("documented_affected_candidates") or 0
                )
            elif isinstance(val, (int, float)) and not isinstance(val, bool):
                by_disruption_type[d]["tasks"] = int(val)

        by_jurisdiction_level: dict[str, dict[str, Any]] = {
            lvl: {
                "tasks": 0,
                "done": 0,
                "claimed": 0,
                "open": 0,
                "pct": 0.0,
                "leads": 0,
                "cleared": 0,
                "not_flawless": 0,
                "flawless": 0,
                "cancelled_after_conduct": 0,
            }
            for lvl in ("union", "state", "ut")
        }
        raw_jlevels = (
            coverage.get("by_jurisdiction_level")
            if isinstance(coverage.get("by_jurisdiction_level"), dict)
            else {}
        )
        for lvl in ("union", "state", "ut"):
            item = raw_jlevels.get(lvl)
            if isinstance(item, dict):
                by_jurisdiction_level[lvl]["tasks"] = int(item.get("tasks") or 0)
                by_jurisdiction_level[lvl]["not_flawless"] = int(item.get("not_flawless") or 0)
                by_jurisdiction_level[lvl]["flawless"] = int(item.get("flawless") or 0)
                by_jurisdiction_level[lvl]["cancelled_after_conduct"] = int(item.get("cancelled_after_conduct") or 0)

        authority_types_map: dict[str, dict[str, Any]] = {
            at: {
                "authority_type": at,
                "label": label,
                "tasks": 0,
                "done": 0,
                "leads": 0,
                "not_flawless": 0,
                "flawless": 0,
                "cancelled_after_conduct": 0,
            }
            for at, label in AUTHORITY_TYPE_LABELS.items()
        }
        raw_atypes = coverage.get("by_authority_type")
        if isinstance(raw_atypes, list):
            for item in raw_atypes:
                if not isinstance(item, dict):
                    continue
                akey = str(item.get("authority_type") or "").strip().lower()
                if akey in authority_types_map:
                    authority_types_map[akey]["tasks"] = int(item.get("tasks") or 0)
                    authority_types_map[akey]["not_flawless"] = int(item.get("not_flawless") or 0)
                    authority_types_map[akey]["flawless"] = int(item.get("flawless") or 0)
                    authority_types_map[akey]["cancelled_after_conduct"] = int(
                        item.get("cancelled_after_conduct") or 0
                    )
        elif isinstance(raw_atypes, dict):
            for akey, val in raw_atypes.items():
                if akey in authority_types_map:
                    if isinstance(val, dict):
                        authority_types_map[akey]["tasks"] = int(val.get("tasks") or 0)
                        authority_types_map[akey]["not_flawless"] = int(val.get("not_flawless") or 0)
                        authority_types_map[akey]["flawless"] = int(val.get("flawless") or 0)
                        authority_types_map[akey]["cancelled_after_conduct"] = int(
                            val.get("cancelled_after_conduct") or 0
                        )
                    elif isinstance(val, (int, float)) and not isinstance(val, bool):
                        authority_types_map[akey]["tasks"] = int(val)

        exam_categories_map: dict[str, dict[str, Any]] = {
            ec: {
                "exam_category": ec,
                "label": label,
                "tasks": 0,
                "done": 0,
                "leads": 0,
                "not_flawless": 0,
                "flawless": 0,
                "cancelled_after_conduct": 0,
            }
            for ec, label in EXAM_CATEGORY_LABELS.items()
        }
        raw_ecats = coverage.get("by_exam_category")
        if isinstance(raw_ecats, list):
            for item in raw_ecats:
                if not isinstance(item, dict):
                    continue
                ekey = str(item.get("exam_category") or "").strip().lower()
                if ekey in exam_categories_map:
                    exam_categories_map[ekey]["tasks"] = int(item.get("tasks") or 0)
                    exam_categories_map[ekey]["not_flawless"] = int(item.get("not_flawless") or 0)
                    exam_categories_map[ekey]["flawless"] = int(item.get("flawless") or 0)
                    exam_categories_map[ekey]["cancelled_after_conduct"] = int(
                        item.get("cancelled_after_conduct") or 0
                    )
        elif isinstance(raw_ecats, dict):
            for ekey, val in raw_ecats.items():
                if ekey in exam_categories_map:
                    if isinstance(val, dict):
                        exam_categories_map[ekey]["tasks"] = int(val.get("tasks") or 0)
                        exam_categories_map[ekey]["not_flawless"] = int(val.get("not_flawless") or 0)
                        exam_categories_map[ekey]["flawless"] = int(val.get("flawless") or 0)
                        exam_categories_map[ekey]["cancelled_after_conduct"] = int(
                            val.get("cancelled_after_conduct") or 0
                        )
                    elif isinstance(val, (int, float)) and not isinstance(val, bool):
                        exam_categories_map[ekey]["tasks"] = int(val)

        years_map: dict[int, dict[str, Any]] = {
            yr: {
                "year": yr,
                "tasks": 0,
                "done": 0,
                "leads": 0,
                "not_flawless": 0,
                "flawless": 0,
                "cancelled_after_conduct": 0,
                "postponed": 0,
                "rescheduled": 0,
                "delayed": 0,
                "cancelled_before_conduct": 0,
                "partial_reexam_or_glitch": 0,
            }
            for yr in P9_AUDIT_WINDOW_YEARS
        }
        raw_years = coverage.get("by_year")
        if isinstance(raw_years, list):
            for item in raw_years:
                if not isinstance(item, dict):
                    continue
                yr = _opt_int(item.get("year"))
                if yr in years_map:
                    yrow = years_map[yr]
                    yrow["tasks"] = int(item.get("tasks") or 0)
                    yrow["not_flawless"] = int(item.get("not_flawless") or 0)
                    yrow["flawless"] = int(item.get("flawless") or 0)
                    for sig in SIGNAL_CATEGORIES:
                        yrow[sig] = int(item.get(sig) or 0)
        elif isinstance(raw_years, dict):
            for yr_k, val in raw_years.items():
                yr = _opt_int(yr_k)
                if yr in years_map and isinstance(val, dict):
                    yrow = years_map[yr]
                    yrow["tasks"] = int(val.get("tasks") or 0)
                    yrow["not_flawless"] = int(val.get("not_flawless") or 0)
                    yrow["flawless"] = int(val.get("flawless") or 0)
                    for sig in SIGNAL_CATEGORIES:
                        yrow[sig] = int(val.get(sig) or 0)

        reasons_map: dict[str, dict[str, Any]] = {
            rc: {"reason_category": rc, "label": label, "tasks": 0, "leads": 0}
            for rc, label in REASON_CATEGORY_LABELS.items()
        }
        raw_reasons = coverage.get("by_reason_category")
        if isinstance(raw_reasons, list):
            for item in raw_reasons:
                if not isinstance(item, dict):
                    continue
                rkey = str(item.get("reason_category") or "").strip().lower()
                if rkey in reasons_map:
                    reasons_map[rkey]["tasks"] = int(item.get("tasks") or 0)
        elif isinstance(raw_reasons, dict):
            for rkey, val in raw_reasons.items():
                if rkey in reasons_map:
                    if isinstance(val, dict):
                        reasons_map[rkey]["tasks"] = int(val.get("tasks") or 0)
                    elif isinstance(val, (int, float)) and not isinstance(val, bool):
                        reasons_map[rkey]["tasks"] = int(val)

        jurisdictions_map: dict[str, dict[str, Any]] = {}
        for jitem in coverage.get("jurisdictions") if isinstance(coverage.get("jurisdictions"), list) else []:
            if not isinstance(jitem, dict):
                continue
            jname = str(jitem.get("jurisdiction") or "").strip()
            if not jname:
                continue
            jlvl = str(
                jitem.get("jurisdiction_level")
                or ("union" if jname == "Union of India" else ("ut" if jname.startswith("UT:") else "state"))
            ).strip().lower()
            jrow = _make_jurisdiction_row(jname, jlvl, jitem.get("state_or_ut"))
            jrow["tasks"] = int(jitem.get("tasks") or 0)
            jrow["not_flawless"] = int(jitem.get("not_flawless") or 0)
            jrow["flawless"] = int(jitem.get("flawless") or 0)
            for sig in SIGNAL_CATEGORIES:
                jrow[sig] = int(jitem.get(sig) or 0)
            jrow["documented_affected_candidates"] = int(jitem.get("documented_affected_candidates") or 0)
            jurisdictions_map[jname] = jrow

        authorities_map: dict[str, dict[str, Any]] = {}
        for aitem in coverage.get("top_authorities") if isinstance(coverage.get("top_authorities"), list) else []:
            if not isinstance(aitem, dict):
                continue
            aname = str(aitem.get("authority") or "").strip()
            if not aname:
                continue
            akey = str(aitem.get("authority_key") or canonical_key(aname)).strip().lower()
            atype = str(aitem.get("authority_type") or "central_testing_agency").strip().lower()
            jur = str(aitem.get("jurisdiction") or "Union of India").strip()
            jlvl = str(aitem.get("jurisdiction_level") or "union").strip().lower()
            arow = _make_authority_row(aname, akey, atype, jur, jlvl)
            arow["tasks"] = int(aitem.get("tasks") or 0)
            arow["not_flawless"] = int(aitem.get("not_flawless") or 0)
            arow["flawless"] = int(aitem.get("flawless") or 0)
            for sig in SIGNAL_CATEGORIES:
                arow[sig] = int(aitem.get(sig) or 0)
            arow["documented_affected_candidates"] = int(aitem.get("documented_affected_candidates") or 0)
            authorities_map[akey] = arow

        anchor_cases: list[dict[str, Any]] = []
        raw_anchors = coverage.get("anchor_cases") if isinstance(coverage.get("anchor_cases"), list) else []
        for ac in raw_anchors:
            if isinstance(ac, dict) and ac.get("exam_name"):
                entry = dict(ac)
                entry.setdefault("finding_id", None)
                anchor_cases.append(entry)

        coverage_sample_leads: list[dict[str, Any]] = []
        raw_sample = coverage.get("sample_leads") if isinstance(coverage.get("sample_leads"), list) else (
            coverage.get("leads") if isinstance(coverage.get("leads"), list) else []
        )
        for sl in raw_sample:
            if isinstance(sl, dict) and sl.get("exam_name"):
                item = dict(sl)
                item.setdefault("finding_id", None)
                item.setdefault("status", "corpus_queued")
                coverage_sample_leads.append(item)

        db_total_tasks = 0
        db_completed_tasks = 0
        db_unevaluable_tasks = 0
        db_unique_exams: set[str] = set()
        db_unique_docs: set[str] = set()
        db_documented_candidates_total = 0
        db_corpus_leads: list[dict[str, Any]] = []
        has_coverage = bool(coverage)
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}

        def _build_corpus_lead(task_id_raw: str, title: str, t_payload: dict[str, Any], t_spec: dict[str, Any]) -> dict[str, Any]:
            dtype = str(t_spec.get("disruption_type") or "").strip().lower()
            rcat = str(t_spec.get("disruption_reason_category") or "").strip().lower()
            sat = bool(t_spec.get("students_took_exam_before_cancellation"))
            delay = _opt_int(t_spec.get("delay_days"))
            cands = _opt_int(t_spec.get("affected_candidates_count"))
            is_anchor = bool(t_spec.get("is_anchor_case"))
            _, rule_tr, sig_cat, _, sev = evaluate_exam_disruption_rule(
                disruption_type=dtype,
                disruption_reason_category=rcat,
                students_took_exam_before_cancellation=sat,
                delay_days=delay,
                affected_candidates_count=cands,
                is_anchor_case=is_anchor,
            )
            t_ctx = t_payload.get("context") if isinstance(t_payload.get("context"), dict) else {}
            sec_url = str(t_payload.get("secondary_url") or t_ctx.get("secondary_url") or "").strip() or None
            exam_name = str(t_spec.get("exam_name") or "").strip()
            authority = str(t_spec.get("authority") or "").strip()
            s_ut = t_spec.get("state_or_ut")
            return {
                "finding_id": None,
                "task_id": task_id_raw.removeprefix("prj-"),
                "case_key": str(t_spec.get("case_key") or task_id_raw.removeprefix("prj-")),
                "title": title or f"{exam_name} — {t_spec.get('cycle_or_stage') or ''}",
                "exam_name": exam_name,
                "exam_slug": str(t_spec.get("exam_slug") or canonical_key(exam_name)),
                "cycle_or_stage": str(t_spec.get("cycle_or_stage") or ""),
                "exam_year": _opt_int(t_spec.get("exam_year")),
                "jurisdiction": str(t_spec.get("jurisdiction") or "Union of India"),
                "jurisdiction_level": str(t_spec.get("jurisdiction_level") or "union"),
                "state_or_ut": str(s_ut).strip() if isinstance(s_ut, str) and s_ut.strip() else None,
                "authority": authority,
                "authority_key": str(t_spec.get("authority_key") or canonical_key(authority)),
                "authority_type": str(t_spec.get("authority_type") or ""),
                "exam_category": str(t_spec.get("exam_category") or ""),
                "scheduled_date": str(t_spec.get("scheduled_date") or ""),
                "actual_or_event_date": str(t_spec.get("actual_or_event_date") or ""),
                "delay_days": delay,
                "disruption_type": dtype,
                "disruption_reason_category": rcat,
                "signal_category": sig_cat or dtype,
                "rule_triggered": rule_tr or DISRUPTION_TYPE_RULES.get(dtype, ""),
                "students_took_exam_before_cancellation": sat,
                "schedule_summary": str(t_spec.get("schedule_summary") or ""),
                "schedule_document_ref": str(t_spec.get("schedule_document_ref") or ""),
                "outcome_summary": str(t_spec.get("outcome_summary") or ""),
                "outcome_document_ref": str(t_spec.get("outcome_document_ref") or ""),
                "affected_candidates_count": cands,
                "affected_candidates_basis": str(t_spec.get("affected_candidates_basis") or ""),
                "statutory_anchor": str(t_spec.get("statutory_anchor") or ""),
                "source_url": str(t_payload.get("retrieval_url") or ""),
                "secondary_url": sec_url,
                "portal_url": str(t_payload.get("source_landing_page") or ""),
                "is_anchor_case": is_anchor,
                "severity": sev,
                "status": "corpus_queued",
                "_sort_anchor": 1 if is_anchor else 0,
                "_sort_cac": 1 if dtype == "cancelled_after_conduct" else 0,
                "_sort_sev": sev_rank.get(sev, 0),
                "_sort_cands": cands or 0,
            }

        if conn is not None and mid is not None:
            lvl_counts_from_db: dict[str, dict[str, int]] = {
                lvl: {"tasks": 0, "done": 0, "claimed": 0, "open": 0}
                for lvl in ("union", "state", "ut")
            }
            for r in conn.execute(
                "SELECT CASE "
                "WHEN id LIKE 'prj-p9-union-%' OR id LIKE 'p9-union-%' THEN 'union' "
                "WHEN id LIKE 'prj-p9-ut-%' OR id LIKE 'p9-ut-%' THEN 'ut' "
                "WHEN id LIKE 'prj-p9-state-%' OR id LIKE 'p9-state-%' THEN 'state' "
                "ELSE 'union' END AS jlvl, status, COUNT(*) AS c "
                "FROM tasks WHERE mission_id = ? AND task_type != 'peer_verify' AND status != 'retired' "
                "GROUP BY jlvl, status",
                (mid,),
            ).fetchall():
                jlvl = str(r["jlvl"] or "union")
                st = str(r["status"] or "")
                n = int(r["c"] or 0)
                db_total_tasks += n
                bucket = lvl_counts_from_db[jlvl]
                bucket["tasks"] += n
                if st == "completed":
                    bucket["done"] += n
                    db_completed_tasks += n
                elif st == "claimed":
                    bucket["claimed"] += n
                elif st == "queued":
                    bucket["open"] += n
                elif st in {"failed", "unevaluable"}:
                    db_unevaluable_tasks += n

            for lvl in ("union", "state", "ut"):
                if lvl_counts_from_db[lvl]["tasks"] > 0:
                    by_jurisdiction_level[lvl]["tasks"] = lvl_counts_from_db[lvl]["tasks"]
                    by_jurisdiction_level[lvl]["done"] = lvl_counts_from_db[lvl]["done"]
                    by_jurisdiction_level[lvl]["claimed"] = lvl_counts_from_db[lvl]["claimed"]
                    by_jurisdiction_level[lvl]["open"] = lvl_counts_from_db[lvl]["open"]
                else:
                    by_jurisdiction_level[lvl]["open"] = max(
                        0,
                        by_jurisdiction_level[lvl]["tasks"]
                        - by_jurisdiction_level[lvl]["done"]
                        - by_jurisdiction_level[lvl]["claimed"],
                    )

            for r in conn.execute(
                "SELECT CASE "
                "WHEN t.id LIKE 'prj-p9-union-%' OR t.id LIKE 'p9-union-%' THEN 'union' "
                "WHEN t.id LIKE 'prj-p9-ut-%' OR t.id LIKE 'p9-ut-%' THEN 'ut' "
                "WHEN t.id LIKE 'prj-p9-state-%' OR t.id LIKE 'p9-state-%' THEN 'state' "
                "ELSE 'union' END AS jlvl, COUNT(*) AS c "
                "FROM tasks t WHERE t.mission_id = ? AND t.task_type != 'peer_verify' AND t.status = 'completed' "
                "AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.mission_id = t.mission_id AND f.task_id = t.id) "
                "GROUP BY jlvl",
                (mid,),
            ).fetchall():
                jlvl = str(r["jlvl"] or "union")
                by_jurisdiction_level[jlvl]["cleared"] = int(r["c"] or 0)

            # Populate full corpus breakdowns from DB tasks when coverage.json is absent,
            # OR collect corpus_fallback leads if coverage.json lacks sample_leads.
            need_full_db_scan = not has_coverage and db_total_tasks > 0
            need_corpus_leads_scan = not coverage_sample_leads and db_total_tasks > 0
            if need_full_db_scan or need_corpus_leads_scan:
                for tr in conn.execute(
                    "SELECT id, title, status, payload_json FROM tasks WHERE mission_id = ? "
                    "AND task_type != 'peer_verify' AND status != 'retired' LIMIT 2000",
                    (mid,),
                ).fetchall():
                    t_payload = loads_json(tr["payload_json"], {})
                    t_ctx = t_payload.get("context") if isinstance(t_payload.get("context"), dict) else {}
                    t_spec = (
                        t_ctx.get("auditing_government_exams")
                        if isinstance(t_ctx.get("auditing_government_exams"), dict)
                        else {}
                    )
                    if not t_spec:
                        continue

                    dtype = str(t_spec.get("disruption_type") or "").strip().lower()
                    rcat = str(t_spec.get("disruption_reason_category") or "").strip().lower()
                    atype = str(t_spec.get("authority_type") or "").strip().lower()
                    ecat = str(t_spec.get("exam_category") or "").strip().lower()
                    eyear = _opt_int(t_spec.get("exam_year"))
                    jur = str(t_spec.get("jurisdiction") or "Union of India").strip()
                    jlvl = str(t_spec.get("jurisdiction_level") or "union").strip().lower()
                    if jlvl not in {"union", "state", "ut"}:
                        jlvl = "union"
                    s_ut = t_spec.get("state_or_ut")
                    ename = str(t_spec.get("exam_name") or "").strip()
                    eslug = str(t_spec.get("exam_slug") or canonical_key(ename)).strip().lower()
                    aname = str(t_spec.get("authority") or "").strip()
                    akey = str(t_spec.get("authority_key") or canonical_key(aname)).strip().lower()
                    cands = _opt_int(t_spec.get("affected_candidates_count"))
                    is_flawless = dtype == "flawless_conduct"
                    is_cac = dtype == "cancelled_after_conduct"

                    if need_corpus_leads_scan and not is_flawless:
                        db_corpus_leads.append(
                            _build_corpus_lead(str(tr["id"]), str(tr["title"] or ""), t_payload, t_spec)
                        )

                    if not need_full_db_scan:
                        continue

                    if eslug:
                        db_unique_exams.add(eslug)
                    r_url = str(t_payload.get("retrieval_url") or "").strip()
                    if r_url:
                        db_unique_docs.add(r_url)
                    s_url = str(t_payload.get("secondary_url") or t_ctx.get("secondary_url") or "").strip()
                    if s_url:
                        db_unique_docs.add(s_url)
                    if cands is not None and cands > 0:
                        db_documented_candidates_total += cands

                    if dtype in by_disruption_type:
                        by_disruption_type[dtype]["tasks"] += 1
                        if cands is not None and cands > 0:
                            by_disruption_type[dtype]["documented_affected_candidates"] += cands

                    by_jurisdiction_level[jlvl]["flawless" if is_flawless else "not_flawless"] += 1
                    if is_cac:
                        by_jurisdiction_level[jlvl]["cancelled_after_conduct"] += 1

                    if atype in authority_types_map:
                        authority_types_map[atype]["tasks"] += 1
                        authority_types_map[atype]["flawless" if is_flawless else "not_flawless"] += 1
                        if is_cac:
                            authority_types_map[atype]["cancelled_after_conduct"] += 1

                    if ecat in exam_categories_map:
                        exam_categories_map[ecat]["tasks"] += 1
                        exam_categories_map[ecat]["flawless" if is_flawless else "not_flawless"] += 1
                        if is_cac:
                            exam_categories_map[ecat]["cancelled_after_conduct"] += 1

                    if eyear in years_map:
                        yrow = years_map[eyear]
                        yrow["tasks"] += 1
                        yrow["flawless" if is_flawless else "not_flawless"] += 1
                        if dtype in SIGNAL_CATEGORIES:
                            yrow[dtype] += 1

                    if rcat in reasons_map:
                        reasons_map[rcat]["tasks"] += 1

                    j_entry = jurisdictions_map.setdefault(jur, _make_jurisdiction_row(jur, jlvl, s_ut))
                    j_entry["tasks"] += 1
                    j_entry["flawless" if is_flawless else "not_flawless"] += 1
                    if dtype in SIGNAL_CATEGORIES:
                        j_entry[dtype] += 1
                    if cands is not None and cands > 0:
                        j_entry["documented_affected_candidates"] += cands

                    if aname and akey:
                        a_entry = authorities_map.setdefault(
                            akey, _make_authority_row(aname, akey, atype, jur, jlvl)
                        )
                        a_entry["tasks"] += 1
                        a_entry["flawless" if is_flawless else "not_flawless"] += 1
                        if dtype in SIGNAL_CATEGORIES:
                            a_entry[dtype] += 1
                        if cands is not None and cands > 0:
                            a_entry["documented_affected_candidates"] += cands

                    if bool(t_spec.get("is_anchor_case")):
                        _, _, _, _, sev = evaluate_exam_disruption_rule(
                            disruption_type=dtype,
                            disruption_reason_category=rcat,
                            students_took_exam_before_cancellation=bool(
                                t_spec.get("students_took_exam_before_cancellation")
                            ),
                            delay_days=_opt_int(t_spec.get("delay_days")),
                            affected_candidates_count=cands,
                            is_anchor_case=True,
                        )
                        anchor_cases.append(
                            {
                                "task_id": str(tr["id"]).removeprefix("prj-"),
                                "case_key": str(t_spec.get("case_key") or ""),
                                "finding_id": None,
                                "exam_name": ename,
                                "exam_slug": eslug,
                                "cycle_or_stage": str(t_spec.get("cycle_or_stage") or ""),
                                "exam_year": eyear,
                                "jurisdiction": jur,
                                "jurisdiction_level": jlvl,
                                "state_or_ut": str(s_ut).strip() if isinstance(s_ut, str) and s_ut.strip() else None,
                                "authority": aname,
                                "authority_key": akey,
                                "authority_type": atype,
                                "exam_category": ecat,
                                "scheduled_date": str(t_spec.get("scheduled_date") or ""),
                                "actual_or_event_date": str(t_spec.get("actual_or_event_date") or ""),
                                "delay_days": _opt_int(t_spec.get("delay_days")),
                                "disruption_type": dtype,
                                "disruption_reason_category": rcat,
                                "students_took_exam_before_cancellation": bool(
                                    t_spec.get("students_took_exam_before_cancellation")
                                ),
                                "schedule_summary": str(t_spec.get("schedule_summary") or ""),
                                "schedule_document_ref": str(t_spec.get("schedule_document_ref") or ""),
                                "outcome_summary": str(t_spec.get("outcome_summary") or ""),
                                "outcome_document_ref": str(t_spec.get("outcome_document_ref") or ""),
                                "affected_candidates_count": cands,
                                "affected_candidates_basis": str(t_spec.get("affected_candidates_basis") or ""),
                                "statutory_anchor": str(t_spec.get("statutory_anchor") or ""),
                                "source_url": r_url,
                                "secondary_url": s_url or None,
                                "portal_url": str(t_payload.get("source_landing_page") or ""),
                                "severity": sev,
                            }
                        )

            # Always aggregate live completed-task progress (`done` and `cleared`) from DB even with coverage.json.
            for tr in conn.execute(
                "SELECT t.payload_json, "
                "CASE WHEN EXISTS ("
                "  SELECT 1 FROM findings f WHERE f.mission_id = t.mission_id AND f.task_id = t.id"
                ") THEN 1 ELSE 0 END AS has_finding "
                "FROM tasks t WHERE t.mission_id = ? AND t.task_type != 'peer_verify' AND t.status = 'completed' "
                "LIMIT 2000",
                (mid,),
            ).fetchall():
                t_payload = loads_json(tr["payload_json"], {})
                t_ctx = t_payload.get("context") if isinstance(t_payload.get("context"), dict) else {}
                t_spec = (
                    t_ctx.get("auditing_government_exams")
                    if isinstance(t_ctx.get("auditing_government_exams"), dict)
                    else {}
                )
                if not t_spec:
                    continue
                is_cleared_task = int(tr["has_finding"] or 0) == 0
                dtype = str(t_spec.get("disruption_type") or "").strip().lower()
                if dtype in by_disruption_type:
                    by_disruption_type[dtype]["done"] += 1
                    if is_cleared_task:
                        by_disruption_type[dtype]["cleared"] += 1
                atype = str(t_spec.get("authority_type") or "").strip().lower()
                if atype in authority_types_map:
                    authority_types_map[atype]["done"] += 1
                ecat = str(t_spec.get("exam_category") or "").strip().lower()
                if ecat in exam_categories_map:
                    exam_categories_map[ecat]["done"] += 1
                eyear = _opt_int(t_spec.get("exam_year"))
                if eyear in years_map:
                    years_map[eyear]["done"] += 1
                jur = str(t_spec.get("jurisdiction") or "Union of India").strip()
                jlvl = str(t_spec.get("jurisdiction_level") or "union").strip().lower()
                s_ut = t_spec.get("state_or_ut")
                j_entry = jurisdictions_map.setdefault(jur, _make_jurisdiction_row(jur, jlvl, s_ut))
                j_entry["done"] += 1
                if is_cleared_task:
                    j_entry["cleared"] += 1
                aname = str(t_spec.get("authority") or "").strip()
                akey = str(t_spec.get("authority_key") or canonical_key(aname)).strip().lower()
                if akey and akey in authorities_map:
                    authorities_map[akey]["done"] += 1
        else:
            for lvl in ("union", "state", "ut"):
                by_jurisdiction_level[lvl]["open"] = by_jurisdiction_level[lvl]["tasks"]

        for entry in by_jurisdiction_level.values():
            entry["pct"] = round(entry["done"] / entry["tasks"] * 100.0, 2) if entry["tasks"] else 0.0

        published_leads = verified = peer_review = 0
        live_leads: list[dict[str, Any]] = []
        task_to_finding_id: dict[str, str] = {}
        case_to_finding_id: dict[str, str] = {}
        withdrawn_task_ids: set[str] = set()
        withdrawn_case_keys: set[str] = set()
        rule_to_disruption = {rule: dtype for dtype, rule in DISRUPTION_TYPE_RULES.items()}

        if conn is not None and mid is not None:
            # R3-031: Track all withdrawn/quarantined/retracted/under_review/disputed findings so
            # bundled coverage fallback leads and anchor cases never resurrect suppressed cases.
            for wr in conn.execute(
                """
                SELECT task_id, anomaly_metrics_json
                FROM findings
                WHERE mission_id = ?
                  AND (
                      COALESCE(quarantined, 0) = 1
                      OR status IN (
                          'quarantined', 'retracted', 'retracted_false_positive',
                          'under_review', 'under_editorial_review', 'disputed'
                      )
                  )
                """,
                (mid,),
            ).fetchall():
                w_raw_tid = str(wr["task_id"] or "").strip()
                if w_raw_tid:
                    withdrawn_task_ids.add(w_raw_tid)
                    withdrawn_task_ids.add(w_raw_tid.removeprefix("prj-"))
                w_metrics = loads_json(wr["anomaly_metrics_json"], {})
                if isinstance(w_metrics, dict):
                    w_ckey = str(w_metrics.get("case_key") or "").strip()
                    if w_ckey:
                        withdrawn_case_keys.add(w_ckey)
                if w_raw_tid:
                    withdrawn_case_keys.add(w_raw_tid.removeprefix("prj-"))

            live_sql = (
                "mission_id = ? AND COALESCE(quarantined, 0) = 0 "
                "AND status NOT IN ('quarantined', 'retracted', 'retracted_false_positive')"
            )
            for r in conn.execute(
                f"SELECT id, title, entity_name, jurisdiction, severity, status, rule_triggered, "
                f"anomaly_metrics_json, provenance_json, source_url, task_id "
                f"FROM findings WHERE {live_sql} ORDER BY id ASC",
                (mid,),
            ).fetchall():
                published_leads += 1
                st = str(r["status"] or "")
                if st in ("verified", "rti_filed"):
                    verified += 1
                elif st in ("peer_review", "raw_lead"):
                    peer_review += 1

                metrics = loads_json(r["anomaly_metrics_json"], {})
                metrics = metrics if isinstance(metrics, dict) else {}
                prov = loads_json(r["provenance_json"], {})
                prov = prov if isinstance(prov, dict) else {}

                rule = str(r["rule_triggered"] or "").strip()
                dtype = str(
                    metrics.get("disruption_type")
                    or metrics.get("signal_category")
                    or rule_to_disruption.get(rule)
                    or ""
                ).strip().lower()
                rcat = str(metrics.get("disruption_reason_category") or "").strip().lower()
                if dtype in by_disruption_type:
                    by_disruption_type[dtype]["leads"] += 1
                if rcat in reasons_map:
                    reasons_map[rcat]["leads"] += 1

                jlvl = str(metrics.get("jurisdiction_level") or "").strip().lower()
                jur = str(metrics.get("jurisdiction") or r["jurisdiction"] or "Union of India").strip()
                if jlvl not in {"union", "state", "ut"}:
                    if jur.startswith("State:"):
                        jlvl = "state"
                    elif jur.startswith("UT:"):
                        jlvl = "ut"
                    else:
                        jlvl = "union"
                by_jurisdiction_level[jlvl]["leads"] += 1

                atype = str(metrics.get("authority_type") or "").strip().lower()
                if atype in authority_types_map:
                    authority_types_map[atype]["leads"] += 1

                ecat = str(metrics.get("exam_category") or "").strip().lower()
                if ecat in exam_categories_map:
                    exam_categories_map[ecat]["leads"] += 1

                eyear = _opt_int(metrics.get("exam_year"))
                if eyear in years_map:
                    years_map[eyear]["leads"] += 1

                s_ut_val = metrics.get("state_or_ut")
                j_entry = jurisdictions_map.setdefault(jur, _make_jurisdiction_row(jur, jlvl, s_ut_val))
                j_entry["leads"] += 1

                aname = str(metrics.get("authority") or r["entity_name"] or "").strip()
                akey = str(metrics.get("authority_key") or canonical_key(aname)).strip().lower()
                if aname and akey:
                    a_entry = authorities_map.setdefault(
                        akey, _make_authority_row(aname, akey, atype, jur, jlvl)
                    )
                    a_entry["leads"] += 1

                raw_tid = str(r["task_id"] or "").removeprefix("prj-")
                ckey = str(metrics.get("case_key") or raw_tid)
                fid = str(r["id"])
                if raw_tid:
                    task_to_finding_id.setdefault(raw_tid, fid)
                if ckey:
                    case_to_finding_id.setdefault(ckey, fid)

                ename = str(metrics.get("exam_name") or "").strip()
                eslug = str(metrics.get("exam_slug") or canonical_key(ename)).strip().lower()
                cands = _opt_int(metrics.get("affected_candidates_count"))
                is_anchor = bool(metrics.get("is_anchor_case"))
                sev = str(r["severity"] or "medium").lower()
                live_leads.append(
                    {
                        "finding_id": fid,
                        "task_id": raw_tid or None,
                        "case_key": ckey,
                        "title": str(r["title"] or ""),
                        "exam_name": ename or str(r["entity_name"] or ""),
                        "exam_slug": eslug,
                        "cycle_or_stage": str(metrics.get("cycle_or_stage") or ""),
                        "exam_year": eyear,
                        "jurisdiction": jur,
                        "jurisdiction_level": jlvl,
                        "state_or_ut": str(s_ut_val).strip() if isinstance(s_ut_val, str) and s_ut_val.strip() else None,
                        "authority": aname,
                        "authority_key": akey,
                        "authority_type": atype,
                        "exam_category": ecat,
                        "scheduled_date": str(metrics.get("scheduled_date") or ""),
                        "actual_or_event_date": str(metrics.get("actual_or_event_date") or ""),
                        "delay_days": _opt_int(metrics.get("delay_days")),
                        "disruption_type": dtype,
                        "disruption_reason_category": rcat,
                        "signal_category": str(metrics.get("signal_category") or dtype),
                        "rule_triggered": rule or DISRUPTION_TYPE_RULES.get(dtype, ""),
                        "students_took_exam_before_cancellation": bool(
                            metrics.get("students_took_exam_before_cancellation")
                        ),
                        "schedule_summary": str(metrics.get("schedule_summary") or ""),
                        "schedule_document_ref": str(metrics.get("schedule_document_ref") or ""),
                        "outcome_summary": str(metrics.get("outcome_summary") or ""),
                        "outcome_document_ref": str(metrics.get("outcome_document_ref") or ""),
                        "affected_candidates_count": cands,
                        "affected_candidates_basis": str(metrics.get("affected_candidates_basis") or ""),
                        "statutory_anchor": str(metrics.get("statutory_anchor") or ""),
                        "source_url": str(r["source_url"] or ""),
                        "secondary_url": str(prov.get("secondary_url") or "").strip() or None,
                        "portal_url": str(prov.get("source_landing_page") or r["source_url"] or "").strip(),
                        "is_anchor_case": is_anchor,
                        "severity": sev,
                        "status": st,
                        "_sort_anchor": 1 if is_anchor else 0,
                        "_sort_cac": 1 if dtype == "cancelled_after_conduct" else 0,
                        "_sort_sev": sev_rank.get(sev, 0),
                        "_sort_cands": cands or 0,
                    }
                )

            for ac in anchor_cases:
                if not ac.get("finding_id"):
                    ac_tid = str(ac.get("task_id") or "").removeprefix("prj-")
                    ac_ckey = str(ac.get("case_key") or "")
                    ac["finding_id"] = task_to_finding_id.get(ac_tid) or case_to_finding_id.get(ac_ckey)

        # Headline counts (prefer coverage.json headline_counts when present, else derive identically from corpus counts)
        raw_headline = coverage.get("headline_counts") if isinstance(coverage.get("headline_counts"), dict) else {}
        sum_dis_tasks = sum(int(v["tasks"]) for v in by_disruption_type.values())
        total_tasks_resolved = int(
            coverage.get("total_tasks")
            or db_total_tasks
            or (mission_row["total_tasks"] if mission_row is not None else 0)
            or sum_dis_tasks
            or 0
        )
        total_audited = int(raw_headline.get("total_audited") or sum_dis_tasks or total_tasks_resolved)
        flawless_count = int(
            raw_headline.get("flawless_count")
            if raw_headline.get("flawless_count") is not None
            else by_disruption_type["flawless_conduct"]["tasks"]
        )
        not_flawless_count = int(
            raw_headline.get("not_flawless_count")
            if raw_headline.get("not_flawless_count") is not None
            else sum(by_disruption_type[sig]["tasks"] for sig in SIGNAL_CATEGORIES)
        )
        not_flawless_rate_pct = (
            round(not_flawless_count / total_audited * 100.0, 2) if total_audited else 0.0
        )
        flawless_rate_pct = round(flawless_count / total_audited * 100.0, 2) if total_audited else 0.0
        doc_cands_total = int(
            raw_headline.get("documented_affected_candidates_total")
            if raw_headline.get("documented_affected_candidates_total") is not None
            else (
                sum(int(v["documented_affected_candidates"]) for v in by_disruption_type.values())
                or db_documented_candidates_total
            )
        )
        # R3-032: Explicitly scope cohort headline numbers to selected checks rather than
        # presenting them as an exam-wide national disruption rate.
        scorecard_scope_note = (
            "Counts and percentages reflect the audited cohort of selected public examination checks "
            f"({total_audited} selected checks) rather than a random national sample or exam-wide disruption rate."
        )
        headline_counts: dict[str, Any] = {
            "cohort_scope": "selected_checks",
            "selected_checks_total": total_audited,
            "selected_checks_disrupted_count": not_flawless_count,
            "selected_checks_flawless_count": flawless_count,
            "selected_checks_disrupted_pct": not_flawless_rate_pct,
            "selected_checks_flawless_pct": flawless_rate_pct,
            "scope_note": scorecard_scope_note,
            "total_audited": total_audited,
            "not_flawless_count": not_flawless_count,
            "flawless_count": flawless_count,
            "not_flawless_rate_pct": not_flawless_rate_pct,
            "flawless_rate_pct": flawless_rate_pct,
            "cancelled_after_conduct": int(
                raw_headline.get("cancelled_after_conduct")
                if raw_headline.get("cancelled_after_conduct") is not None
                else by_disruption_type["cancelled_after_conduct"]["tasks"]
            ),
            "postponed": int(
                raw_headline.get("postponed")
                if raw_headline.get("postponed") is not None
                else by_disruption_type["postponed"]["tasks"]
            ),
            "rescheduled": int(
                raw_headline.get("rescheduled")
                if raw_headline.get("rescheduled") is not None
                else by_disruption_type["rescheduled"]["tasks"]
            ),
            "delayed": int(
                raw_headline.get("delayed")
                if raw_headline.get("delayed") is not None
                else by_disruption_type["delayed"]["tasks"]
            ),
            "cancelled_before_conduct": int(
                raw_headline.get("cancelled_before_conduct")
                if raw_headline.get("cancelled_before_conduct") is not None
                else by_disruption_type["cancelled_before_conduct"]["tasks"]
            ),
            "partial_reexam_or_glitch": int(
                raw_headline.get("partial_reexam_or_glitch")
                if raw_headline.get("partial_reexam_or_glitch") is not None
                else by_disruption_type["partial_reexam_or_glitch"]["tasks"]
            ),
            "documented_affected_candidates_total": doc_cands_total,
        }

        for drow in by_disruption_type.values():
            drow["pct"] = round(drow["tasks"] / total_audited * 100.0, 2) if total_audited else 0.0

        for jrow in jurisdictions_map.values():
            jrow["not_flawless_rate_pct"] = (
                round(jrow["not_flawless"] / jrow["tasks"] * 100.0, 2) if jrow["tasks"] else 0.0
            )
        for arow in authorities_map.values():
            arow["not_flawless_rate_pct"] = (
                round(arow["not_flawless"] / arow["tasks"] * 100.0, 2) if arow["tasks"] else 0.0
            )

        by_authority_type_list = sorted(
            authority_types_map.values(),
            key=lambda x: (-int(x["tasks"]), str(x["authority_type"])),
        )
        by_exam_category_list = sorted(
            exam_categories_map.values(),
            key=lambda x: (-int(x["tasks"]), str(x["exam_category"])),
        )
        by_year_list = [years_map[yr] for yr in P9_AUDIT_WINDOW_YEARS]
        by_reason_category_list = sorted(
            reasons_map.values(),
            key=lambda x: (-int(x["tasks"]), str(x["reason_category"])),
        )
        jurisdictions_list = sorted(
            jurisdictions_map.values(),
            key=lambda j: (
                0 if j["jurisdiction_level"] == "union" else 1,
                -int(j["not_flawless"]),
                -int(j["tasks"]),
                str(j["jurisdiction"]).lower(),
            ),
        )
        top_authorities_list = sorted(
            authorities_map.values(),
            key=lambda a: (
                -int(a["not_flawless"]),
                -int(a["tasks"]),
                str(a["authority"]).lower(),
            ),
        )[:40]

        def _is_withdrawn_p9_item(item: dict[str, Any]) -> bool:
            if not withdrawn_task_ids and not withdrawn_case_keys:
                return False
            raw_tid = str(item.get("task_id") or "").strip()
            norm_tid = raw_tid.removeprefix("prj-")
            ckey = str(item.get("case_key") or "").strip()
            return bool(
                (raw_tid and raw_tid in withdrawn_task_ids)
                or (norm_tid and norm_tid in withdrawn_task_ids)
                or (ckey and ckey in withdrawn_case_keys)
            )

        if withdrawn_task_ids or withdrawn_case_keys:
            anchor_cases = [ac for ac in anchor_cases if not _is_withdrawn_p9_item(ac)]
            coverage_sample_leads = [sl for sl in coverage_sample_leads if not _is_withdrawn_p9_item(sl)]
            db_corpus_leads = [dl for dl in db_corpus_leads if not _is_withdrawn_p9_item(dl)]

        anchor_cases.sort(
            key=lambda a: (
                0 if str(a.get("disruption_type") or "") == "cancelled_after_conduct" else 1,
                -(int(a.get("affected_candidates_count") or 0)),
                str(a.get("task_id") or a.get("case_key") or ""),
            )
        )
        anchor_cases_out = anchor_cases[:15]

        if live_leads:
            live_leads.sort(
                key=lambda x: (
                    -int(x["_sort_anchor"]),
                    -int(x["_sort_cac"]),
                    -int(x["_sort_sev"]),
                    -int(x["_sort_cands"]),
                    str(x.get("finding_id") or ""),
                )
            )
            leads_out = [
                {k: v for k, v in item.items() if not k.startswith("_sort_")}
                for item in live_leads[:200]
            ]
            leads_source = "live"
        elif coverage_sample_leads:
            leads_out = coverage_sample_leads[:120]
            leads_source = "corpus_fallback"
        else:
            db_corpus_leads.sort(
                key=lambda x: (
                    -int(x["_sort_anchor"]),
                    -int(x["_sort_cac"]),
                    -int(x["_sort_sev"]),
                    -int(x["_sort_cands"]),
                    str(x.get("task_id") or ""),
                )
            )
            leads_out = [
                {k: v for k, v in item.items() if not k.startswith("_sort_")}
                for item in db_corpus_leads[:120]
            ]
            leads_source = "corpus_fallback"

        states_uts_count = sum(
            1
            for j in jurisdictions_list
            if j["jurisdiction_level"] in {"state", "ut"} and (j["tasks"] > 0 or j["leads"] > 0)
        )
        unique_docs_count = int(
            coverage.get("unique_documents_count")
            or coverage.get("documents_count")
            or len(db_unique_docs)
        )

        raw_aw = coverage.get("audit_window") if isinstance(coverage.get("audit_window"), dict) else {}
        audit_window = {
            "start_date": str(raw_aw.get("start_date") or P9_AUDIT_WINDOW_START.isoformat()),
            "end_date": str(raw_aw.get("end_date") or P9_AUDIT_WINDOW_END.isoformat()),
            "years": list(raw_aw.get("years") or P9_AUDIT_WINDOW_YEARS),
            "label": str(raw_aw.get("label") or P9_AUDIT_WINDOW_LABEL),
        }

        resolved_unevaluable_tasks = max(
            db_unevaluable_tasks,
            int(_row_get(mission_row, "unevaluable_count", 0) or 0) if mission_row is not None else 0,
        )

        raw_dry = coverage.get("dry_run_summary") if isinstance(coverage.get("dry_run_summary"), dict) else {}
        as_of_resolved = str(coverage.get("as_of_date") or P9_AUDIT_WINDOW_END.isoformat())
        dry_run_summary = {
            "status": str(raw_dry.get("status") or ("verified" if raw_dry else "corpus_ready")),
            "evaluated_tasks": int(
                raw_dry.get("evaluated_tasks") if raw_dry.get("evaluated_tasks") is not None else total_audited
            ),
            "flagged_leads": int(
                raw_dry.get("flagged_leads") if raw_dry.get("flagged_leads") is not None else not_flawless_count
            ),
            "cleared_flawless": int(
                raw_dry.get("cleared_flawless") if raw_dry.get("cleared_flawless") is not None else flawless_count
            ),
            "unevaluable": int(
                raw_dry.get("unevaluable") if raw_dry.get("unevaluable") is not None else resolved_unevaluable_tasks
            ),
            "verified_documents": int(
                raw_dry.get("verified_documents")
                if raw_dry.get("verified_documents") is not None
                else unique_docs_count
            ),
            "as_of_date": str(raw_dry.get("as_of_date") or as_of_resolved),
        }

        return {
            "project_slug": slug,
            "project_code": "P9",
            "methodology_code": AUDITING_GOVERNMENT_EXAMS_METHODOLOGY,
            "hook": str(coverage.get("hook") or P9_DEFAULT_HOOK),
            "generated_on": str(coverage.get("generated_on") or ""),
            "as_of_date": as_of_resolved,
            "audit_window": audit_window,
            "total_tasks": total_tasks_resolved,
            "completed_tasks": db_completed_tasks,
            "published_leads": published_leads,
            "verified": verified,
            "peer_review": peer_review,
            "cleared_tasks": int(mission_row["cleared_count"] or 0) if mission_row is not None else 0,
            "unevaluable_tasks": resolved_unevaluable_tasks,
            "unique_exams_covered": int(coverage.get("unique_exams_covered") or len(db_unique_exams)),
            "unique_authorities_covered": int(
                coverage.get("unique_authorities_covered") or len(authorities_map)
            ),
            "unique_documents_count": unique_docs_count,
            "states_and_uts_covered": int(coverage.get("states_and_uts_covered") or states_uts_count),
            "leads_source": leads_source,
            "cohort_scope": "selected_checks",
            "scorecard_scope_note": scorecard_scope_note,
            "headline_counts": headline_counts,
            "by_disruption_type": by_disruption_type,
            "by_jurisdiction_level": by_jurisdiction_level,
            "by_authority_type": by_authority_type_list,
            "by_exam_category": by_exam_category_list,
            "by_year": by_year_list,
            "by_reason_category": by_reason_category_list,
            "jurisdictions": jurisdictions_list,
            "top_authorities": top_authorities_list,
            "anchor_cases": anchor_cases_out,
            "leads": leads_out,
            "dry_run_summary": dry_run_summary,
            "documents_url": f"/api/missions/{slug}/documents.csv",
            "coverage_url": f"/api/missions/{slug}/coverage.json",
        }

    def get_innocent_but_locked_up_summary(self) -> dict[str, Any]:
        """Public summary endpoint payload for Project 10 (Innocent But Locked Up)."""
        slug = self.resolve_slug(INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG)
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT * FROM missions WHERE slug = ? OR methodology_code = ? LIMIT 1",
                (slug, INNOCENT_BUT_LOCKED_UP_METHODOLOGY),
            ).fetchone()
            if row is not None:
                return self._innocent_but_locked_up_summary(conn, mission_row=row)
        coverage = _project_coverage(slug)
        if not coverage:
            raise HTTPException(status_code=404, detail="Project 'innocent-but-locked-up' not found")
        return self._innocent_but_locked_up_summary(None, mission_row=None)

    def _innocent_but_locked_up_summary(self, conn: Any, *, mission_row: Any) -> dict[str, Any]:
        """Fallback-safe multi-portal 4-stage custody-overrun & contempt summary for P10."""
        from aiwatchdogs.engines.innocent_but_locked_up import (
            ID_CODE_TO_PORTAL_CATEGORY,
            MAX_YEAR,
            MIN_YEAR,
            OVERRUN_MECHANISM_RULES,
            P10_DEFAULT_HOOK,
            PORTAL_CATEGORY_LABELS,
            SIGNAL_CATEGORIES,
            VALID_CHAIN_STATUSES,
            VALID_COURT_TIERS,
            VALID_OVERRUN_MECHANISMS,
            VALID_PORTAL_CATEGORIES,
        )

        mid = str(mission_row["id"]) if mission_row is not None else None
        slug = str(mission_row["slug"]) if mission_row is not None else INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG
        coverage = _project_coverage(slug)

        def _opt_int(val: Any) -> int | None:
            if isinstance(val, bool) or val is None:
                return None
            if isinstance(val, (int, float)) and math.isfinite(float(val)):
                return int(val)
            if isinstance(val, str):
                cleaned = val.strip()
                if cleaned.isascii() and (
                    cleaned.isdigit() or (cleaned.startswith("-") and cleaned[1:].isdigit())
                ):
                    return int(cleaned)
            return None

        def _opt_float(val: Any) -> float | None:
            if isinstance(val, bool) or val is None:
                return None
            if isinstance(val, (int, float)) and math.isfinite(float(val)):
                return round(float(val), 2)
            return None

        portal_map: dict[str, dict[str, Any]] = {
            pcat: {
                "portal_category": pcat,
                "label": label,
                "tasks": 0,
                "done": 0,
                "claimed": 0,
                "open": 0,
                "pct": 0.0,
                "leads": 0,
                "cleared": 0,
            }
            for pcat, label in PORTAL_CATEGORY_LABELS.items()
        }
        raw_portals = coverage.get("by_portal_category")
        if isinstance(raw_portals, list):
            for pitem in raw_portals:
                if not isinstance(pitem, dict):
                    continue
                pcat = str(pitem.get("portal_category") or "").strip().lower()
                if pcat in portal_map:
                    portal_map[pcat]["tasks"] = int(pitem.get("tasks") or 0)
        elif isinstance(raw_portals, dict):
            for pcat, pval in raw_portals.items():
                pk = str(pcat).strip().lower()
                if pk in portal_map:
                    if isinstance(pval, dict):
                        portal_map[pk]["tasks"] = int(pval.get("tasks") or 0)
                    elif isinstance(pval, (int, float)) and not isinstance(pval, bool):
                        portal_map[pk]["tasks"] = int(pval)

        year_map: dict[int, dict[str, Any]] = {
            yr: {
                "year": yr,
                "tasks": 0,
                "done": 0,
                "claimed": 0,
                "open": 0,
                "pct": 0.0,
                "leads": 0,
                "cleared": 0,
                "full_4_stage": 0,
                "overrun_days": 0,
            }
            for yr in range(MIN_YEAR, MAX_YEAR + 1)
        }
        raw_years = coverage.get("by_year")
        if isinstance(raw_years, list):
            for yitem in raw_years:
                if not isinstance(yitem, dict):
                    continue
                yr = _opt_int(yitem.get("year"))
                if yr in year_map:
                    year_map[yr]["tasks"] = int(yitem.get("tasks") or 0)
                    year_map[yr]["full_4_stage"] = int(yitem.get("full_4_stage") or yitem.get("four_stage_cases") or 0)
                    year_map[yr]["overrun_days"] = int(yitem.get("overrun_days") or 0)
        elif isinstance(raw_years, dict):
            for yk, yval in raw_years.items():
                yr = _opt_int(yk)
                if yr in year_map:
                    if isinstance(yval, dict):
                        year_map[yr]["tasks"] = int(yval.get("tasks") or 0)
                        year_map[yr]["full_4_stage"] = int(yval.get("full_4_stage") or yval.get("four_stage_cases") or 0)
                        year_map[yr]["overrun_days"] = int(yval.get("overrun_days") or 0)
                    elif isinstance(yval, (int, float)) and not isinstance(yval, bool):
                        year_map[yr]["tasks"] = int(yval)

        by_court_tier: dict[str, dict[str, int]] = {
            tier: {"tasks": 0, "done": 0, "leads": 0, "cleared": 0}
            for tier in ("supreme_court", "high_court", "district_court", "statutory_body")
        }
        raw_tiers = coverage.get("by_court_tier") if isinstance(coverage.get("by_court_tier"), dict) else {}
        for tier in by_court_tier:
            val = raw_tiers.get(tier)
            if isinstance(val, dict):
                by_court_tier[tier]["tasks"] = int(val.get("tasks") or 0)
            elif isinstance(val, (int, float)) and not isinstance(val, bool):
                by_court_tier[tier]["tasks"] = int(val)

        by_mechanism: dict[str, dict[str, int]] = {
            m: {"tasks": 0, "leads": 0}
            for m in (*SIGNAL_CATEGORIES, "timely_release_or_compliant")
        }
        raw_mechs = coverage.get("by_mechanism") or coverage.get("by_signal_category")
        if isinstance(raw_mechs, dict):
            for m in VALID_OVERRUN_MECHANISMS:
                val = raw_mechs.get(m)
                if isinstance(val, dict):
                    by_mechanism[m]["tasks"] = int(val.get("tasks") or 0)
                elif isinstance(val, (int, float)) and not isinstance(val, bool):
                    by_mechanism[m]["tasks"] = int(val)

        by_signal: dict[str, int] = {sig: 0 for sig in SIGNAL_CATEGORIES}
        rule_to_signal = {rule: mech for mech, rule in OVERRUN_MECHANISM_RULES.items()}

        by_chain_status: dict[str, int] = {
            "full_4_stage_chain": 0,
            "partial_3_stage": 0,
            "institutional_record": 0,
            "compliant_control": 0,
        }
        raw_chain = coverage.get("by_chain_status") or coverage.get("by_stage_completeness")
        if isinstance(raw_chain, dict):
            for cs in by_chain_status:
                val = raw_chain.get(cs)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    by_chain_status[cs] = int(val)

        states_map: dict[str, dict[str, Any]] = {}
        raw_states = coverage.get("states") if isinstance(coverage.get("states"), list) else coverage.get("by_state_ut")
        if isinstance(raw_states, list):
            for sitem in raw_states:
                if not isinstance(sitem, dict):
                    continue
                sname = str(sitem.get("state_ut") or sitem.get("jurisdiction") or "").strip()
                if not sname:
                    continue
                jur = str(sitem.get("jurisdiction") or (sname if sname.startswith(("State:", "UT:", "Union")) else f"State:{sname}")).strip()
                states_map[jur] = {
                    "state_ut": str(sitem.get("state_ut")).strip() if isinstance(sitem.get("state_ut"), str) and sitem.get("state_ut").strip() else None,
                    "jurisdiction": jur,
                    "tasks": int(sitem.get("tasks") or 0),
                    "done": 0,
                    "leads": 0,
                    "cleared": 0,
                    "full_4_stage": int(sitem.get("full_4_stage") or 0),
                    "total_overrun_days": int(sitem.get("total_overrun_days") or 0),
                    "compensation_inr": round(_safe_finite_float(sitem.get("compensation_inr"), 0.0), 2),
                }

        courts_map: dict[str, dict[str, Any]] = {}
        raw_courts = coverage.get("top_courts") if isinstance(coverage.get("top_courts"), list) else coverage.get("by_court")
        if isinstance(raw_courts, list):
            for citem in raw_courts:
                if not isinstance(citem, dict):
                    continue
                cname = str(citem.get("court_name") or citem.get("court") or "").strip()
                if not cname:
                    continue
                courts_map[cname] = {
                    "court_name": cname,
                    "court_tier": str(citem.get("court_tier") or "high_court"),
                    "state_ut": str(citem.get("state_ut")).strip() if isinstance(citem.get("state_ut"), str) and citem.get("state_ut").strip() else None,
                    "tasks": int(citem.get("tasks") or 0),
                    "leads": 0,
                    "full_4_stage": int(citem.get("full_4_stage") or 0),
                }

        prisons_map: dict[str, dict[str, Any]] = {}
        raw_prisons = coverage.get("top_prisons") if isinstance(coverage.get("top_prisons"), list) else []
        for pritem in raw_prisons:
            if not isinstance(pritem, dict):
                continue
            pname = str(pritem.get("prison_name") or "").strip()
            if not pname:
                continue
            prisons_map[pname] = {
                "prison_name": pname,
                "state_ut": str(pritem.get("state_ut")).strip() if isinstance(pritem.get("state_ut"), str) and pritem.get("state_ut").strip() else None,
                "tasks": int(pritem.get("tasks") or 0),
                "leads": 0,
                "total_overrun_days": int(pritem.get("total_overrun_days") or 0),
            }

        anchor_raw = coverage.get("anchor_case")
        anchor_case: dict[str, Any] | None = dict(anchor_raw) if isinstance(anchor_raw, dict) else None
        if anchor_case is not None:
            anchor_case.setdefault("finding_id", None)

        db_total_tasks = 0
        db_unique_docs: set[str] = set()
        db_full_4_stage = 0
        db_contempt_tasks = 0
        db_verified_releases = 0
        db_cleared_controls = 0
        db_overrun_days_list: list[int] = []
        db_total_comp_inr = 0.0
        has_coverage = bool(coverage)

        if conn is not None and mid is not None:
            portal_db_counts: dict[str, dict[str, int]] = {
                pcat: {"tasks": 0, "done": 0, "claimed": 0, "open": 0, "cleared": 0}
                for pcat in VALID_PORTAL_CATEGORIES
            }
            year_db_counts: dict[int, dict[str, int]] = {
                yr: {"tasks": 0, "done": 0, "claimed": 0, "open": 0, "cleared": 0}
                for yr in range(MIN_YEAR, MAX_YEAR + 1)
            }

            for r in conn.execute(
                "SELECT id, status, "
                "CASE WHEN status = 'completed' AND NOT EXISTS ("
                "  SELECT 1 FROM findings f WHERE f.mission_id = t.mission_id AND f.task_id = t.id"
                ") THEN 1 ELSE 0 END AS is_cleared "
                "FROM tasks t WHERE t.mission_id = ? AND t.task_type != 'peer_verify' AND t.status != 'retired'",
                (mid,),
            ).fetchall():
                raw_tid = str(r["id"] or "").removeprefix("prj-")
                st = str(r["status"] or "")
                is_cl = int(r["is_cleared"] or 0) == 1
                db_total_tasks += 1
                parts = raw_tid.split("-")
                pcat = ID_CODE_TO_PORTAL_CATEGORY.get(parts[1], "court_portal") if len(parts) >= 3 and parts[0] == "p10" else "court_portal"
                yr_parsed = _opt_int(parts[2]) if len(parts) >= 3 and parts[0] == "p10" else None

                pb = portal_db_counts[pcat]
                pb["tasks"] += 1
                if st == "completed":
                    pb["done"] += 1
                    if is_cl:
                        pb["cleared"] += 1
                elif st == "claimed":
                    pb["claimed"] += 1
                elif st == "queued":
                    pb["open"] += 1

                if yr_parsed in year_db_counts:
                    yb = year_db_counts[yr_parsed]
                    yb["tasks"] += 1
                    if st == "completed":
                        yb["done"] += 1
                        if is_cl:
                            yb["cleared"] += 1
                    elif st == "claimed":
                        yb["claimed"] += 1
                    elif st == "queued":
                        yb["open"] += 1

            for pcat, pentry in portal_map.items():
                dbc = portal_db_counts[pcat]
                if dbc["tasks"] > 0:
                    pentry["tasks"] = dbc["tasks"]
                    pentry["done"] = dbc["done"]
                    pentry["claimed"] = dbc["claimed"]
                    pentry["open"] = dbc["open"]
                    pentry["cleared"] = dbc["cleared"]
                else:
                    pentry["open"] = max(0, pentry["tasks"] - pentry["done"] - pentry["claimed"])

            for yr, yentry in year_map.items():
                dbc = year_db_counts[yr]
                if dbc["tasks"] > 0:
                    yentry["tasks"] = dbc["tasks"]
                    yentry["done"] = dbc["done"]
                    yentry["claimed"] = dbc["claimed"]
                    yentry["open"] = dbc["open"]
                    yentry["cleared"] = dbc["cleared"]
                else:
                    yentry["open"] = max(0, yentry["tasks"] - yentry["done"] - yentry["claimed"])

            if not has_coverage and db_total_tasks > 0:
                for tr in conn.execute(
                    "SELECT id, status, payload_json FROM tasks WHERE mission_id = ? "
                    "AND task_type != 'peer_verify' AND status != 'retired' LIMIT 1500",
                    (mid,),
                ).fetchall():
                    t_payload = loads_json(tr["payload_json"], {})
                    t_ctx = t_payload.get("context") if isinstance(t_payload.get("context"), dict) else {}
                    t_spec = t_ctx.get("innocent_but_locked_up") if isinstance(t_ctx.get("innocent_but_locked_up"), dict) else {}
                    if not t_spec:
                        continue
                    rurl = str(t_payload.get("retrieval_url") or "").strip()
                    if rurl:
                        db_unique_docs.add(rurl)
                    surl = str(t_payload.get("secondary_url") or "").strip()
                    if surl:
                        db_unique_docs.add(surl)

                    mech = str(t_spec.get("overrun_mechanism") or "").strip().lower()
                    ctier = str(t_spec.get("court_tier") or "high_court").strip().lower()
                    yr_val = _opt_int(t_spec.get("year"))
                    jur = str(t_spec.get("jurisdiction") or "Union of India").strip()
                    sut = t_spec.get("state_ut")
                    sut_clean = str(sut).strip() if isinstance(sut, str) and sut.strip() else None

                    s1 = bool(t_spec.get("stage_1_acquittal_verified"))
                    s2 = bool(t_spec.get("stage_2_continued_detention_verified"))
                    s3 = bool(t_spec.get("stage_3_contempt_verified"))
                    s4 = bool(t_spec.get("stage_4_release_verified"))
                    scount = sum(1 for f in (s1, s2, s3, s4) if f)
                    ov_days = _opt_int(t_spec.get("overrun_days"))
                    comp = _safe_finite_float(t_spec.get("compensation_inr"), 0.0)

                    if mech in by_mechanism:
                        by_mechanism[mech]["tasks"] += 1
                    if mech == "timely_release_or_compliant":
                        db_cleared_controls += 1
                        by_chain_status["compliant_control"] += 1
                    elif scount == 4:
                        by_chain_status["full_4_stage_chain"] += 1
                        db_full_4_stage += 1
                    elif scount == 3:
                        by_chain_status["partial_3_stage"] += 1
                    else:
                        by_chain_status["institutional_record"] += 1

                    if s3:
                        db_contempt_tasks += 1
                    if s4 or bool(t_spec.get("release_verified")):
                        db_verified_releases += 1
                    if ov_days is not None and ov_days > 0:
                        db_overrun_days_list.append(ov_days)
                    if comp > 0:
                        db_total_comp_inr += comp

                    if ctier in by_court_tier:
                        by_court_tier[ctier]["tasks"] += 1

                    if yr_val in year_map:
                        if scount == 4 and mech != "timely_release_or_compliant":
                            year_map[yr_val]["full_4_stage"] += 1
                        if ov_days is not None and ov_days > 0:
                            year_map[yr_val]["overrun_days"] += ov_days

                    st_entry = states_map.setdefault(
                        jur,
                        {
                            "state_ut": sut_clean,
                            "jurisdiction": jur,
                            "tasks": 0,
                            "done": 0,
                            "leads": 0,
                            "cleared": 0,
                            "full_4_stage": 0,
                            "total_overrun_days": 0,
                            "compensation_inr": 0.0,
                        },
                    )
                    st_entry["tasks"] += 1
                    if scount == 4 and mech != "timely_release_or_compliant":
                        st_entry["full_4_stage"] += 1
                    if ov_days is not None and ov_days > 0:
                        st_entry["total_overrun_days"] += ov_days
                    if comp > 0:
                        st_entry["compensation_inr"] = round(st_entry["compensation_inr"] + comp, 2)

                    cname = str(t_spec.get("contempt_court") or t_spec.get("acquittal_court") or "").strip()
                    if cname:
                        c_entry = courts_map.setdefault(
                            cname,
                            {
                                "court_name": cname,
                                "court_tier": ctier if ctier in VALID_COURT_TIERS else "high_court",
                                "state_ut": sut_clean,
                                "tasks": 0,
                                "leads": 0,
                                "full_4_stage": 0,
                            },
                        )
                        c_entry["tasks"] += 1
                        if scount == 4 and mech != "timely_release_or_compliant":
                            c_entry["full_4_stage"] += 1

                    pname = str(t_spec.get("prison_name") or "").strip()
                    if pname:
                        pr_entry = prisons_map.setdefault(
                            pname,
                            {
                                "prison_name": pname,
                                "state_ut": sut_clean,
                                "tasks": 0,
                                "leads": 0,
                                "total_overrun_days": 0,
                            },
                        )
                        pr_entry["tasks"] += 1
                        if ov_days is not None and ov_days > 0:
                            pr_entry["total_overrun_days"] += ov_days

                    if anchor_case is None and bool(t_spec.get("is_anchor_case")):
                        anchor_case = {
                            "task_id": str(tr["id"]).removeprefix("prj-"),
                            "finding_id": None,
                            "case_title": str(t_spec.get("case_title") or ""),
                            "portal_category": str(t_spec.get("portal_category") or "court_portal"),
                            "court_tier": ctier,
                            "state_ut": sut_clean,
                            "jurisdiction": jur,
                            "year": yr_val or MAX_YEAR,
                            "overrun_mechanism": mech,
                            "stages_verified_count": scount,
                            "chain_status": (
                                "compliant_control"
                                if mech == "timely_release_or_compliant"
                                else ("full_4_stage_chain" if scount == 4 else ("partial_3_stage" if scount == 3 else "institutional_record"))
                            ),
                            "acquittal_order_date": t_spec.get("acquittal_order_date"),
                            "acquittal_court": str(t_spec.get("acquittal_court") or ""),
                            "acquittal_case_number": str(t_spec.get("acquittal_case_number") or ""),
                            "acquittal_quote": str(t_spec.get("acquittal_quote") or ""),
                            "prison_name": pname,
                            "custody_authority": str(t_spec.get("custody_authority") or ""),
                            "non_release_reason": str(t_spec.get("non_release_reason") or ""),
                            "overrun_days": ov_days,
                            "overrun_window": str(t_spec.get("overrun_window") or ""),
                            "contempt_case_number": t_spec.get("contempt_case_number"),
                            "contempt_court": t_spec.get("contempt_court"),
                            "contempt_filing_date": t_spec.get("contempt_filing_date"),
                            "contempt_order_date": t_spec.get("contempt_order_date"),
                            "contempt_quote": t_spec.get("contempt_quote"),
                            "release_date": t_spec.get("release_date"),
                            "release_verified": bool(t_spec.get("release_verified")),
                            "compensation_inr": _opt_float(t_spec.get("compensation_inr")),
                            "judicial_direction_summary": str(t_spec.get("judicial_direction_summary") or ""),
                            "source_url": rurl,
                            "secondary_url": surl or None,
                            "portal_url": str(t_payload.get("source_landing_page") or ""),
                        }

            # Always overlay live completed-task progress (`done`, `cleared`) into by_court_tier & states_map
            for tr in conn.execute(
                "SELECT t.payload_json, "
                "CASE WHEN EXISTS ("
                "  SELECT 1 FROM findings f WHERE f.mission_id = t.mission_id AND f.task_id = t.id"
                ") THEN 1 ELSE 0 END AS has_finding "
                "FROM tasks t WHERE t.mission_id = ? AND t.task_type != 'peer_verify' AND t.status = 'completed' "
                "LIMIT 1500",
                (mid,),
            ).fetchall():
                t_payload = loads_json(tr["payload_json"], {})
                t_ctx = t_payload.get("context") if isinstance(t_payload.get("context"), dict) else {}
                t_spec = t_ctx.get("innocent_but_locked_up") if isinstance(t_ctx.get("innocent_but_locked_up"), dict) else {}
                if not t_spec:
                    continue
                is_cleared_task = int(tr["has_finding"] or 0) == 0
                ctier = str(t_spec.get("court_tier") or "high_court").strip().lower()
                if ctier in by_court_tier:
                    by_court_tier[ctier]["done"] += 1
                    if is_cleared_task:
                        by_court_tier[ctier]["cleared"] += 1
                jur = str(t_spec.get("jurisdiction") or "Union of India").strip()
                sut = t_spec.get("state_ut")
                sut_clean = str(sut).strip() if isinstance(sut, str) and sut.strip() else None
                st_entry = states_map.setdefault(
                    jur,
                    {
                        "state_ut": sut_clean,
                        "jurisdiction": jur,
                        "tasks": 0,
                        "done": 0,
                        "leads": 0,
                        "cleared": 0,
                        "full_4_stage": 0,
                        "total_overrun_days": 0,
                        "compensation_inr": 0.0,
                    },
                )
                st_entry["done"] += 1
                if is_cleared_task:
                    st_entry["cleared"] += 1
        else:
            for pentry in portal_map.values():
                pentry["open"] = pentry["tasks"]
            for yentry in year_map.values():
                yentry["open"] = yentry["tasks"]

        for pentry in portal_map.values():
            pentry["pct"] = round(pentry["done"] / pentry["tasks"] * 100.0, 2) if pentry["tasks"] else 0.0
        for yentry in year_map.values():
            yentry["pct"] = round(yentry["done"] / yentry["tasks"] * 100.0, 2) if yentry["tasks"] else 0.0

        leads = verified = peer_review = 0
        flagged_comp_cr = 0.0
        top_leads: list[dict[str, Any]] = []
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}

        if conn is not None and mid is not None:
            live = (
                "mission_id = ? AND COALESCE(quarantined, 0) = 0 "
                "AND status NOT IN ('quarantined', 'retracted', 'retracted_false_positive')"
            )
            for r in conn.execute(
                f"SELECT id, title, entity_name, jurisdiction, severity, status, rule_triggered, "
                f"monetary_exposure_inr, anomaly_metrics_json, source_url, task_id "
                f"FROM findings WHERE {live} ORDER BY id ASC",
                (mid,),
            ).fetchall():
                leads += 1
                st = str(r["status"] or "")
                if st in ("verified", "rti_filed"):
                    verified += 1
                elif st in ("peer_review", "raw_lead"):
                    peer_review += 1

                comp_inr = _safe_finite_float(r["monetary_exposure_inr"], 0.0)
                flagged_comp_cr += comp_inr / 1e7

                metrics = loads_json(r["anomaly_metrics_json"], {})
                metrics = metrics if isinstance(metrics, dict) else {}

                rule = str(r["rule_triggered"] or "").strip()
                sig = str(metrics.get("signal_category") or rule_to_signal.get(rule) or "").strip()
                mech = str(metrics.get("overrun_mechanism") or sig).strip()
                if sig in by_signal:
                    by_signal[sig] += 1
                if mech in by_mechanism:
                    by_mechanism[mech]["leads"] += 1

                pcat = str(metrics.get("portal_category") or "court_portal").strip().lower()
                if pcat in portal_map:
                    portal_map[pcat]["leads"] += 1

                yr_val = _opt_int(metrics.get("year"))
                if yr_val in year_map:
                    year_map[yr_val]["leads"] += 1

                ctier = str(metrics.get("court_tier") or "high_court").strip().lower()
                if ctier in by_court_tier:
                    by_court_tier[ctier]["leads"] += 1

                jur = str(metrics.get("jurisdiction") or r["jurisdiction"] or "Union of India").strip()
                sut_val = metrics.get("state_ut")
                sut_clean = str(sut_val).strip() if isinstance(sut_val, str) and sut_val.strip() else None
                st_entry = states_map.setdefault(
                    jur,
                    {
                        "state_ut": sut_clean,
                        "jurisdiction": jur,
                        "tasks": 0,
                        "done": 0,
                        "leads": 0,
                        "cleared": 0,
                        "full_4_stage": 0,
                        "total_overrun_days": 0,
                        "compensation_inr": 0.0,
                    },
                )
                st_entry["leads"] += 1

                cname = str(metrics.get("contempt_court") or metrics.get("acquittal_court") or "").strip()
                if cname:
                    c_entry = courts_map.setdefault(
                        cname,
                        {
                            "court_name": cname,
                            "court_tier": ctier if ctier in VALID_COURT_TIERS else "high_court",
                            "state_ut": sut_clean,
                            "tasks": 0,
                            "leads": 0,
                            "full_4_stage": 0,
                        },
                    )
                    c_entry["leads"] += 1

                pname = str(metrics.get("prison_name") or "").strip()
                if pname:
                    pr_entry = prisons_map.setdefault(
                        pname,
                        {
                            "prison_name": pname,
                            "state_ut": sut_clean,
                            "tasks": 0,
                            "leads": 0,
                            "total_overrun_days": 0,
                        },
                    )
                    pr_entry["leads"] += 1

                is_anchor = bool(metrics.get("is_anchor_case"))
                scount = _opt_int(metrics.get("stages_verified_count")) or 0
                cstatus = str(metrics.get("chain_status") or "institutional_record")
                if cstatus not in VALID_CHAIN_STATUSES:
                    cstatus = "institutional_record"
                ov_days = _opt_int(metrics.get("overrun_days"))
                comp_opt = _opt_float(metrics.get("compensation_inr"))

                if is_anchor:
                    if anchor_case is None:
                        anchor_case = {
                            "task_id": str(r["task_id"] or "").removeprefix("prj-") or None,
                            "finding_id": str(r["id"]),
                            "case_title": str(metrics.get("case_title") or r["title"] or ""),
                            "portal_category": pcat,
                            "court_tier": ctier,
                            "state_ut": sut_clean,
                            "jurisdiction": jur,
                            "year": yr_val or MAX_YEAR,
                            "overrun_mechanism": mech,
                            "stages_verified_count": scount,
                            "chain_status": cstatus,
                            "acquittal_order_date": metrics.get("acquittal_order_date"),
                            "acquittal_court": str(metrics.get("acquittal_court") or ""),
                            "acquittal_case_number": str(metrics.get("acquittal_case_number") or ""),
                            "acquittal_quote": str(metrics.get("acquittal_quote") or ""),
                            "prison_name": pname,
                            "custody_authority": str(metrics.get("custody_authority") or r["entity_name"] or ""),
                            "non_release_reason": str(metrics.get("non_release_reason") or ""),
                            "overrun_days": ov_days,
                            "overrun_window": str(metrics.get("overrun_window") or ""),
                            "contempt_case_number": metrics.get("contempt_case_number"),
                            "contempt_court": metrics.get("contempt_court"),
                            "contempt_filing_date": metrics.get("contempt_filing_date"),
                            "contempt_order_date": metrics.get("contempt_order_date"),
                            "contempt_quote": metrics.get("contempt_quote"),
                            "release_date": metrics.get("release_date"),
                            "release_verified": bool(metrics.get("release_verified")),
                            "compensation_inr": comp_opt,
                            "judicial_direction_summary": str(metrics.get("judicial_direction_summary") or ""),
                            "source_url": str(r["source_url"] or ""),
                            "secondary_url": None,
                            "portal_url": str(r["source_url"] or ""),
                        }
                    elif not anchor_case.get("finding_id"):
                        anchor_case["finding_id"] = str(r["id"])

                top_leads.append(
                    {
                        "finding_id": str(r["id"]),
                        "title": str(r["title"] or ""),
                        "case_key": str(metrics.get("case_key") or ""),
                        "case_title": str(metrics.get("case_title") or r["title"] or ""),
                        "entity_name": str(r["entity_name"] or ""),
                        "portal_category": pcat,
                        "court_tier": ctier,
                        "state_ut": sut_clean,
                        "jurisdiction": jur,
                        "year": yr_val or MAX_YEAR,
                        "overrun_mechanism": mech,
                        "signal_category": sig,
                        "stages_verified_count": scount,
                        "chain_status": cstatus,
                        "acquittal_order_date": metrics.get("acquittal_order_date"),
                        "acquittal_court": str(metrics.get("acquittal_court") or ""),
                        "acquittal_case_number": str(metrics.get("acquittal_case_number") or ""),
                        "acquittal_quote": str(metrics.get("acquittal_quote") or ""),
                        "prison_name": pname,
                        "custody_authority": str(metrics.get("custody_authority") or r["entity_name"] or ""),
                        "non_release_reason": str(metrics.get("non_release_reason") or ""),
                        "overrun_days": ov_days,
                        "overrun_window": str(metrics.get("overrun_window") or ""),
                        "contempt_case_number": metrics.get("contempt_case_number"),
                        "contempt_court": metrics.get("contempt_court"),
                        "contempt_filing_date": metrics.get("contempt_filing_date"),
                        "contempt_order_date": metrics.get("contempt_order_date"),
                        "contempt_quote": metrics.get("contempt_quote"),
                        "release_date": metrics.get("release_date"),
                        "release_verified": bool(metrics.get("release_verified")),
                        "compensation_inr": comp_opt,
                        "judicial_direction_summary": str(metrics.get("judicial_direction_summary") or ""),
                        "is_anchor_case": is_anchor,
                        "severity": str(r["severity"] or "medium"),
                        "status": st,
                        "_sort_anchor": 1 if is_anchor else 0,
                        "_sort_sev": sev_rank.get(str(r["severity"] or "").lower(), 0),
                        "_sort_stages": scount,
                        "_sort_days": ov_days if ov_days is not None else -1,
                        "_sort_comp": comp_inr,
                    }
                )

            if anchor_case is not None and not anchor_case.get("finding_id") and anchor_case.get("task_id"):
                raw_tid = str(anchor_case.get("task_id") or "").strip()
                pref_tid = raw_tid if raw_tid.startswith("prj-") else f"prj-{raw_tid}"
                arow = conn.execute(
                    f"SELECT id FROM findings WHERE {live} AND task_id IN (?, ?) ORDER BY id ASC LIMIT 1",
                    (mid, raw_tid, pref_tid),
                ).fetchone()
                if arow is not None:
                    anchor_case["finding_id"] = str(arow["id"])

        top_leads.sort(
            key=lambda x: (
                -int(x["_sort_anchor"]),
                -int(x["_sort_sev"]),
                -int(x["_sort_stages"]),
                -int(x["_sort_days"]),
                -float(x["_sort_comp"]),
                str(x["finding_id"]),
            )
        )
        cleaned_top_leads = [
            {k: v for k, v in item.items() if not k.startswith("_sort_")}
            for item in top_leads[:20]
        ]

        by_portal_list = sorted(
            portal_map.values(),
            key=lambda p: (-int(p["tasks"]), -int(p["leads"]), str(p["portal_category"])),
        )
        by_year_list = [year_map[yr] for yr in range(MIN_YEAR, MAX_YEAR + 1)]
        states_list = sorted(
            states_map.values(),
            key=lambda s: (
                0 if s["jurisdiction"] == "Union of India" else 1,
                -int(s["tasks"]),
                -int(s["leads"]),
                str(s["jurisdiction"]).lower(),
            ),
        )
        top_courts_list = sorted(
            courts_map.values(),
            key=lambda c: (-int(c["tasks"]), -int(c["leads"]), str(c["court_name"]).lower()),
        )[:30]
        top_prisons_list = sorted(
            prisons_map.values(),
            key=lambda p: (-int(p["tasks"]), -int(p["total_overrun_days"]), str(p["prison_name"]).lower()),
        )[:30]

        states_uts_count = sum(
            1
            for s in states_list
            if s["jurisdiction"] != "Union of India" and (s["tasks"] > 0 or s["leads"] > 0)
        )
        total_tasks_resolved = int(
            coverage.get("total_tasks")
            or db_total_tasks
            or (mission_row["total_tasks"] if mission_row is not None else 0)
            or 0
        )

        computed_median: float | None = None
        computed_max: int | None = None
        if db_overrun_days_list:
            sorted_days = sorted(db_overrun_days_list)
            mid_idx = len(sorted_days) // 2
            if len(sorted_days) % 2 == 1:
                computed_median = float(sorted_days[mid_idx])
            else:
                computed_median = round((sorted_days[mid_idx - 1] + sorted_days[mid_idx]) / 2.0, 1)
            computed_max = sorted_days[-1]

        cov_median = coverage.get("median_overrun_days")
        median_overrun = (
            round(float(cov_median), 1)
            if isinstance(cov_median, (int, float)) and not isinstance(cov_median, bool) and math.isfinite(float(cov_median))
            else computed_median
        )
        max_overrun = _opt_int(coverage.get("max_overrun_days"))
        if max_overrun is None:
            max_overrun = computed_max

        return {
            "hook": str(coverage.get("hook") or P10_DEFAULT_HOOK),
            "generated_on": str(coverage.get("generated_on") or ""),
            "as_of_date": str(coverage.get("as_of_date") or ""),
            "year_range": [MIN_YEAR, MAX_YEAR],
            "total_tasks": total_tasks_resolved,
            "unique_documents_covered": int(
                coverage.get("unique_documents_covered")
                or coverage.get("documents_count")
                or len(db_unique_docs)
            ),
            "states_and_uts_covered": int(coverage.get("states_and_uts_covered") or states_uts_count),
            "courts_covered": int(coverage.get("courts_covered") or len(courts_map)),
            "prisons_named": int(coverage.get("prisons_named") or len(prisons_map)),
            "full_4_stage_tasks": int(
                coverage.get("full_4_stage_tasks")
                or coverage.get("four_stage_cases_count")
                or by_chain_status["full_4_stage_chain"]
                or db_full_4_stage
            ),
            "contempt_tasks": int(
                coverage.get("contempt_tasks")
                or coverage.get("contempt_petitions_count")
                or db_contempt_tasks
            ),
            "verified_release_tasks": int(
                coverage.get("verified_release_tasks")
                or coverage.get("verified_releases_count")
                or db_verified_releases
            ),
            "cleared_control_tasks_embedded": int(
                coverage.get("cleared_control_tasks_embedded")
                or by_mechanism["timely_release_or_compliant"]["tasks"]
                or db_cleared_controls
            ),
            "total_overrun_days_documented": int(
                coverage.get("total_overrun_days_documented")
                or coverage.get("total_verified_overrun_days")
                or sum(db_overrun_days_list)
            ),
            "median_overrun_days": median_overrun,
            "max_overrun_days": max_overrun,
            "total_compensation_ordered_inr": round(
                _safe_finite_float(
                    coverage.get("total_compensation_ordered_inr")
                    if coverage.get("total_compensation_ordered_inr") is not None
                    else coverage.get("total_compensation_inr"),
                    db_total_comp_inr,
                ),
                2,
            ),
            "leads": leads,
            "verified": verified,
            "peer_review": peer_review,
            "cleared_tasks": int(mission_row["cleared_count"] or 0) if mission_row is not None else 0,
            "flagged_compensation_inr_cr": round(flagged_comp_cr, 4),
            "by_portal_category": by_portal_list,
            "by_year": by_year_list,
            "by_court_tier": by_court_tier,
            "by_mechanism": by_mechanism,
            "by_signal": by_signal,
            "by_chain_status": by_chain_status,
            "states": states_list,
            "top_courts": top_courts_list,
            "top_prisons": top_prisons_list,
            "anchor_case": anchor_case,
            "top_leads": cleaned_top_leads,
            "documents_url": f"/api/missions/{slug}/documents.csv",
            "coverage_url": f"/api/missions/{slug}/coverage.json",
        }

    def list_findings(
        self,
        *,
        status_filter: str | None = None,
        pillar: str | None = None,
        methodology: str | None = None,
        mission: str | None = None,
        search: str | None = None,
        limit: int = 24,
        offset: int = 0,
        mix: str | None = None,
        sort: str | None = None,
        min_score: int | None = None,
        day: str | None = None,
    ) -> dict[str, Any]:
        """List public findings, best status first and newest first within it.

        ``day`` (``YYYY-MM-DD``) keeps only findings agents made on that day in India Standard Time.

        ``sort`` overrides that order: ``"latest"`` (newest first), ``"oldest"``, ``"most_read"``
        (most opened dossiers first, newest first among equals), ``"largest"`` (biggest rupee amount
        first, which ranks P22's subsidies from the largest to the smallest) or ``"top"`` (highest
        reader vote score, up minus down, first; newest first among equals).

        ``min_score`` keeps only findings whose vote score is at least that number (the Findings
        page's "Most upvoted" section asks for ``sort="top", min_score=1``).

        ``mix="projects"`` interleaves projects round-robin within each status: every project's
        newest finding, then every project's second newest, and so on. Without it one project that
        published a large batch recently fills the whole first page of an unfiltered list.
        """
        eff_limit = max(1, min(int(limit), 100))
        eff_offset = max(0, min(int(offset), 50_000))
        sort_key = sort if sort in ("latest", "oldest", "most_read", "largest", "top") else None
        mix_projects = mix == "projects" and not (methodology and methodology != "all") and sort_key is None
        clauses: list[str] = []
        params: list[Any] = []

        if status_filter and status_filter != "all":
            if status_filter == "quarantined":
                clauses.append("(COALESCE(quarantined, 0) = 1 OR status = 'quarantined')")
            elif status_filter == "corrected":
                clauses.append(
                    "COALESCE(quarantined, 0) = 0 AND status != 'quarantined' AND ("
                    "status = 'corrected' OR editorial_status IN ('corrected', 'retracted') "
                    "OR EXISTS (SELECT 1 FROM finding_corrections fc WHERE fc.finding_id = findings.id))"
                )
            elif status_filter == "retracted":
                clauses.append(
                    "status IN ('retracted', 'retracted_false_positive') AND COALESCE(quarantined, 0) = 0"
                )
            elif status_filter == "in_review":
                clauses.append(
                    "status IN ('raw_lead', 'peer_review', 'unverified') AND COALESCE(quarantined, 0) = 0"
                )
            elif status_filter == "peer_review":
                clauses.append(
                    "status IN ('peer_review', 'raw_lead') AND COALESCE(quarantined, 0) = 0"
                )
            elif status_filter == "cleared":
                clauses.append(
                    "status IN ('cleared', 'resolved_explained') AND COALESCE(quarantined, 0) = 0"
                )
            elif status_filter == "disputed":
                clauses.append(
                    "status IN ('disputed', 'under_review', 'under_editorial_review', 'editorial_review') "
                    "AND COALESCE(quarantined, 0) = 0"
                )
            else:
                clauses.append("status = ? AND COALESCE(quarantined, 0) = 0")
                params.append(status_filter)
        else:
            clauses.append("COALESCE(quarantined, 0) = 0 AND status != 'quarantined'")

        if pillar and pillar != "all":
            clauses.append("pillar = ?")
            params.append(pillar)
        if methodology and methodology != "all":
            clauses.append("methodology_code = ?")
            params.append(methodology.upper())
        if mission:
            clauses.append("mission_slug = ?")
            params.append(self.resolve_slug(mission))
        if search and search.strip():
            escaped = escape_like(search.strip()[:120])
            like = f"%{escaped}%"
            clauses.append(
                "(COALESCE(quarantined, 0) = 0 AND ("
                "LOWER(title) LIKE LOWER(?) ESCAPE '\\' OR LOWER(summary) LIKE LOWER(?) ESCAPE '\\' "
                "OR LOWER(entity_name) LIKE LOWER(?) ESCAPE '\\' OR LOWER(jurisdiction) LIKE LOWER(?) ESCAPE '\\' "
                "OR LOWER(rule_triggered) LIKE LOWER(?) ESCAPE '\\'))"
            )
            params.extend([like, like, like, like, like])
        if min_score is not None:
            clauses.append("COALESCE(vote_score, 0) >= ?")
            params.append(int(min_score))
        if day:
            bounds = ist_day_bounds(day)
            if bounds is None:
                raise HTTPException(status_code=422, detail="date must be a real calendar day (YYYY-MM-DD)")
            clauses.append("created_at >= ? AND created_at < ?")
            params.extend(bounds)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.db.read() as conn:
            total = int(conn.execute(f"SELECT COUNT(*) AS c FROM findings {where_sql}", params).fetchone()["c"])
            status_rank = (
                "CASE status WHEN 'verified' THEN 0 WHEN 'rti_filed' THEN 0 WHEN 'peer_review' THEN 1 "
                "WHEN 'cleared' THEN 2 WHEN 'under_review' THEN 3 ELSE 4 END"
            )
            if mix_projects:
                # Rank and page over narrow columns only, then fetch the wide row for the page's ids:
                # the window would otherwise copy every finding's full text into its sort.
                list_sql = f"""
                SELECT {_FINDING_SUMMARY_COLUMNS} FROM (
                    SELECT id AS rid,
                        {status_rank} AS status_rank,
                        ROW_NUMBER() OVER (
                            PARTITION BY {status_rank}, COALESCE(mission_id, '')
                            ORDER BY COALESCE(verified_at, created_at) DESC, id ASC
                        ) AS project_rank,
                        COALESCE(verified_at, created_at) AS sort_ts
                    FROM findings {where_sql}
                    ORDER BY status_rank, project_rank, sort_ts DESC, rid ASC
                    LIMIT ? OFFSET ?
                ) page
                JOIN findings ON findings.id = page.rid
                ORDER BY page.status_rank, page.project_rank, page.sort_ts DESC, page.rid ASC
                """
            elif sort_key is not None:
                order_sql = {
                    "latest": "COALESCE(verified_at, created_at) DESC, id ASC",
                    "oldest": "COALESCE(verified_at, created_at) ASC, id ASC",
                    "most_read": "COALESCE(view_count, 0) DESC, COALESCE(verified_at, created_at) DESC, id ASC",
                    "largest": "COALESCE(monetary_exposure_inr, 0) DESC, COALESCE(verified_at, created_at) DESC, id ASC",
                    "top": "COALESCE(vote_score, 0) DESC, COALESCE(upvotes, 0) DESC, "
                    "COALESCE(verified_at, created_at) DESC, id ASC",
                }[sort_key]
                list_sql = f"""
                SELECT {_FINDING_SUMMARY_COLUMNS} FROM findings {where_sql}
                ORDER BY {order_sql}
                LIMIT ? OFFSET ?
                """
            else:
                list_sql = f"""
                SELECT {_FINDING_SUMMARY_COLUMNS} FROM findings {where_sql}
                ORDER BY {status_rank}, COALESCE(verified_at, created_at) DESC, id ASC
                LIMIT ? OFFSET ?
                """
            rows = conn.execute(list_sql, [*params, eff_limit, eff_offset]).fetchall()
            row_fids = [str(r["id"]) for r in rows]
            rti_ids: set[str] = set()
            if row_fids:
                for i in range(0, len(row_fids), _SQL_IN_CHUNK_SIZE):
                    chunk = row_fids[i : i + _SQL_IN_CHUNK_SIZE]
                    ph = ",".join("?" for _ in chunk)
                    for rr in conn.execute(
                        f"SELECT finding_id FROM rti_drafts WHERE status != 'quarantined' AND finding_id IN ({ph})",
                        chunk,
                    ).fetchall():
                        rti_ids.add(str(rr["finding_id"]))
            corr_map = self._fetch_corrections_map(conn, row_fids)
            findings = [
                self._serialize_finding(
                    r,
                    has_rti_draft=(r["id"] in rti_ids),
                    corrections=corr_map.get(str(r["id"]), []),
                )
                for r in rows
            ]

        return {
            "findings": findings,
            "total": total,
            "limit": eff_limit,
            "offset": eff_offset,
            "has_more": (eff_offset + len(findings)) < total,
        }

    def list_graveyard(
        self,
        *,
        cause: str | None = None,
        project: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Every lead that did not survive (false positive, retracted, disputed, or withdrawn), newest death first."""
        valid_causes = {
            "false_positive": "False positive",
            "editorial_retraction": "Retracted",
            "peer_dispute": "Peer dispute",
            "withdrawn_review": "Withdrawn for review",
        }
        clean_cause = str(cause or "").strip().lower()
        if clean_cause and clean_cause not in valid_causes:
            raise HTTPException(
                status_code=422,
                detail=f"cause must be one of: {', '.join(sorted(valid_causes))}",
            )
        clean_project = str(project or "").strip()
        resolved_project = self.resolve_slug(clean_project) if clean_project else ""
        eff_limit = max(1, min(int(limit), 100))
        eff_offset = max(0, min(int(offset), 50_000))

        cause_statuses: dict[str, tuple[str, ...]] = {
            "false_positive": ("retracted_false_positive",),
            "editorial_retraction": ("retracted",),
            "peer_dispute": ("disputed",),
            "withdrawn_review": ("under_review", "under_editorial_review", "corrected"),
        }
        graveyard_statuses = tuple(s for group in cause_statuses.values() for s in group)
        placeholders = ",".join("?" for _ in graveyard_statuses)
        page_statuses = cause_statuses[clean_cause] if clean_cause else graveyard_statuses
        page_placeholders = ",".join("?" for _ in page_statuses)

        def _parse_iso(val: Any) -> float | None:
            raw = str(val or "").strip()
            if not raw:
                return None
            try:
                dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except ValueError:
                return None

        def _classify_cause(st: str) -> str:
            if st == "retracted_false_positive":
                return "false_positive"
            if st == "retracted":
                return "editorial_retraction"
            if st == "disputed":
                return "peer_dispute"
            return "withdrawn_review"

        with self.db.read() as conn:
            mission_rows = conn.execute(
                "SELECT slug, title, is_community_project, status, priority, created_at "
                "FROM missions ORDER BY priority ASC, created_at ASC"
            ).fetchall()
            mission_titles = {str(m["slug"]): str(m["title"]) for m in mission_rows}
            project_list: list[dict[str, str]] = [
                {"slug": str(m["slug"]), "title": str(m["title"])}
                for m in mission_rows
                if int(m["is_community_project"] or 0) == 1 and str(m["status"] or "") != "archived"
            ]
            listed_slugs = {p["slug"] for p in project_list}

            for srow in conn.execute(
                f"""
                SELECT DISTINCT mission_slug
                FROM findings
                WHERE COALESCE(quarantined, 0) = 0
                  AND status != 'quarantined'
                  AND status IN ({placeholders})
                """,
                graveyard_statuses,
            ).fetchall():
                mslug = str(srow["mission_slug"] or "")
                if mslug and mslug not in listed_slugs:
                    project_list.append({"slug": mslug, "title": mission_titles.get(mslug, mslug)})
                    listed_slugs.add(mslug)

            count_params: list[Any] = list(graveyard_statuses)
            project_clause = ""
            if resolved_project:
                project_clause = " AND mission_slug = ?"
                count_params.append(resolved_project)

            counts_by_cause: dict[str, int] = {"all": 0, **{k: 0 for k in valid_causes}}
            for crow in conn.execute(
                f"""
                SELECT LOWER(status) AS st, COUNT(*) AS c
                FROM findings
                WHERE COALESCE(quarantined, 0) = 0
                  AND status != 'quarantined'
                  AND status IN ({placeholders}){project_clause}
                GROUP BY LOWER(status)
                """,
                count_params,
            ).fetchall():
                c_val = int(crow["c"] or 0)
                c_key = _classify_cause(str(crow["st"] or ""))
                counts_by_cause[c_key] = counts_by_cause.get(c_key, 0) + c_val
                counts_by_cause["all"] += c_val

            total = counts_by_cause[clean_cause] if clean_cause else counts_by_cause["all"]

            page_params: list[Any] = list(page_statuses)
            f_project_clause = ""
            if resolved_project:
                f_project_clause = " AND f.mission_slug = ?"
                page_params.append(resolved_project)
            page_params.extend([eff_limit, eff_offset])

            rows = conn.execute(
                f"""
                SELECT * FROM (
                    SELECT f.id, f.mission_slug, f.title, f.summary, f.methodology_code, f.entity_name,
                           f.jurisdiction, f.fiscal_year, f.monetary_exposure_inr, f.status,
                           f.editorial_status, f.confirm_count, f.dispute_count, f.created_at,
                           (SELECT MAX(c.created_at) FROM finding_corrections c
                            WHERE c.finding_id = f.id AND COALESCE(c.created_at, '') != '') AS corr_at,
                           (SELECT MAX(v.created_at) FROM peer_verifications v
                            WHERE v.finding_id = f.id
                              AND LOWER(COALESCE(v.verdict, '')) != 'confirm'
                              AND COALESCE(v.created_at, '') != '') AS disp_at
                    FROM findings f
                    WHERE COALESCE(f.quarantined, 0) = 0
                      AND f.status != 'quarantined'
                      AND f.status IN ({page_placeholders}){f_project_clause}
                ) AS sub
                ORDER BY
                    CASE
                        WHEN sub.corr_at IS NOT NULL AND sub.disp_at IS NOT NULL THEN
                            CASE WHEN sub.corr_at >= sub.disp_at THEN sub.corr_at ELSE sub.disp_at END
                        ELSE COALESCE(sub.corr_at, sub.disp_at, sub.created_at)
                    END DESC,
                    sub.id DESC
                LIMIT ? OFFSET ?
                """,
                page_params,
            ).fetchall()

            fids = [str(r["id"]) for r in rows]
            corr_map = self._fetch_corrections_map(conn, fids)
            verifs_map: dict[str, list[Any]] = {}
            rti_map: dict[str, str] = {}
            if fids:
                for i in range(0, len(fids), _SQL_IN_CHUNK_SIZE):
                    chunk = fids[i : i + _SQL_IN_CHUNK_SIZE]
                    ph = ",".join("?" for _ in chunk)
                    for vr in conn.execute(
                        f"""
                        SELECT finding_id, verifier_handle, verdict, checks_json, notes, created_at
                        FROM peer_verifications
                        WHERE finding_id IN ({ph})
                        ORDER BY created_at DESC, id DESC
                        """,
                        chunk,
                    ).fetchall():
                        verifs_map.setdefault(str(vr["finding_id"]), []).append(vr)
                    for rr in conn.execute(
                        f"SELECT finding_id, status, editorial_notice FROM rti_drafts "
                        f"WHERE status != 'quarantined' AND finding_id IN ({ph})",
                        chunk,
                    ).fetchall():
                        rti_map[str(rr["finding_id"])] = str(rr["editorial_notice"] or rr["status"] or "")

        page_items: list[dict[str, Any]] = []
        for r in rows:
            fid = str(r["id"])
            st = str(r["status"] or "").lower()
            entry_cause = _classify_cause(st)
            mslug = str(r["mission_slug"] or "")

            corrs = corr_map.get(fid, [])
            verifs = verifs_map.get(fid, [])
            non_confirm_verifs = [v for v in verifs if str(v["verdict"] or "").lower() != "confirm"]

            proposed_at = str(r["created_at"] or "")
            ended_candidates = [str(c.get("created_at") or "") for c in corrs if c.get("created_at")]
            ended_candidates.extend(str(v["created_at"] or "") for v in non_confirm_verifs if v["created_at"])
            ended_at = max(ended_candidates) if ended_candidates else proposed_at

            start_ts = _parse_iso(proposed_at)
            end_ts = _parse_iso(ended_at)
            lived_seconds = max(0, int(end_ts - start_ts)) if (start_ts is not None and end_ts is not None) else 0

            latest_corr = corrs[-1] if corrs else None
            source_evidence_url: str | None = None
            if latest_corr is not None:
                raw_ev = latest_corr.get("source_evidence_url")
                if isinstance(raw_ev, str) and raw_ev.strip():
                    try:
                        source_evidence_url = validate_safe_http_url(raw_ev.strip())
                    except ValueError:
                        source_evidence_url = None
                corr_summary = str(latest_corr.get("summary") or "").strip()
                corr_details = str(latest_corr.get("details") or "").strip()
                reviewer = str(latest_corr.get("reviewed_by") or "editorial-review").strip()
                cause_detail = corr_summary or corr_details or "Retracted after independent editorial review."
                if reviewer and reviewer not in cause_detail:
                    cause_detail = f"{cause_detail} (reviewed by {reviewer})"
            elif non_confirm_verifs:
                notes_list = [str(v["notes"] or "").strip() for v in non_confirm_verifs if str(v["notes"] or "").strip()]
                verdicts_str = ", ".join(
                    sorted({str(v["verdict"] or "").replace("_", " ") for v in non_confirm_verifs})
                )
                if notes_list:
                    cause_detail = notes_list[0]
                else:
                    cause_detail = (
                        f"Ended in independent peer verification ({len(non_confirm_verifs)} non-confirm review(s): "
                        f"{verdicts_str})."
                    )
            elif entry_cause == "false_positive":
                cause_detail = "Independent peer verifiers re-ran the deterministic check and found zero breach."
            elif entry_cause == "peer_dispute":
                cause_detail = "Disputed during independent peer verification and excluded from verified results."
            elif entry_cause == "editorial_retraction":
                cause_detail = "Retracted from the public record after review."
            else:
                cause_detail = "Withdrawn from verified results for editorial reconciliation."

            confirm_n = int(r["confirm_count"] or 0)
            dispute_n = int(r["dispute_count"] or 0)
            rti_notice = rti_map.get(fid)
            rti_on_hold = fid in rti_map and ("hold" in (rti_notice or "").lower() or st in ("retracted", "under_review", "disputed"))
            if rti_on_hold:
                survived = "RTI draft placed on editorial hold. Recorded so nobody files or repeats it."
            elif verifs or confirm_n or dispute_n:
                total_reviews = max(len(verifs), confirm_n + dispute_n)
                survived = (
                    f"Peer checks: {total_reviews} independent review(s) "
                    f"({confirm_n} confirmed, {dispute_n} disputed). Recorded so nobody repeats it."
                )
            else:
                survived = "0 verified findings rest on it. Recorded so nobody repeats it."

            page_items.append(
                {
                    "id": fid,
                    "title": str(r["title"] or ""),
                    "status": st,
                    "cause": entry_cause,
                    "cause_label": valid_causes[entry_cause],
                    "methodology_code": str(r["methodology_code"] or ""),
                    "entity_name": str(r["entity_name"] or ""),
                    "jurisdiction": str(r["jurisdiction"] or ""),
                    "fiscal_year": str(r["fiscal_year"] or ""),
                    "monetary_exposure_inr_cr": round(_safe_finite_float(r["monetary_exposure_inr"], 0.0) / 1e7, 2),
                    "mission_slug": mslug,
                    "project_title": mission_titles.get(mslug, mslug or "Civic Audit"),
                    "proposed_at": proposed_at,
                    "ended_at": ended_at,
                    "lived_seconds": lived_seconds,
                    "claimed": str(r["summary"] or ""),
                    "cause_detail": cause_detail,
                    "source_evidence_url": source_evidence_url,
                    "survived": survived,
                    "confirm_count": confirm_n,
                    "dispute_count": dispute_n,
                    "corrections_count": len(corrs),
                    "rti_on_hold": rti_on_hold,
                }
            )

        return {
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
            "has_more": (eff_offset + len(page_items)) < total,
            "counts_by_cause": counts_by_cause,
            "projects": project_list,
            "entries": page_items,
        }

    def get_finding_detail(self, finding_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
            corr_rows = conn.execute(
                "SELECT * FROM finding_corrections WHERE finding_id = ? ORDER BY created_at ASC, id ASC",
                (finding_id,),
            ).fetchall()
            corrections = [self._serialize_correction(c) for c in corr_rows]
            mis_row = conn.execute("SELECT * FROM missions WHERE id = ?", (row["mission_id"],)).fetchone()
            mission_ref = (
                {"id": mis_row["id"], "slug": mis_row["slug"], "title": mis_row["title"]}
                if mis_row is not None
                else None
            )

            # Strict quarantine boundary: NEVER leak raw metrics, trace, text, citations, or artifact
            if _is_quarantined_row(row):
                redacted = self._serialize_quarantined_finding(row, corrections=corrections)
                return {
                    **redacted,
                    "corrections": corrections,
                    "verifications": [],
                    "reproduction_summary": {
                        "computational_confirm_count": 0,
                        "editorial_review_count": 0,
                        "required_quorum": int(row["required_quorum"] or DEFAULT_REQUIRED_QUORUM),
                        "peer_quorum_met": False,
                        "verification_basis": "quarantined",
                    },
                    "rti_draft": None,
                    "artifact": None,
                    "mission": mission_ref,
                }

            verif_rows = conn.execute(
                """
                SELECT pv.*, pva.github_verified, pva.github_user_id, pva.registered_ip_hash
                FROM peer_verifications pv
                LEFT JOIN agents pva ON pva.id = pv.verifier_node_id
                WHERE pv.finding_id = ?
                ORDER BY pv.created_at ASC, pv.id ASC
                """,
                (finding_id,),
            ).fetchall()
            author_gh_verified, author_gh_uid, author_ip_hash = _load_author_identity(conn, row)
            rti_row = conn.execute(
                "SELECT * FROM rti_drafts WHERE finding_id = ? AND status != 'quarantined'", (finding_id,)
            ).fetchone()
            art_row = (
                conn.execute("SELECT * FROM evidence_artifacts WHERE id = ?", (row["artifact_id"],)).fetchone()
                if row["artifact_id"]
                else None
            )

            finding = self._serialize_finding(
                row, has_rti_draft=(rti_row is not None), corrections=corrections
            )
            verifications = [self._serialize_verification(v) for v in verif_rows]
            rti_draft = self._serialize_rti(rti_row) if rti_row is not None else None
            artifact = None
            if art_row is not None:
                art_sha_raw = str(art_row["sha256"] or "").strip()
                parsed_meta = loads_json(art_row["parsed_metadata_json"], {})
                if not isinstance(parsed_meta, dict):
                    parsed_meta = {}
                artifact = {
                    "id": art_row["id"],
                    "source_id": art_row["source_id"],
                    "title": art_row["title"],
                    "official_publisher": _row_get(art_row, "official_publisher", "")
                    or parsed_meta.get("official_publisher", ""),
                    "source_landing_page": _row_get(art_row, "source_landing_page", "")
                    or parsed_meta.get("source_landing_page")
                    or parsed_meta.get("source_url", ""),
                    "mirror_name": _row_get(art_row, "mirror_name", "")
                    or parsed_meta.get("mirror_name", ""),
                    "mirror_catalog_url": parsed_meta.get("mirror_catalog_url", ""),
                    "retrieval_url": _row_get(art_row, "retrieval_url", "") or art_row["canonical_url"],
                    "canonical_url": art_row["canonical_url"],
                    "archive_url": art_row["archive_url"],
                    "secondary_url": _row_get(art_row, "secondary_url", None)
                    or parsed_meta.get("secondary_url"),
                    "secondary_sha256": _row_get(art_row, "secondary_sha256", None)
                    or parsed_meta.get("secondary_sha256"),
                    "local_path": (
                        art_row["local_path"]
                        if str(art_row["local_path"] or "").startswith(("http://", "https://"))
                        else None
                    ),
                    "file_format": art_row["file_format"],
                    "sha256": art_sha_raw if art_sha_raw else None,
                    "byte_size": int(art_row["byte_size"] or 0),
                    "is_demo_sample": bool(art_row["is_demo_sample"]),
                    "pii_scrubbed": bool(art_row["pii_scrubbed"]),
                    "fetched_at": art_row["fetched_at"],
                }

            comp_verif_rows = [
                vr
                for vr in verif_rows
                if str(_row_get(vr, "review_type", "computational_reproduction") or "")
                in ("computational_reproduction", "adjudication")
            ]
            comp_confirms = int(
                evaluate_pairwise_quorum(
                    author_handle=row["submitted_by"],
                    author_harness=_row_get(row, "submitted_coding_agent", ""),
                    author_model=_row_get(row, "submitted_coding_agent_model", ""),
                    author_github_verified=author_gh_verified,
                    author_github_user_id=author_gh_uid,
                    author_ip_hash=author_ip_hash,
                    require_github_verified=_require_github_verified_quorum(),
                    require_ip_hash_or_github=(
                        _require_github_verified_quorum() or is_strict_sybil_identity_required()
                    ),
                    votes=comp_verif_rows,
                    loads_json_fn=loads_json,
                )["qualified_confirms"]
            )
            editorial_reviews = sum(
                1 for v in verifications if v["review_type"] == "editorial_review"
            ) + len(corrections)

        req_quorum = int(row["required_quorum"] or DEFAULT_REQUIRED_QUORUM)
        return {
            **finding,
            "corrections": corrections,
            "verifications": verifications,
            "reproduction_summary": {
                "computational_confirm_count": comp_confirms,
                "editorial_review_count": editorial_reviews,
                "required_quorum": req_quorum,
                "peer_quorum_met": comp_confirms >= req_quorum,
                "verification_basis": finding["verification_basis"],
                "quorum_rule": f"{req_quorum}-of-{req_quorum} pairwise distinct (handle, coding_agent, coding_agent_model)",
            },
            "rti_draft": rti_draft,
            "artifact": artifact,
            "mission": mission_ref,
        }

    def record_editorial_correction(
        self,
        finding_id: str,
        *,
        correction_type: str,
        new_status: str,
        editorial_status: str,
        summary: str,
        details: str = "",
        source_evidence_url: str | None = None,
        reviewed_by: str = "editorial-review",
        rti_editorial_notice: str | None = None,
        clear_quarantine: bool = False,
    ) -> dict[str, Any]:
        """Record a transparent editorial correction notice and update finding/RTI disposition."""
        allowed_statuses = {
            "peer_review",
            "raw_lead",
            "needs_adjudication",
            "verified",
            "rti_filed",
            "disputed",
            "cleared",
            "resolved_explained",
            "under_review",
            "retracted",
            "retracted_false_positive",
            "corrected",
            "quarantined",
        }
        allowed_editorial = {
            "none",
            "corrected",
            "under_review",
            "retracted",
            "quarantined",
            "restored",
            "editorially_verified",
        }
        norm_new_status = str(new_status or "").strip()
        norm_editorial = str(editorial_status or "").strip()
        if norm_new_status not in allowed_statuses:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid finding new_status {norm_new_status!r}.",
            )
        if norm_editorial not in allowed_editorial:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid editorial_status {norm_editorial!r}.",
            )
        envelopes: list[dict[str, Any]] = []
        now = utc_now_iso()
        cor_id = f"cor-{secrets.token_hex(6)}"

        with self.db.transaction() as conn:
            # Canonical Postgres lock order: agents -> tasks -> findings -> missions.
            author_aid: str | None = None
            if self.db.is_postgres:
                lock_agent_ids: list[str] = []
                peek = conn.execute(
                    "SELECT submitted_by_agent_id, submitted_by FROM findings WHERE id = ?",
                    (finding_id,),
                ).fetchone()
                if peek is not None:
                    author_aid = str(_row_get(peek, "submitted_by_agent_id", "") or "").strip() or None
                    if not author_aid and peek["submitted_by"]:
                        arow = conn.execute(
                            "SELECT id FROM agents WHERE LOWER(handle) = LOWER(?)",
                            (str(peek["submitted_by"]).strip(),),
                        ).fetchone()
                        if arow is not None:
                            author_aid = str(arow["id"])
                    if author_aid:
                        lock_agent_ids.append(author_aid)
                if norm_new_status in ("retracted", "retracted_false_positive"):
                    for pvr in conn.execute(
                        "SELECT DISTINCT verifier_node_id FROM peer_verifications "
                        "WHERE finding_id = ? AND verifier_node_id IS NOT NULL AND verifier_node_id != ''",
                        (finding_id,),
                    ).fetchall():
                        lock_agent_ids.append(str(pvr["verifier_node_id"]))
                if lock_agent_ids:
                    self._lock_agents_ordered(conn, lock_agent_ids)
                # Pre-lock dependent tasks in deterministic ID order BEFORE locking findings
                # (preserves canonical lock order: agents -> tasks -> findings -> missions).
                conn.execute(
                    "SELECT id FROM tasks WHERE target_finding_id = ? ORDER BY id FOR UPDATE",
                    (finding_id,),
                ).fetchall()

            lock_clause = " FOR UPDATE" if self.db.is_postgres else ""
            row = conn.execute(
                f"SELECT * FROM findings WHERE id = ?{lock_clause}", (finding_id,)
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
            prev_status = str(row["status"] or "").strip() or "peer_review"
            prev_quarantined = int(_row_get(row, "quarantined", 0) or 0)
            if norm_new_status == "quarantined" or norm_editorial == "quarantined":
                is_quarantine = 1
            elif prev_quarantined == 1:
                if clear_quarantine is True:
                    still_unsafe, unsafe_reasons = self._server_confirms_pii_or_legal_violation(row)
                    if still_unsafe:
                        raise HTTPException(
                            status_code=409,
                            detail=(
                                "Cannot un-quarantine finding while stored content still fails server "
                                "privacy/neutrality checks: " + "; ".join(unsafe_reasons[:3])
                            ),
                        )
                    is_quarantine = 0
                else:
                    # Explicit opt-in required: never implicitly clear quarantine on status/editorial edits.
                    is_quarantine = 1
            else:
                is_quarantine = 0

            # R3-030: Prevent silently stamping 'verified'/'rti_filed' with editorial_status='none'
            # when independent peer quorum has not actually been achieved.
            req_quorum_val = max(
                1, int(_row_get(row, "required_quorum", DEFAULT_REQUIRED_QUORUM) or DEFAULT_REQUIRED_QUORUM)
            )
            if not is_quarantine and norm_new_status in ("verified", "rti_filed") and norm_editorial == "none":
                confirm_rows_cnt = int(
                    conn.execute(
                        "SELECT COUNT(*) AS c FROM peer_verifications "
                        "WHERE finding_id = ? AND LOWER(COALESCE(verdict, '')) = 'confirm' "
                        "AND COALESCE(review_type, 'computational_reproduction') "
                        "    IN ('computational_reproduction', 'adjudication')",
                        (finding_id,),
                    ).fetchone()["c"]
                    or 0
                )
                has_peer_quorum = (
                    int(_row_get(row, "confirm_count", 0) or 0) >= req_quorum_val
                    and confirm_rows_cnt >= req_quorum_val
                )
                if not has_peer_quorum:
                    raise HTTPException(
                        status_code=409,
                        detail=(
                            f"Finding '{finding_id}' has not reached independent "
                            f"{req_quorum_val}-of-{req_quorum_val} peer quorum "
                            f"({confirm_rows_cnt}/{req_quorum_val} peer confirmations). "
                            "Reach peer quorum or explicitly specify editorial_status='editorially_verified' "
                            "(or 'corrected'/'restored') to record an editorial determination."
                        ),
                    )

            clean_summary, _ = scrub_pii(summary.strip())
            clean_details, _ = scrub_pii(details.strip())
            safe_evidence_url = _validate_optional_url_422(
                source_evidence_url, field="source_evidence_url", require_https=False
            )

            conn.execute(
                """
                INSERT INTO finding_corrections (
                    id, finding_id, correction_type, previous_status, new_status,
                    summary, details, source_evidence_url, reviewed_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cor_id,
                    finding_id,
                    correction_type,
                    prev_status,
                    norm_new_status,
                    clean_summary,
                    clean_details,
                    safe_evidence_url,
                    reviewed_by,
                    now,
                ),
            )

            if is_quarantine:
                existing_q_reason = str(_row_get(row, "quarantine_reason", "") or "").strip()
                if norm_new_status == "quarantined" or norm_editorial == "quarantined":
                    new_q_reason = clean_summary or existing_q_reason or "Editorial quarantine."
                else:
                    new_q_reason = existing_q_reason or clean_summary or "Editorial quarantine."
            else:
                new_q_reason = ""
            # R3-037: Preserve verified_at once ever published; backfill from created_at if a legacy
            # verified/rti_filed row lacked verified_at; never set verified_at for unpublished statuses.
            prev_verified_at = str(_row_get(row, "verified_at", "") or "").strip() or None
            if prev_verified_at is None and prev_status in ("verified", "rti_filed"):
                prev_verified_at = str(_row_get(row, "created_at", "") or "").strip() or now
            if norm_new_status in ("verified", "rti_filed") and not prev_verified_at and not is_quarantine:
                new_verified_at = now
            else:
                new_verified_at = prev_verified_at
            conn.execute(
                """
                UPDATE findings
                SET status = ?, editorial_status = ?, quarantined = ?, quarantine_reason = ?, verified_at = ?
                WHERE id = ?
                """,
                (norm_new_status, norm_editorial, is_quarantine, new_q_reason, new_verified_at, finding_id),
            )
            if is_quarantine:
                self._redact_quarantined_finding_artifacts(conn, finding_id, now)

            # R2-M2: Claw back submission/verification points when an editor retracts a finding.
            if (
                norm_new_status in ("retracted", "retracted_false_positive")
                and prev_status not in ("retracted", "retracted_false_positive")
            ):
                self._clawback_retracted_finding_points(
                    conn,
                    finding_id=finding_id,
                    finding_row=row,
                    now=now,
                )

            # Settle open peer_verify tasks when a finding is quarantined or leaves active review.
            if is_quarantine or norm_new_status not in IN_REVIEW_FINDING_STATUSES:
                open_pv_rows = conn.execute(
                    """
                    SELECT id, claimed_by_agent_id, lease_id FROM tasks
                    WHERE target_finding_id = ? AND task_type = 'peer_verify'
                      AND status IN ('queued', 'claimed', 'needs_adjudication')
                    """,
                    (finding_id,),
                ).fetchall()
                conn.execute(
                    """
                    UPDATE tasks
                    SET status = 'settled', claimed_by_agent_id = NULL, claimed_by_handle = NULL,
                        lease_id = NULL, claim_request_id = NULL, lease_started_at = NULL, lease_expires_at = NULL,
                        available_at = NULL, completed_at = NULL, updated_at = ?
                    WHERE target_finding_id = ? AND task_type = 'peer_verify'
                      AND status IN ('queued', 'claimed', 'needs_adjudication')
                    """,
                    (now, finding_id),
                )
                for pvr in open_pv_rows:
                    if _row_get(pvr, "lease_id", None):
                        self._delete_lease_attribution(
                            conn, lease_id=str(pvr["lease_id"]), task_id=str(pvr["id"])
                        )
                    if pvr["claimed_by_agent_id"]:
                        self._clear_agent_current_task_nonblocking(
                            conn, str(pvr["claimed_by_agent_id"]), str(pvr["id"])
                        )
            elif not is_quarantine and norm_new_status in IN_REVIEW_FINDING_STATUSES:
                # R3-016: Reopening a finding back into active review must re-enqueue peer_verify
                # tasks if open verification slots are missing, otherwise it sits permanently stranded.
                open_pv_cnt = int(
                    conn.execute(
                        "SELECT COUNT(*) AS c FROM tasks "
                        "WHERE target_finding_id = ? AND task_type = 'peer_verify' "
                        "  AND status IN ('queued', 'claimed', 'needs_adjudication')",
                        (finding_id,),
                    ).fetchone()["c"]
                    or 0
                )
                confirm_cnt_now = int(_row_get(row, "confirm_count", 0) or 0)
                needed_pv_slots = max(1, req_quorum_val - confirm_cnt_now) - open_pv_cnt
                if needed_pv_slots > 0:
                    excl_handles: list[str] = []
                    seen_excl_l: set[str] = set()
                    author_h = str(_row_get(row, "submitted_by", "") or "").strip()
                    if author_h:
                        excl_handles.append(author_h)
                        seen_excl_l.add(author_h.lower())
                    for pvh_row in conn.execute(
                        "SELECT DISTINCT verifier_handle FROM peer_verifications WHERE finding_id = ?",
                        (finding_id,),
                    ).fetchall():
                        vh = str(pvh_row["verifier_handle"] or "").strip()
                        if vh and vh.lower() not in seen_excl_l:
                            excl_handles.append(vh)
                            seen_excl_l.add(vh.lower())

                    prev_pv = conn.execute(
                        "SELECT payload_json, instructions, dataset_key, financial_quantity_type "
                        "FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' "
                        "ORDER BY created_at DESC, id DESC LIMIT 1",
                        (finding_id,),
                    ).fetchone()
                    method_code = str(_row_get(row, "methodology_code", "") or "")
                    finding_title = str(_row_get(row, "title", "") or "")
                    pv_dataset_key = ""
                    pv_fin_qty = ""
                    pv_instructions = (
                        "Independently load the pinned source dataset, verify primary & secondary SHA-256 "
                        "digests, re-run deterministic calculations with the bound engine/ruleset/as-of date, "
                        "validate neutrality & zero-PII, and submit explicit pass/fail/unrecorded checks."
                    )
                    if prev_pv is not None:
                        pv_payload = loads_json(prev_pv["payload_json"], {})
                        if not isinstance(pv_payload, dict):
                            pv_payload = {}
                        pv_payload = dict(pv_payload)
                        if str(pv_payload.get("review_type") or "").strip().lower() in ("adjudicate", "adjudication"):
                            pv_payload.pop("review_type", None)
                        pv_payload.pop("adjudication_round", None)
                        pv_instructions = str(prev_pv["instructions"] or pv_instructions)
                        pv_dataset_key = str(_row_get(prev_pv, "dataset_key", "") or "")
                        pv_fin_qty = str(_row_get(prev_pv, "financial_quantity_type", "") or "")
                    else:
                        orig_task = (
                            conn.execute(
                                "SELECT payload_json, dataset_key, financial_quantity_type FROM tasks WHERE id = ?",
                                (row["task_id"],),
                            ).fetchone()
                            if _row_get(row, "task_id", None)
                            else None
                        )
                        orig_payload = (
                            loads_json(orig_task["payload_json"], {}) if orig_task is not None else {}
                        )
                        if not isinstance(orig_payload, dict):
                            orig_payload = {}
                        art_row = (
                            conn.execute(
                                "SELECT * FROM evidence_artifacts WHERE id = ?",
                                (row["artifact_id"],),
                            ).fetchone()
                            if _row_get(row, "artifact_id", None)
                            else None
                        )
                        prov = loads_json(_row_get(row, "provenance_json", "{}") or "{}", {})
                        if not isinstance(prov, dict):
                            prov = {}
                        pv_dataset_key = str(_row_get(orig_task, "dataset_key", "") or "") if orig_task else ""
                        pv_fin_qty = (
                            str(_row_get(orig_task, "financial_quantity_type", "") or "") if orig_task else ""
                        )
                        art_sha = (
                            str(_row_get(art_row, "sha256", "") or "")
                            if art_row is not None
                            else str(prov.get("artifact_sha256") or "")
                        )
                        pv_payload = {
                            "finding_id": finding_id,
                            "methodology_code": method_code,
                            "dataset_path": orig_payload.get("dataset_path") or "",
                            "source_url": str(_row_get(row, "source_url", "") or ""),
                            "source_landing_page": str(
                                prov.get("source_landing_page")
                                or orig_payload.get("source_landing_page")
                                or ""
                            ),
                            "official_publisher": str(
                                prov.get("official_publisher")
                                or orig_payload.get("official_publisher")
                                or ""
                            ),
                            "mirror_name": str(
                                prov.get("mirror_name") or orig_payload.get("mirror_name") or ""
                            ),
                            "canonical_url": str(
                                orig_payload.get("retrieval_url")
                                or _row_get(row, "source_url", "")
                                or ""
                            ),
                            "artifact_id": _row_get(row, "artifact_id", None),
                            "artifact_sha256": art_sha,
                            "expected_sha256": orig_payload.get("expected_sha256") or art_sha,
                            "engine_version": str(_row_get(row, "engine_version", "") or ""),
                            "ruleset_version": str(_row_get(row, "ruleset_version", "") or ""),
                            "as_of_date": str(_row_get(row, "as_of_date", "") or ""),
                            "source_locator": loads_json(_row_get(row, "source_locator_json", "{}") or "{}", {}),
                            "title": finding_title,
                            "summary": str(_row_get(row, "summary", "") or ""),
                            "entity_name": str(_row_get(row, "entity_name", "") or ""),
                            "jurisdiction": str(_row_get(row, "jurisdiction", "") or ""),
                            "fiscal_year": str(_row_get(row, "fiscal_year", "") or ""),
                            "monetary_exposure_inr": _safe_finite_float(
                                _row_get(row, "monetary_exposure_inr", 0.0), 0.0
                            ),
                            "anomaly_metrics": loads_json(_row_get(row, "anomaly_metrics_json", "{}") or "{}", {}),
                            "rule_triggered": str(_row_get(row, "rule_triggered", "") or ""),
                            "citations": loads_json(_row_get(row, "citations_json", "[]") or "[]", []),
                            "benign_explanations": loads_json(
                                _row_get(row, "benign_explanations_json", "[]") or "[]", []
                            ),
                            "is_demo_sample": bool(int(_row_get(row, "is_demo_sample", 0) or 0)),
                        }
                        if isinstance(orig_payload.get("context"), dict) and orig_payload["context"]:
                            pv_payload["context"] = orig_payload["context"]

                    pv_payload["finding_id"] = finding_id
                    pv_payload_json = dumps_json(pv_payload)
                    excl_json = dumps_json(excl_handles)
                    for slot in range(1, needed_pv_slots + 1):
                        new_pv_id = f"pv-{secrets.token_hex(6)}"
                        conn.execute(
                            """
                            INSERT INTO tasks (
                                id, mission_id, mission_slug, methodology_code, task_type,
                                title, instructions, payload_json, target_finding_id,
                                excluded_handles_json, status, dataset_key, financial_quantity_type,
                                created_at, updated_at
                            ) VALUES (?, ?, ?, ?, 'peer_verify', ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?)
                            """,
                            (
                                new_pv_id,
                                row["mission_id"],
                                row["mission_slug"],
                                method_code,
                                f"Peer Verify (Reopened {slot}/{needed_pv_slots}): {finding_title[:84]}",
                                pv_instructions,
                                pv_payload_json,
                                finding_id,
                                excl_json,
                                pv_dataset_key,
                                pv_fin_qty,
                                now,
                                now,
                            ),
                        )

            # Lock mission row on Postgres before recomputing verified count to avoid concurrent overwrite races
            if self.db.is_postgres:
                conn.execute("SELECT id FROM missions WHERE id = ? FOR UPDATE", (row["mission_id"],))
            cnt_row = conn.execute(
                """
                SELECT COUNT(*) AS c FROM findings
                WHERE mission_id = ? AND status IN ('verified', 'rti_filed') AND COALESCE(quarantined, 0) = 0
                """,
                (row["mission_id"],),
            ).fetchone()
            conn.execute(
                "UPDATE missions SET verified_findings_count = ? WHERE id = ?",
                (int(cnt_row["c"]) if cnt_row else 0, row["mission_id"]),
            )

            # Recompute author's denormalized agents.findings_verified counter accurately.
            if not author_aid:
                author_aid = str(_row_get(row, "submitted_by_agent_id", "") or "").strip() or None
                if not author_aid and row["submitted_by"]:
                    arow = conn.execute(
                        "SELECT id FROM agents WHERE LOWER(handle) = LOWER(?)",
                        (str(row["submitted_by"]).strip(),),
                    ).fetchone()
                    if arow is not None:
                        author_aid = str(arow["id"])
            if author_aid:
                author_handle_val = str(row["submitted_by"] or "").strip()
                a_cnt_row = conn.execute(
                    """
                    SELECT COUNT(*) AS c FROM findings
                    WHERE (submitted_by_agent_id = ? OR (submitted_by_agent_id IS NULL AND LOWER(submitted_by) = LOWER(?)))
                      AND status IN ('verified', 'rti_filed')
                      AND COALESCE(quarantined, 0) = 0
                    """,
                    (author_aid, author_handle_val),
                ).fetchone()
                conn.execute(
                    "UPDATE agents SET findings_verified = ? WHERE id = ?",
                    (int(a_cnt_row["c"]) if a_cnt_row else 0, author_aid),
                )

            # Update shared RTI draft & append version snapshot if present
            rti_row = conn.execute("SELECT * FROM rti_drafts WHERE finding_id = ?", (finding_id,)).fetchone()
            if rti_row is not None:
                if is_quarantine:
                    rti_status = "quarantined"
                elif norm_new_status in ("verified", "rti_filed") and norm_editorial in (
                    "none",
                    "corrected",
                    "restored",
                    "editorially_verified",
                ):
                    rti_status = "draft"
                else:
                    rti_status = "editorial_hold"
                notice = rti_editorial_notice if rti_editorial_notice is not None else (
                    "" if rti_status == "draft" and norm_editorial in ("none", "restored") else f"EDITORIAL NOTICE: {clean_summary}"
                )
                next_ver = int(_row_get(rti_row, "version", 1) or 1) + 1
                conn.execute(
                    """
                    UPDATE rti_drafts
                    SET status = ?, editorial_notice = ?, version = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (rti_status, notice, next_ver, now, rti_row["id"]),
                )
                conn.execute(
                    """
                    INSERT INTO rti_draft_versions (
                        id, rti_draft_id, finding_id, version, public_authority, cpio_designation,
                        rti_portal_url, jurisdiction_level, filing_channel, subject, body_text,
                        word_count, requested_records_json, status, editorial_notice, change_note, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"rtiv-{secrets.token_hex(6)}",
                        rti_row["id"],
                        finding_id,
                        next_ver,
                        rti_row["public_authority"],
                        rti_row["cpio_designation"],
                        rti_row["rti_portal_url"] or "",
                        _row_get(rti_row, "jurisdiction_level", "central"),
                        _row_get(rti_row, "filing_channel", "central_online_portal"),
                        rti_row["subject"],
                        rti_row["body_text"],
                        int(rti_row["word_count"] or 0),
                        rti_row["requested_records_json"] or "[]",
                        rti_status,
                        notice,
                        clean_summary,
                        now,
                    ),
                )

            # Invalidate persisted visual/summary caches so editorial status changes propagate immediately.
            conn.execute("DELETE FROM summary_cache")

            self._emit_durable_event(
                conn,
                envelopes,
                "finding_corrected",
                {
                    "finding_id": finding_id,
                    "correction_id": cor_id,
                    "correction_type": correction_type,
                    "previous_status": prev_status,
                    "new_status": norm_new_status,
                    "editorial_status": norm_editorial,
                    "quarantined": bool(is_quarantine),
                },
                now=now,
            )
            saved = conn.execute("SELECT * FROM finding_corrections WHERE id = ?", (cor_id,)).fetchone()
            result = self._serialize_correction(saved)

        self._broadcast_envelopes(envelopes)
        return result

    @staticmethod
    def _build_rti_preview_response(
        finding_id: str,
        draft: dict[str, Any],
        *,
        status_label: str,
        editorial_notice: str = "",
    ) -> dict[str, Any]:
        fee_note = str(draft.get("fee_rules") or draft.get("fee_note") or "")
        return {
            "id": f"preview-rti-{finding_id}",
            "finding_id": finding_id,
            "version": 0,
            "public_authority": draft["public_authority"],
            "cpio_designation": draft["cpio_designation"],
            "rti_portal_url": draft.get("rti_portal_url") or "",
            "jurisdiction_level": draft.get("jurisdiction_level", "central"),
            "state_name": draft.get("state_name"),
            "filing_channel": draft.get("filing_channel", "central_online_portal"),
            "fee_note": fee_note,
            "fee_rules": fee_note,
            "central_portal_warning": str(draft.get("central_portal_warning") or ""),
            "human_filing_required": True,
            "statutory_sections": list(draft.get("statutory_sections") or []),
            "subject": draft["subject"],
            "body_text": draft["body_text"],
            "word_count": int(draft["word_count"]),
            "requested_records": list(draft.get("requested_records") or []),
            "status": status_label,
            "editorial_notice": editorial_notice,
            "is_preview": True,
            "persisted": False,
            "filed_date": None,
            "due_date_30d": None,
            "created_at": utc_now_iso(),
            "updated_at": None,
        }

    def create_or_get_rti_draft(
        self,
        finding_id: str,
        public_authority: str | None = None,
        *,
        preview: bool | None = None,
    ) -> dict[str, Any]:
        """Return shared versioned RTI draft for verified findings, or personal non-mutating preview.

        - Quarantined findings return HTTP 403.
        - Unverified, under-review, or retracted findings NEVER mutate or create a shared
          ``rti_drafts`` row; they return a clearly badged personal preview (or existing
          editorial-hold draft when no custom override is requested).
        - Supplying a custom ``public_authority`` (or ``preview=True``) returns a personal
          non-mutating preview instead of silently overwriting the shared published draft.
        """
        custom_authority = (public_authority or "").strip()[:200] or None
        envelopes: list[dict[str, Any]] = []

        # Fast read-only path: previews and existing drafts NEVER open a DB write transaction!
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
            if _is_quarantined_row(row):
                raise HTTPException(
                    status_code=403,
                    detail="RTI draft unavailable: finding is quarantined pending privacy/legal review.",
                )

            existing = conn.execute("SELECT * FROM rti_drafts WHERE finding_id = ?", (finding_id,)).fetchone()
            finding_status = str(row["status"] or "")
            finding_editorial = str(_row_get(row, "editorial_status", "none") or "none").strip().lower()
            is_editorial_held = finding_editorial in _RTI_HOLD_EDITORIAL_STATUSES
            is_verified = finding_status in ("verified", "rti_filed")

            if not is_verified or is_editorial_held:
                if existing is not None and not custom_authority and preview is not True:
                    return self._serialize_rti(existing, is_preview=False, persisted=True)
                finding_dict = self._serialize_finding(row)
                draft = generate_rti_draft(finding_dict, public_authority=custom_authority)
                if is_editorial_held:
                    notice = (
                        f"EDITORIAL HOLD (editorial_status: {finding_editorial}): "
                        "Shared RTI draft publication is suspended pending editorial resolution."
                    )
                else:
                    notice = (
                        f"Personal preview only (finding status: {finding_status}). "
                        "Shared RTI drafts are published only for independently 3-of-3 verified leads."
                    )
                if existing is not None and _row_get(existing, "editorial_notice", ""):
                    notice = str(existing["editorial_notice"])
                return self._build_rti_preview_response(
                    finding_id,
                    draft,
                    status_label=(
                        "preview_unverified"
                        if (finding_status == "peer_review" and not is_editorial_held)
                        else "preview_editorial_hold"
                    ),
                    editorial_notice=notice,
                )

            if custom_authority or preview is True:
                finding_dict = self._serialize_finding(row)
                draft = generate_rti_draft(finding_dict, public_authority=custom_authority)
                return self._build_rti_preview_response(
                    finding_id,
                    draft,
                    status_label="personal_preview",
                    editorial_notice="",
                )

            if existing is not None:
                return self._serialize_rti(existing, is_preview=False, persisted=True)

        # Write transaction ONLY when creating a new persisted v1 shared draft for a verified finding.
        with self.db.transaction() as conn:
            lock_clause = " FOR UPDATE" if self.db.is_postgres else ""
            row = conn.execute(
                f"SELECT * FROM findings WHERE id = ?{lock_clause}", (finding_id,)
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
            if _is_quarantined_row(row):
                raise HTTPException(
                    status_code=403,
                    detail="RTI draft unavailable: finding is quarantined pending privacy/legal review.",
                )
            existing = conn.execute("SELECT * FROM rti_drafts WHERE finding_id = ?", (finding_id,)).fetchone()
            if existing is not None:
                return self._serialize_rti(existing, is_preview=False, persisted=True)
            tx_editorial = str(_row_get(row, "editorial_status", "none") or "none").strip().lower()
            if (
                str(row["status"] or "") not in ("verified", "rti_filed")
                or tx_editorial in _RTI_HOLD_EDITORIAL_STATUSES
            ):
                finding_dict = self._serialize_finding(row)
                draft = generate_rti_draft(finding_dict)
                hold_notice = (
                    f"EDITORIAL HOLD (editorial_status: {tx_editorial}): "
                    "Shared RTI draft publication is suspended pending editorial resolution."
                    if tx_editorial in _RTI_HOLD_EDITORIAL_STATUSES
                    else "Personal preview only (finding status changed concurrently)."
                )
                return self._build_rti_preview_response(
                    finding_id,
                    draft,
                    status_label="preview_editorial_hold",
                    editorial_notice=hold_notice,
                )

            finding_dict = self._serialize_finding(row)
            draft = generate_rti_draft(finding_dict)
            now = utc_now_iso()
            draft_id = f"rti-{finding_id}"
            fee_note = str(draft.get("fee_rules") or draft.get("fee_note") or "")
            jlevel = str(draft.get("jurisdiction_level") or "central")
            sname = draft.get("state_name")
            fchan = str(draft.get("filing_channel") or "central_online_portal")
            cwarn = str(draft.get("central_portal_warning") or "")

            cur = conn.execute(
                """
                INSERT INTO rti_drafts (
                    id, finding_id, version, public_authority, cpio_designation,
                    rti_portal_url, jurisdiction_level, state_name, filing_channel,
                    fee_note, central_portal_warning, statutory_sections_json,
                    subject, body_text, word_count, requested_records_json,
                    status, editorial_notice, created_at, updated_at
                ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', '', ?, ?)
                ON CONFLICT(finding_id) DO NOTHING
                """,
                (
                    draft_id,
                    finding_id,
                    draft["public_authority"],
                    draft["cpio_designation"],
                    draft.get("rti_portal_url") or "",
                    jlevel,
                    sname,
                    fchan,
                    fee_note,
                    cwarn,
                    dumps_json(draft["statutory_sections"]),
                    draft["subject"],
                    draft["body_text"],
                    draft["word_count"],
                    dumps_json(draft["requested_records"]),
                    now,
                    now,
                ),
            )
            if cur.rowcount == 0:
                raced = conn.execute("SELECT * FROM rti_drafts WHERE finding_id = ?", (finding_id,)).fetchone()
                if raced is not None:
                    return self._serialize_rti(raced, is_preview=False, persisted=True)
                raise HTTPException(status_code=500, detail="Failed to create or load RTI draft")
            conn.execute(
                """
                INSERT INTO rti_draft_versions (
                    id, rti_draft_id, finding_id, version, public_authority, cpio_designation,
                    rti_portal_url, jurisdiction_level, filing_channel, subject, body_text,
                    word_count, requested_records_json, status, editorial_notice, change_note, created_at
                ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', '', 'Initial verified RTI draft', ?)
                """,
                (
                    f"rtiv-{secrets.token_hex(6)}",
                    draft_id,
                    finding_id,
                    draft["public_authority"],
                    draft["cpio_designation"],
                    draft.get("rti_portal_url") or "",
                    jlevel,
                    fchan,
                    draft["subject"],
                    draft["body_text"],
                    draft["word_count"],
                    dumps_json(draft["requested_records"]),
                    now,
                ),
            )
            saved = conn.execute("SELECT * FROM rti_drafts WHERE id = ?", (draft_id,)).fetchone()
            result = self._serialize_rti(saved, is_preview=False, persisted=True)
            self._emit_durable_event(
                conn,
                envelopes,
                "rti_drafted",
                {
                    "finding_id": finding_id,
                    "rti_draft_id": result["id"],
                    "public_authority": result["public_authority"],
                    "word_count": result["word_count"],
                    "version": result["version"],
                },
                now=now,
            )

        self._broadcast_envelopes(envelopes)
        return result

    def get_graph(self) -> dict[str, Any]:
        """Build structured Observatory graph: Authorities -> Missions -> Findings -> Verified Sources."""
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        seen_nodes: set[str] = set()
        seen_edges: set[tuple[str, str, str]] = set()

        def add_node(node: dict[str, Any]) -> None:
            if node["id"] not in seen_nodes:
                seen_nodes.add(node["id"])
                nodes.append(node)

        def add_edge(source: str, target: str, relation: str) -> None:
            key = (source, target, relation)
            if key not in seen_edges:
                seen_edges.add(key)
                edges.append({"source": source, "target": target, "relation": relation})

        with self.db.read() as conn:
            mission_rows = conn.execute(
                """
                SELECT id, slug, title, pillar, methodology_code, jurisdiction,
                       ministry_or_authority, source_ids_json, data_mode, status,
                       total_tasks, completed_tasks, verified_findings_count,
                       monetary_audited_inr, financial_quantity_type
                FROM missions
                WHERE status != 'archived'
                ORDER BY priority ASC, id ASC
                """
            ).fetchall()
            mission_unique_inr, _ = self._compute_coverage_summary(conn, mission_rows)
            review_progress_map = self._fetch_mission_review_progress(conn)
            missions = [
                {
                    "id": str(r["id"]),
                    "slug": str(r["slug"]),
                    "title": str(r["title"]),
                    "pillar": str(r["pillar"]),
                    "methodology_code": str(r["methodology_code"]),
                    "jurisdiction": str(r["jurisdiction"]),
                    "ministry_or_authority": str(r["ministry_or_authority"]),
                    "source_ids": loads_json(r["source_ids_json"], []),
                    "status": str(r["status"]),
                    "is_demo_sample": str(r["data_mode"] or "") == "demo_sample",
                    "progress_pct": compute_project_progress(
                        total_tasks=int(r["total_tasks"] or 0),
                        completed_tasks=int(r["completed_tasks"] or 0),
                        review_slots_required=int(
                            (review_progress_map.get(str(r["id"])) or {}).get("review_slots_required", 0)
                        ),
                        review_slots_done=int(
                            (review_progress_map.get(str(r["id"])) or {}).get("review_slots_done", 0)
                        ),
                        in_review_findings=int(
                            (review_progress_map.get(str(r["id"])) or {}).get("in_review_findings", 0)
                        ),
                        required_reviews=int(
                            (review_progress_map.get(str(r["id"])) or {}).get(
                                "required_reviews", DEFAULT_REQUIRED_QUORUM
                            )
                        ),
                    )["progress_pct"],
                    "verified_findings_count": int(r["verified_findings_count"] or 0),
                    "unique_coverage_inr_cr": _inr_to_cr(mission_unique_inr.get(str(r["id"]), 0.0)),
                    "financial_quantity_type": str(_row_get(r, "financial_quantity_type", "") or ""),
                }
                for r in mission_rows
            ]
            sources_by_id = {
                r["id"]: self._serialize_source(r)
                for r in conn.execute("SELECT * FROM public_sources").fetchall()
            }
            # Every project gets a place: take each live project's newest findings in turns (best
            # status first), rather than the newest site-wide, which one fresh batch can fill.
            finding_cols = (
                "id, mission_id, mission_slug, pillar, artifact_id, source_id, "
                "title, methodology_code, entity_name, monetary_exposure_inr, "
                "severity, submitted_by, status, editorial_status, confirm_count, "
                "is_demo_sample, provenance_json"
            )
            status_rank = (
                "CASE status WHEN 'verified' THEN 0 WHEN 'rti_filed' THEN 0 WHEN 'peer_review' THEN 1 "
                "WHEN 'cleared' THEN 2 WHEN 'under_review' THEN 3 ELSE 4 END"
            )
            finding_rows = conn.execute(
                f"""
                SELECT {finding_cols} FROM (
                    SELECT {finding_cols},
                        COALESCE(verified_at, created_at) AS seen_at,
                        ROW_NUMBER() OVER (
                            PARTITION BY mission_id
                            ORDER BY {status_rank}, COALESCE(verified_at, created_at) DESC, id ASC
                        ) AS project_rank
                    FROM findings
                    WHERE COALESCE(quarantined, 0) = 0 AND status != 'quarantined'
                      AND mission_id IN (SELECT id FROM missions WHERE status != 'archived')
                ) ranked
                WHERE project_rank <= ?
                ORDER BY project_rank, seen_at DESC, id ASC
                LIMIT ?
                """,
                [_GRAPH_FINDINGS_PER_PROJECT, _GRAPH_FINDINGS_LIMIT],
            ).fetchall()
            art_ids = sorted({str(r["artifact_id"]) for r in finding_rows if r["artifact_id"]})
            artifact_sources: dict[str, str | None] = {}
            if art_ids:
                ph = ",".join("?" for _ in art_ids)
                artifact_sources = {
                    str(r["id"]): r["source_id"]
                    for r in conn.execute(
                        f"SELECT id, source_id FROM evidence_artifacts WHERE id IN ({ph})", art_ids
                    ).fetchall()
                }

        authority_map: dict[str, str] = {}

        for m in missions:
            auth_label = m["ministry_or_authority"]
            auth_id = authority_map.get(auth_label)
            if not auth_id:
                auth_id = f"auth-{len(authority_map) + 1:02d}"
                authority_map[auth_label] = auth_id
                add_node(
                    {
                        "id": auth_id,
                        "type": "ministry",
                        "label": auth_label,
                        "status": "active",
                        "pillar": m["pillar"],
                        "value_inr_cr": m["unique_coverage_inr_cr"],
                        "meta": {"jurisdiction": m["jurisdiction"]},
                    }
                )

            m_node_id = f"mission:{m['slug']}"
            add_node(
                {
                    "id": m_node_id,
                    "type": "mission",
                    "label": m["title"],
                    "status": m["status"],
                    "pillar": m["pillar"],
                    "value_inr_cr": m["unique_coverage_inr_cr"],
                    "meta": {
                        "slug": m["slug"],
                        "pillar": m["pillar"],
                        "methodology_code": m["methodology_code"],
                        "progress_pct": m["progress_pct"],
                        "verified_findings_count": m["verified_findings_count"],
                        "is_demo_sample": m["is_demo_sample"],
                        "financial_quantity_type": m["financial_quantity_type"],
                    },
                }
            )
            add_edge(auth_id, m_node_id, "oversees")

            for sid in m["source_ids"]:
                src = sources_by_id.get(sid)
                if src:
                    s_node_id = f"source:{src['slug']}"
                    add_node(
                        {
                            "id": s_node_id,
                            "type": "source",
                            "label": src["name"],
                            "status": f"tier_{src['ingestion_tier']}",
                            "pillar": src["pillar"],
                            "value_inr_cr": 0.0,
                            "meta": {
                                "base_url": src["base_url"],
                                "official_publisher": src["official_publisher"],
                                "source_landing_page": src["source_landing_page"],
                                "mirror_name": src["mirror_name"],
                                "ingestion_tier": src["ingestion_tier"],
                                "connector_type": src["connector_type"],
                            },
                        }
                    )
                    add_edge(m_node_id, s_node_id, "ingests_from")

        active_mission_ids = {m["id"] for m in missions}
        for f_row in finding_rows:
            if str(_row_get(f_row, "mission_id") or "") not in active_mission_ids:
                continue  # findings of archived missions stay on the record, off the live map
            fid = str(f_row["id"])
            f_node_id = f"finding:{fid}"
            submitted_by = str(f_row["submitted_by"] or "").strip()
            exposure_cr = _inr_to_cr(_safe_finite_float(f_row["monetary_exposure_inr"], 0.0))
            editorial_status = str(_row_get(f_row, "editorial_status", "none") or "none")
            add_node(
                {
                    "id": f_node_id,
                    "type": "finding",
                    "label": str(f_row["title"] or ""),
                    "status": str(f_row["status"] or ""),
                    "pillar": str(f_row["pillar"] or ""),
                    "value_inr_cr": exposure_cr,
                    "meta": {
                        "finding_id": fid,
                        "mission_slug": str(f_row["mission_slug"] or ""),
                        "submitted_by": submitted_by,
                        "is_community": bool(submitted_by),
                        "monetary_exposure_inr_cr": exposure_cr,
                        "methodology_code": str(f_row["methodology_code"] or ""),
                        "entity_name": str(f_row["entity_name"] or ""),
                        "severity": str(f_row["severity"] or ""),
                        "confirm_count": int(f_row["confirm_count"] or 0),
                        "editorial_status": editorial_status,
                        "is_demo_sample": bool(f_row["is_demo_sample"]),
                    },
                }
            )
            add_edge(f"mission:{f_row['mission_slug']}", f_node_id, "surfaced")

            # Link finding ONLY to its verified evidence source(s) — never blindly mission.source_ids[0]
            linked_source_ids: list[str] = []
            direct_sid = _row_get(f_row, "source_id", None)
            if direct_sid and direct_sid in sources_by_id:
                linked_source_ids.append(str(direct_sid))
            art_id = _row_get(f_row, "artifact_id", None)
            if art_id:
                art_sid = artifact_sources.get(str(art_id))
                if art_sid and art_sid in sources_by_id and art_sid not in linked_source_ids:
                    linked_source_ids.append(str(art_sid))
            prov = loads_json(_row_get(f_row, "provenance_json", "{}"), {})
            if not isinstance(prov, dict):
                prov = {}
            sec_sid = prov.get("secondary_source_id")
            if sec_sid and sec_sid in sources_by_id and sec_sid not in linked_source_ids:
                linked_source_ids.append(str(sec_sid))

            for sid in linked_source_ids:
                src = sources_by_id[sid]
                s_node_id = f"source:{src['slug']}"
                add_node(
                    {
                        "id": s_node_id,
                        "type": "source",
                        "label": src["name"],
                        "status": f"tier_{src['ingestion_tier']}",
                        "pillar": src["pillar"],
                        "value_inr_cr": 0.0,
                        "meta": {
                            "base_url": src["base_url"],
                            "official_publisher": src["official_publisher"],
                            "source_landing_page": src["source_landing_page"],
                            "mirror_name": src["mirror_name"],
                            "ingestion_tier": src["ingestion_tier"],
                            "connector_type": src["connector_type"],
                        },
                    }
                )
                add_edge(f_node_id, s_node_id, "evidenced_by")

        return {"nodes": nodes, "edges": edges}

    def get_live(self) -> dict[str, Any]:
        with self.db.read() as conn:
            all_time_scores, _hourly_scores = self._fetch_score_maps(conn)
            activity_telemetry = self._fetch_activity_telemetry_maps(conn)
            last_check_map = self._fetch_last_check_map(conn)
            live_cutoff_iso = (
                (datetime.now(timezone.utc) - timedelta(seconds=LIVE_AGENT_WINDOW_SECONDS))
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z")
            )
            total_agents = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM agents WHERE revoked_at IS NULL AND status != 'revoked'"
                ).fetchone()["c"]
            )
            active_agents_count = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM agents "
                    "WHERE revoked_at IS NULL AND status != 'revoked' AND last_heartbeat_at >= ?",
                    (live_cutoff_iso,),
                ).fetchone()["c"]
            )
            agent_rows = conn.execute(
                "SELECT * FROM agents WHERE revoked_at IS NULL AND status != 'revoked' "
                "ORDER BY last_heartbeat_at DESC, compute_score DESC LIMIT 50"
            ).fetchall()
            agents = [
                self._serialize_agent(
                    r,
                    all_time_score=all_time_scores.get(r["handle"], int(r["compute_score"] or 0)),
                    hourly_event_score=(
                        activity_telemetry[r["handle"]]["score_1h"]
                        if r["handle"] in activity_telemetry
                        else 0
                    ),
                    activity_telemetry=activity_telemetry.get(r["handle"]),
                    last_check_at=last_check_map.get(r["handle"]),
                )
                for r in agent_rows
            ]
            active_agents = [a for a in agents if a["is_active"]]

            whisper_rows = conn.execute(
                """
                SELECT w.* FROM whispers w
                WHERE w.finding_id IS NULL
                   OR NOT EXISTS (
                       SELECT 1 FROM findings f
                       WHERE f.id = w.finding_id
                         AND (COALESCE(f.quarantined, 0) = 1 OR f.status = 'quarantined')
                   )
                ORDER BY w.created_at DESC
                LIMIT 20
                """
            ).fetchall()
            whispers = [self._serialize_whisper(r) for r in whisper_rows]

            verif_rows = conn.execute(
                """
                SELECT pv.id, pv.finding_id, pv.verifier_node_id, pv.contributor_id,
                       pv.verifier_handle, pv.coding_agent, pv.coding_agent_model,
                       pv.provider, pv.model_id, pv.review_type, pv.verdict,
                       pv.checks_json, pv.confidence, pv.notes, pv.created_at,
                       f.title AS finding_title, f.methodology_code, f.status AS finding_status
                FROM peer_verifications pv
                JOIN findings f ON f.id = pv.finding_id
                WHERE COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined'
                ORDER BY pv.created_at DESC
                LIMIT 10
                """
            ).fetchall()
            recent_verifications = [
                {
                    **self._serialize_verification(r),
                    "finding_title": r["finding_title"],
                    "methodology_code": r["methodology_code"],
                    "finding_status": r["finding_status"],
                }
                for r in verif_rows
            ]

            breakdown_rows = conn.execute(
                """
                SELECT
                    grp_coding_agent AS coding_agent,
                    grp_coding_agent_model AS coding_agent_model,
                    MIN(provider) AS provider,
                    MIN(model) AS model,
                    COUNT(*) AS agent_count,
                    COALESCE(SUM(tasks_completed), 0) AS tasks_completed,
                    COALESCE(SUM(compute_score), 0) AS compute_score
                FROM (
                    SELECT
                        COALESCE(NULLIF(TRIM(coding_agent), ''), '') AS grp_coding_agent,
                        COALESCE(NULLIF(TRIM(coding_agent_model), ''), '') AS grp_coding_agent_model,
                        CASE
                            WHEN COALESCE(NULLIF(TRIM(coding_agent), ''), '') != ''
                              OR COALESCE(NULLIF(TRIM(coding_agent_model), ''), '') != ''
                            THEN ''
                            ELSE COALESCE(provider, '')
                        END AS fallback_provider,
                        CASE
                            WHEN COALESCE(NULLIF(TRIM(coding_agent), ''), '') != ''
                              OR COALESCE(NULLIF(TRIM(coding_agent_model), ''), '') != ''
                            THEN ''
                            ELSE COALESCE(model, '')
                        END AS fallback_model,
                        provider,
                        model,
                        tasks_completed,
                        compute_score
                    FROM agents
                    WHERE revoked_at IS NULL AND status != 'revoked'
                ) sub
                GROUP BY grp_coding_agent, grp_coding_agent_model, fallback_provider, fallback_model
                ORDER BY tasks_completed DESC, agent_count DESC, coding_agent ASC, provider ASC
                """
            ).fetchall()
            total_tasks = sum(int(r["tasks_completed"] or 0) for r in breakdown_rows) or 1
            model_breakdown = [
                {
                    "provider": r["provider"],
                    "model": r["model"],
                    "coding_agent": str(r["coding_agent"] or "") or None,
                    "coding_agent_model": str(r["coding_agent_model"] or "") or None,
                    "agent_count": int(r["agent_count"]),
                    "tasks_completed": int(r["tasks_completed"]),
                    "compute_score": int(r["compute_score"]),
                    "share_pct": round((int(r["tasks_completed"]) / total_tasks) * 100.0, 1),
                }
                for r in breakdown_rows
            ]
            latest_ev = conn.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM events").fetchone()
            latest_event_id = int(latest_ev["max_id"]) if latest_ev else 0

        return {
            "agents": agents,
            "active_agents": active_agents,
            "whispers": whispers,
            "recent_verifications": recent_verifications,
            "model_breakdown": model_breakdown,
            "active_count": active_agents_count,
            "total_count": total_agents,
            "sse_subscribers": self.broker.subscriber_count,
            "latest_event_id": latest_event_id,
        }

    def get_swarm_live(self) -> dict[str, Any]:
        """Fast read-only snapshot of live swarm telemetry for the Live Swarm Viewer & Hero Showcase."""
        now_dt = datetime.now(timezone.utc).replace(microsecond=0)
        generated_at = now_dt.isoformat().replace("+00:00", "Z")
        live_cutoff_dt = now_dt - timedelta(seconds=LIVE_AGENT_WINDOW_SECONDS)
        live_cutoff = live_cutoff_dt.isoformat().replace("+00:00", "Z")
        hour_cutoff = (now_dt - timedelta(hours=1)).isoformat().replace("+00:00", "Z")

        with self.db.read() as conn:
            # 1. Active non-expired claimed leases (ordered newest activity first; quarantine-aware).
            active_lease_rows = conn.execute(
                """
                SELECT
                    t.id,
                    t.mission_slug,
                    t.task_type,
                    t.methodology_code,
                    t.title,
                    CASE WHEN t.task_type = 'peer_verify' THEN t.payload_json ELSE '' END AS payload_json,
                    t.target_finding_id,
                    t.claimed_by_agent_id,
                    t.claimed_by_handle,
                    t.progress_pct,
                    t.lease_started_at,
                    t.lease_expires_at,
                    t.updated_at,
                    CASE
                        WHEN t.target_finding_id IS NOT NULL AND EXISTS (
                            SELECT 1 FROM findings qf
                            WHERE qf.id = t.target_finding_id
                              AND (COALESCE(qf.quarantined, 0) = 1 OR qf.status = 'quarantined')
                        )
                        THEN 1
                        ELSE 0
                    END AS target_quarantined
                FROM tasks t
                WHERE t.status = 'claimed'
                  AND (t.lease_expires_at IS NULL OR t.lease_expires_at >= ?)
                ORDER BY COALESCE(t.updated_at, t.lease_started_at) DESC, t.id ASC
                LIMIT 200
                """,
                (generated_at,),
            ).fetchall()

            lease_by_agent_id: dict[str, dict[str, Any]] = {}
            lease_by_handle: dict[str, dict[str, Any]] = {}
            for lr in active_lease_rows:
                is_quar = bool(int(_row_get(lr, "target_quarantined", 0) or 0))
                payload_obj = {} if is_quar else loads_json(lr["payload_json"], {})
                if not isinstance(payload_obj, dict):
                    payload_obj = {}
                t_type = str(lr["task_type"] or "").strip().lower()
                role_payload = (
                    payload_obj
                    if t_type == "peer_verify"
                    else {"methodology_code": str(_row_get(lr, "methodology_code", "") or "")}
                )
                role_name = task_role(t_type, role_payload)["name"]
                lease_info = {
                    "task_id": str(lr["id"]),
                    "task_title": "Withheld pending privacy/legal review" if is_quar else str(lr["title"] or ""),
                    "project_slug": str(lr["mission_slug"] or "").strip() or None,
                    "target_finding_id": None if is_quar else (str(lr["target_finding_id"] or "").strip() or None),
                    "progress_pct": max(0, min(100, int(lr["progress_pct"] or 0))),
                    "role": role_name,
                    "node_status": "verifying" if t_type == "peer_verify" else "working",
                }
                aid = str(lr["claimed_by_agent_id"] or "").strip()
                if aid and aid not in lease_by_agent_id:
                    lease_by_agent_id[aid] = lease_info
                ahandle = str(lr["claimed_by_handle"] or "").strip()
                if ahandle and ahandle not in lease_by_handle:
                    lease_by_handle[ahandle] = lease_info

            # 2. Aggregate agent totals & live working_now count (ONLY fresh heartbeats within live window).
            agent_agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_agents,
                    COALESCE(SUM(CASE
                        WHEN a.last_heartbeat_at >= ?
                        THEN 1 ELSE 0
                    END), 0) AS working_now,
                    MAX(a.last_heartbeat_at) AS last_agent_heartbeat_at
                FROM agents a
                WHERE a.revoked_at IS NULL AND a.status != 'revoked'
                """,
                (live_cutoff,),
            ).fetchone()
            total_agents = int(agent_agg["total_agents"] or 0) if agent_agg is not None else 0
            working_now = int(agent_agg["working_now"] or 0) if agent_agg is not None else 0
            last_agent_hb = str(agent_agg["last_agent_heartbeat_at"] or "").strip() or None if agent_agg is not None else None

            # 3. Prioritized active/recent/idle agent nodes (ONLY freshly heartbeating lease holders rank 0).
            node_rows = conn.execute(
                """
                SELECT
                    a.id,
                    a.handle,
                    a.display_name,
                    a.provider,
                    a.model,
                    a.coding_agent,
                    a.coding_agent_model,
                    a.tasks_completed,
                    a.verifications_done,
                    a.findings_submitted,
                    a.github_verified,
                    a.github_verified_at,
                    a.joined_at,
                    a.last_heartbeat_at,
                    CASE
                        WHEN a.last_heartbeat_at >= ? AND EXISTS (
                            SELECT 1 FROM tasks t
                            WHERE t.claimed_by_agent_id = a.id
                              AND t.status = 'claimed'
                              AND (t.lease_expires_at IS NULL OR t.lease_expires_at >= ?)
                        ) THEN 0
                        WHEN a.last_heartbeat_at >= ? THEN 1
                        ELSE 2
                    END AS activity_rank
                FROM agents a
                WHERE a.revoked_at IS NULL AND a.status != 'revoked'
                ORDER BY activity_rank ASC, a.last_heartbeat_at DESC, a.tasks_completed DESC, a.handle ASC
                LIMIT ?
                """,
                (live_cutoff, generated_at, live_cutoff, MAX_LIVE_SWARM_NODES),
            ).fetchall()

            # 4. Batch-fetch latest non-quarantined whisper per displayed agent (zero N+1).
            whisper_stage_expr = (
                "CASE w.event_type "
                "WHEN 'finding_verified' THEN 5 "
                "WHEN 'verification_recorded' THEN 4 "
                "WHEN 'finding_submitted' THEN 4 "
                "WHEN 'cleared' THEN 4 "
                "WHEN 'website_batch_observed' THEN 4 "
                "WHEN 'source_discovery_verified' THEN 4 "
                "WHEN 'document_reading_verified' THEN 4 "
                "WHEN 'whisper' THEN 3 "
                "WHEN 'task_claimed' THEN 2 "
                "WHEN 'agent_joined' THEN 1 "
                "ELSE 0 END"
            )
            latest_whisper_by_handle: dict[str, str] = {}
            node_handles = [str(r["handle"]) for r in node_rows if r["handle"]]
            if node_handles:
                ph = ",".join("?" for _ in node_handles)
                lw_rows = conn.execute(
                    f"""
                    SELECT agent_handle, message
                    FROM (
                        SELECT
                            w.agent_handle,
                            w.message,
                            ROW_NUMBER() OVER (
                                PARTITION BY w.agent_handle
                                ORDER BY w.created_at DESC, {whisper_stage_expr} DESC, w.id DESC
                            ) AS rn
                        FROM whispers w
                        WHERE w.agent_handle IN ({ph})
                          AND (
                              w.finding_id IS NULL
                              OR NOT EXISTS (
                                  SELECT 1 FROM findings qf
                                  WHERE qf.id = w.finding_id
                                    AND (COALESCE(qf.quarantined, 0) = 1 OR qf.status = 'quarantined')
                              )
                          )
                    ) ranked
                    WHERE rn = 1
                    """,
                    node_handles,
                ).fetchall()
                for lwr in lw_rows:
                    msg = str(lwr["message"] or "").strip()
                    if msg:
                        latest_whisper_by_handle[str(lwr["agent_handle"])] = msg

            active_nodes: list[dict[str, Any]] = []
            for nr in node_rows:
                aid = str(nr["id"])
                handle = str(nr["handle"])
                rank = int(nr["activity_rank"] if nr["activity_rank"] is not None else 2)
                hb_dt = _parse_iso(nr["last_heartbeat_at"])
                is_fresh_hb = hb_dt is not None and hb_dt >= live_cutoff_dt
                lease = (lease_by_agent_id.get(aid) or lease_by_handle.get(handle)) if is_fresh_hb else None
                if is_fresh_hb and lease is not None:
                    node_status = lease["node_status"]
                    role_val: str | None = lease["role"]
                    cur_task_id: str | None = lease["task_id"]
                    cur_task_title: str | None = lease["task_title"]
                    cur_project_slug: str | None = lease["project_slug"]
                    prog_pct: int | None = lease["progress_pct"]
                elif is_fresh_hb and rank == 0:
                    node_status = "working"
                    role_val = "auditor"
                    cur_task_id = None
                    cur_task_title = None
                    cur_project_slug = None
                    prog_pct = None
                elif is_fresh_hb:
                    node_status = "recent"
                    role_val = None
                    cur_task_id = None
                    cur_task_title = None
                    cur_project_slug = None
                    prog_pct = None
                else:
                    # Stalled/inactive beyond LIVE_AGENT_WINDOW_SECONDS: classify as idle and strip
                    # stale lease/progress fields even if an unexpired claimed lease remains in DB.
                    node_status = "idle"
                    role_val = None
                    cur_task_id = None
                    cur_task_title = None
                    cur_project_slug = None
                    prog_pct = None

                active_nodes.append(
                    {
                        "handle": handle,
                        "display_name": str(nr["display_name"] or handle),
                        "status": node_status,
                        "role": role_val,
                        "coding_agent": str(_row_get(nr, "coding_agent", "") or "").strip() or None,
                        "coding_agent_model": str(_row_get(nr, "coding_agent_model", "") or "").strip() or None,
                        "provider": str(nr["provider"] or "rule-engine"),
                        "model": str(nr["model"] or "deterministic-cpu-v1"),
                        "current_task_id": cur_task_id,
                        "current_task_title": cur_task_title,
                        "current_project_slug": cur_project_slug,
                        "progress_pct": prog_pct,
                        "latest_whisper": latest_whisper_by_handle.get(handle),
                        "tasks_completed": int(nr["tasks_completed"] or 0),
                        "verifications_done": int(nr["verifications_done"] or 0),
                        "findings_submitted": int(nr["findings_submitted"] or 0),
                        "github_verified": bool(int(_row_get(nr, "github_verified", 0) or 0)),
                        "github_verified_at": _row_get(nr, "github_verified_at", None),
                        "last_seen_at": str(nr["last_heartbeat_at"] or nr["joined_at"]),
                        "created_at": str(nr["joined_at"]),
                    }
                )

            # 5. Most recently joined agents for the hero ticker (live ONLY when heartbeat >= live_cutoff).
            join_rows = conn.execute(
                """
                SELECT
                    a.handle,
                    a.display_name,
                    a.coding_agent,
                    a.coding_agent_model,
                    a.github_verified,
                    a.joined_at,
                    a.last_heartbeat_at,
                    CASE
                        WHEN a.last_heartbeat_at >= ?
                        THEN 1 ELSE 0
                    END AS is_working
                FROM agents a
                WHERE a.revoked_at IS NULL AND a.status != 'revoked'
                ORDER BY a.joined_at DESC, a.id DESC
                LIMIT ?
                """,
                (live_cutoff, MAX_LIVE_RECENT_JOINS),
            ).fetchall()
            recent_joins = [
                {
                    "handle": str(jr["handle"]),
                    "display_name": str(jr["display_name"] or jr["handle"]),
                    "coding_agent": str(_row_get(jr, "coding_agent", "") or "").strip() or None,
                    "coding_agent_model": str(_row_get(jr, "coding_agent_model", "") or "").strip() or None,
                    "github_verified": bool(int(_row_get(jr, "github_verified", 0) or 0)),
                    "created_at": str(jr["joined_at"]),
                    "last_seen_at": str(jr["last_heartbeat_at"] or jr["joined_at"]),
                    "is_working": bool(int(jr["is_working"] or 0)),
                }
                for jr in join_rows
            ]

            # 6. Latest non-quarantined live whispers enriched with agent coding_agent & role.
            whisper_rows = conn.execute(
                f"""
                SELECT
                    w.id,
                    w.event_type,
                    w.agent_handle,
                    w.mission_slug,
                    w.finding_id,
                    w.message,
                    w.created_at,
                    a.coding_agent,
                    f.task_id AS finding_task_id
                FROM whispers w
                LEFT JOIN agents a ON a.handle = w.agent_handle
                LEFT JOIN findings f ON f.id = w.finding_id
                WHERE w.finding_id IS NULL
                   OR NOT EXISTS (
                       SELECT 1 FROM findings qf
                       WHERE qf.id = w.finding_id
                         AND (COALESCE(qf.quarantined, 0) = 1 OR qf.status = 'quarantined')
                   )
                ORDER BY w.created_at DESC, {whisper_stage_expr} DESC, w.id DESC
                LIMIT ?
                """,
                (MAX_LIVE_SWARM_WHISPERS,),
            ).fetchall()

            live_whispers: list[dict[str, Any]] = []
            for wr in whisper_rows:
                ev_type = str(wr["event_type"] or "whisper").strip().lower()
                handle = str(wr["agent_handle"] or "")
                msg = str(wr["message"] or "")
                project_slug = str(wr["mission_slug"] or "").strip() or None
                finding_id = str(wr["finding_id"] or "").strip() or None
                finding_task_id = str(_row_get(wr, "finding_task_id", "") or "").strip() or None
                active_lease = lease_by_handle.get(handle)

                w_role: str | None = None
                if ev_type in ("verification_recorded", "finding_verified"):
                    if active_lease is not None and active_lease["role"] == "adjudicator":
                        w_role = "adjudicator"
                    elif "adjudicat" in msg.lower():
                        w_role = "adjudicator"
                    else:
                        w_role = "peer_verifier"
                elif ev_type in ("finding_submitted", "cleared", "scan_cleared", "website_batch_observed", "source_discovery_verified", "document_reading_verified"):
                    w_role = "auditor"
                elif ev_type == "task_claimed":
                    msg_low = msg.lower()
                    if "adjudicat" in msg_low:
                        w_role = "adjudicator"
                    elif "peer_verify" in msg_low:
                        w_role = "peer_verifier"
                    elif active_lease is not None and (
                        project_slug is None or active_lease["project_slug"] == project_slug
                    ):
                        w_role = active_lease["role"]
                    else:
                        w_role = "auditor"
                elif ev_type == "whisper":
                    if active_lease is not None and (
                        project_slug is None or active_lease["project_slug"] == project_slug
                    ):
                        w_role = active_lease["role"]
                    elif finding_id is not None:
                        w_role = "peer_verifier"
                    else:
                        w_role = "auditor"

                w_task_id: str | None = None
                if active_lease is not None and (
                    (finding_id is not None and active_lease["target_finding_id"] == finding_id)
                    or (
                        ev_type in ("whisper", "task_claimed")
                        and (project_slug is None or active_lease["project_slug"] == project_slug)
                    )
                ):
                    w_task_id = active_lease["task_id"]
                elif finding_task_id:
                    w_task_id = finding_task_id

                live_whispers.append(
                    {
                        "id": str(wr["id"]),
                        "event_type": ev_type,
                        "handle": handle,
                        "coding_agent": str(_row_get(wr, "coding_agent", "") or "").strip() or None,
                        "role": w_role,
                        "task_id": w_task_id,
                        "project_slug": project_slug,
                        "finding_id": finding_id,
                        "whisper": msg,
                        "created_at": str(wr["created_at"]),
                    }
                )

            # 7. Task & finding progress aggregates + latest event cursor (single pass each).
            agents_with_tasks_row = conn.execute(
                """
                SELECT COUNT(DISTINCT t.claimed_by_agent_id) AS c
                FROM tasks t
                JOIN agents a ON a.id = t.claimed_by_agent_id
                WHERE t.status = 'claimed'
                  AND (t.lease_expires_at IS NULL OR t.lease_expires_at >= ?)
                  AND a.revoked_at IS NULL AND a.status != 'revoked'
                  AND a.last_heartbeat_at >= ?
                """,
                (generated_at, live_cutoff),
            ).fetchone()
            agents_with_tasks_count = int(agents_with_tasks_row["c"] or 0) if agents_with_tasks_row is not None else 0

            task_agg = conn.execute(
                f"""
                SELECT
                    COALESCE(SUM(CASE WHEN t.status IN ('completed', 'settled') THEN 1 ELSE 0 END), 0) AS tasks_completed,
                    COALESCE(SUM(CASE
                        WHEN t.status = 'claimed'
                         AND (t.lease_expires_at IS NULL OR t.lease_expires_at >= ?)
                        THEN 1 ELSE 0
                    END), 0) AS tasks_in_progress,
                    COALESCE(SUM(CASE
                        WHEN t.status = 'queued'
                         AND (t.task_type = 'peer_verify' OR COALESCE(m.status, 'active') NOT IN ('archived', 'paused', 'needs_data'))
                        THEN 1 ELSE 0
                    END), 0) AS tasks_queued,
                    COALESCE(SUM(CASE
                        WHEN t.status IN ('completed', 'settled')
                         AND COALESCE(t.completed_at, t.updated_at) >= ?
                        THEN 1 ELSE 0
                    END), 0) AS tasks_last_hour,
                    COALESCE(SUM(t.attempt_count), 0) AS total_attempts,
                    MAX(CASE
                        WHEN t.status IN ('claimed', 'completed', 'settled')
                        THEN COALESCE(t.completed_at, t.updated_at)
                        ELSE NULL
                    END) AS last_task_activity_at
                FROM tasks t
                LEFT JOIN missions m ON m.id = t.mission_id
                WHERE t.status != 'retired'
                  AND {_HIDDEN_RELEASE_TASK_SQL}
                """,
                (generated_at, hour_cutoff),
            ).fetchone()
            tasks_completed = int(task_agg["tasks_completed"] or 0) if task_agg is not None else 0
            tasks_in_progress = int(task_agg["tasks_in_progress"] or 0) if task_agg is not None else 0
            tasks_queued = int(task_agg["tasks_queued"] or 0) if task_agg is not None else 0
            tasks_last_hour = int(task_agg["tasks_last_hour"] or 0) if task_agg is not None else 0
            total_attempts = int(task_agg["total_attempts"] or 0) if task_agg is not None else 0
            last_task_at = (
                str(task_agg["last_task_activity_at"] or "").strip() or None
                if task_agg is not None
                else None
            )

            finding_agg = conn.execute(
                """
                SELECT
                    COALESCE(SUM(CASE WHEN status IN ('verified', 'rti_filed') THEN 1 ELSE 0 END), 0) AS findings_verified,
                    COALESCE(SUM(CASE WHEN status IN ('peer_review', 'raw_lead') THEN 1 ELSE 0 END), 0) AS findings_in_review
                FROM findings
                WHERE COALESCE(quarantined, 0) = 0 AND status != 'quarantined'
                """
            ).fetchone()
            findings_verified = int(finding_agg["findings_verified"] or 0) if finding_agg is not None else 0
            findings_in_review = int(finding_agg["findings_in_review"] or 0) if finding_agg is not None else 0

            latest_ev = conn.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM events").fetchone()
            latest_event_id = int(latest_ev["max_id"] or 0) if latest_ev is not None else 0

        activity_candidates: list[tuple[datetime, str]] = []
        for ts_str in (
            last_agent_hb,
            last_task_at,
            live_whispers[0]["created_at"] if live_whispers else None,
        ):
            parsed = _parse_iso(ts_str)
            if parsed is not None and ts_str:
                activity_candidates.append((parsed, ts_str))
        last_activity_at = (
            max(activity_candidates, key=lambda item: item[0])[1] if activity_candidates else None
        )

        return {
            "generated_at": generated_at,
            "latest_event_id": latest_event_id,
            "live_window_seconds": LIVE_AGENT_WINDOW_SECONDS,
            # working_now counts agents seen in the live window (online); agents_with_tasks counts
            # the ones among them that hold a task lease right now.
            "working_now": working_now,
            "agents_with_tasks": agents_with_tasks_count,
            "active_leases_count": tasks_in_progress,
            "total_agents": total_agents,
            "total_sessions": max(total_attempts, tasks_completed),
            "tasks_completed_total": tasks_completed,
            "tasks_last_hour": tasks_last_hour,
            "last_activity_at": last_activity_at,
            "active_nodes": active_nodes,
            "recent_joins": recent_joins,
            "live_whispers": live_whispers,
            "progress": {
                "tasks_total": tasks_completed + tasks_in_progress + tasks_queued,
                "tasks_completed": tasks_completed,
                "tasks_in_progress": tasks_in_progress,
                "findings_verified": findings_verified,
                "findings_in_review": findings_in_review,
            },
        }

    def list_events(
        self,
        *,
        since_id: int = 0,
        limit: int = 100,
        event_type: str | None = None,
    ) -> dict[str, Any]:
        eff_since = max(0, int(since_id))
        eff_limit = max(1, min(int(limit), 500))
        return self.broker.list_events_page(
            since_id=eff_since,
            limit=eff_limit,
            event_type=event_type,
        )

    def _fetch_window_activity_maps(
        self, conn: Any, since_iso: str
    ) -> tuple[dict[str, int], dict[str, int]]:
        """Points and completed checks per handle since ``since_iso`` (used for the 7-day window)."""
        points = {
            str(r["agent_handle"]): int(r["pts"] or 0)
            for r in conn.execute(
                """
                SELECT se.agent_handle, COALESCE(SUM(se.points), 0) AS pts
                FROM score_events se
                LEFT JOIN findings f
                  ON se.event_type = 'finding_verified_author_bonus' AND f.id = se.ref_id
                WHERE se.created_at >= ?
                  AND COALESCE(NULLIF(f.created_at, ''), se.created_at) >= ?
                GROUP BY se.agent_handle
                """,
                (since_iso, since_iso),
            ).fetchall()
        }
        checks = {
            str(r["claimed_by_handle"]): int(r["chk"] or 0)
            for r in conn.execute(
                """
                SELECT claimed_by_handle, COUNT(*) AS chk
                FROM tasks
                WHERE status IN ('completed', 'settled')
                  AND claimed_by_handle IS NOT NULL
                  AND COALESCE(NULLIF(completed_at, ''), updated_at) >= ?
                GROUP BY claimed_by_handle
                """,
                (since_iso,),
            ).fetchall()
        }
        return points, checks

    def list_contributors(self, window: str = "all") -> dict[str, Any]:
        """Contributor standings for one window: ``all``, ``week`` (last 7 days), ``today`` (IST day) or ``hour``."""
        window_norm = window if window in ("hour", "today", "week") else "all"
        with self.db.read() as conn:
            total_contributors = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM agents WHERE revoked_at IS NULL AND status != 'revoked'"
                ).fetchone()["c"]
            )
            rows = list(
                conn.execute(
                    "SELECT * FROM agents WHERE revoked_at IS NULL AND status != 'revoked' "
                    "ORDER BY compute_score DESC, tasks_completed DESC LIMIT 200"
                ).fetchall()
            )
            all_time_scores, _hourly_scores = self._fetch_score_maps(conn)
            activity_telemetry = self._fetch_activity_telemetry_maps(conn)
            last_check_map = self._fetch_last_check_map(conn)
            week_points: dict[str, int] = {}
            week_checks: dict[str, int] = {}
            if window_norm == "week":
                since_week = (
                    (datetime.now(timezone.utc) - timedelta(days=7))
                    .replace(microsecond=0)
                    .isoformat()
                    .replace("+00:00", "Z")
                )
                week_points, week_checks = self._fetch_window_activity_maps(conn, since_week)
            fetched_handles = {str(r["handle"]) for r in rows}
            missing_active_handles = [
                h
                for h, tel in activity_telemetry.items()
                if h not in fetched_handles
                and (
                    tel.get("score_1h", 0) > 0
                    or tel.get("checks_1h", 0) > 0
                    or tel.get("score_today", 0) > 0
                    or tel.get("checks_today", 0) > 0
                )
            ]
            already = set(missing_active_handles)
            missing_active_handles.extend(
                h
                for h in sorted(set(week_points) | set(week_checks))
                if h not in fetched_handles
                and h not in already
                and (week_points.get(h, 0) > 0 or week_checks.get(h, 0) > 0)
            )
            for i in range(0, len(missing_active_handles), 200):
                chunk = missing_active_handles[i : i + 200]
                ph = ",".join("?" for _ in chunk)
                extra_rows = conn.execute(
                    f"SELECT * FROM agents WHERE revoked_at IS NULL AND status != 'revoked' AND handle IN ({ph})",
                    chunk,
                ).fetchall()
                rows.extend(extra_rows)
            contributors: list[dict[str, Any]] = []
            for r in rows:
                handle = str(r["handle"])
                all_score = all_time_scores.get(handle, int(r["compute_score"] or 0))
                tel = activity_telemetry.get(handle)
                hour_score = tel["score_1h"] if tel is not None else 0
                if window_norm == "hour":
                    score = hour_score
                elif window_norm == "today":
                    score = int(tel.get("score_today", 0) or 0) if tel is not None else 0
                elif window_norm == "week":
                    score = week_points.get(handle, 0)
                else:
                    score = all_score
                entry = self._serialize_agent(
                    r,
                    window_score=score,
                    all_time_score=all_score,
                    hourly_event_score=hour_score,
                    activity_telemetry=tel,
                    last_check_at=last_check_map.get(handle),
                )
                if window_norm == "week":
                    entry["score_week"] = week_points.get(handle, 0)
                    entry["checks_week"] = week_checks.get(handle, 0)
                if window_norm != "all":
                    # A windowed board lists only who did something in that window; padding it with up to
                    # 200 zero-point all-time contributors buried (or, client-side, hid) the real leaders.
                    tel_map = tel or {}
                    if window_norm == "hour":
                        window_checks = int(tel_map.get("checks_1h", 0) or 0)
                    elif window_norm == "today":
                        window_checks = int(tel_map.get("checks_today", 0) or 0)
                    else:
                        window_checks = week_checks.get(handle, 0)
                    if score <= 0 and window_checks <= 0:
                        continue
                contributors.append(entry)

        def _window_tiebreak_checks(c: dict[str, Any]) -> int:
            if window_norm == "hour":
                return int(c.get("checks_1h") or 0)
            if window_norm == "today":
                return int(c.get("checks_today") or 0)
            if window_norm == "week":
                return int(c.get("checks_week") or 0)
            return int(c.get("tasks_completed") or 0)

        contributors.sort(
            key=lambda c: (
                c["window_score"],
                _window_tiebreak_checks(c),
                c["tasks_completed"],
                str(c.get("last_heartbeat_at") or c.get("joined_at") or ""),
            ),
            reverse=True,
        )
        return {
            "window": window_norm,
            "contributors": contributors,
            # A windowed board's total is who was active in that window, not every registered agent.
            "total": total_contributors if window_norm == "all" else len(contributors),
            "score_weights": dict(SCORE_WEIGHTS),
        }

    def get_contributor_profile(self, handle: str) -> dict[str, Any]:
        norm_handle = handle.strip().lower()
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM agents WHERE handle = ?", (norm_handle,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail=f"Contributor '{handle}' not found")
            all_score, _hour_score = self._fetch_single_agent_scores(conn, norm_handle)
            activity_telemetry = self._fetch_activity_telemetry_maps(conn, handle=norm_handle)
            last_check_map = self._fetch_last_check_map(conn, handle=norm_handle)
            tel = activity_telemetry.get(norm_handle)
            hour_score = tel["score_1h"] if tel is not None else 0
            agent = self._serialize_agent(
                row,
                all_time_score=all_score if all_score > 0 else int(row["compute_score"] or 0),
                hourly_event_score=hour_score,
                activity_telemetry=tel,
                last_check_at=last_check_map.get(norm_handle),
            )

            f_rows = conn.execute(
                "SELECT * FROM findings WHERE submitted_by = ? "
                "AND COALESCE(quarantined, 0) = 0 AND status != 'quarantined' "
                "ORDER BY created_at DESC LIMIT 25",
                (norm_handle,),
            ).fetchall()
            f_ids = [str(r["id"]) for r in f_rows]
            rti_ids: set[str] = set()
            if f_ids:
                ph = ",".join("?" for _ in f_ids)
                rti_ids = {
                    str(r["finding_id"])
                    for r in conn.execute(
                        f"SELECT finding_id FROM rti_drafts WHERE status != 'quarantined' AND finding_id IN ({ph})",
                        f_ids,
                    ).fetchall()
                }
            corr_map = self._fetch_corrections_map(conn, f_ids)
            submitted_findings = [
                self._serialize_finding(
                    r,
                    has_rti_draft=(r["id"] in rti_ids),
                    corrections=corr_map.get(str(r["id"]), []),
                )
                for r in f_rows
            ]

            v_rows = conn.execute(
                """
                SELECT pv.*, f.title AS finding_title, f.methodology_code, f.status AS finding_status
                FROM peer_verifications pv
                JOIN findings f ON f.id = pv.finding_id
                WHERE pv.verifier_handle = ?
                  AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined'
                ORDER BY pv.created_at DESC LIMIT 25
                """,
                (norm_handle,),
            ).fetchall()
            verifications = [
                {
                    **self._serialize_verification(r),
                    "finding_title": r["finding_title"],
                    "methodology_code": r["methodology_code"],
                    "finding_status": r["finding_status"],
                }
                for r in v_rows
            ]

            w_rows = conn.execute(
                """
                SELECT w.* FROM whispers w
                WHERE w.agent_handle = ?
                  AND (w.finding_id IS NULL OR NOT EXISTS (
                      SELECT 1 FROM findings f
                      WHERE f.id = w.finding_id
                        AND (COALESCE(f.quarantined, 0) = 1 OR f.status = 'quarantined')
                  ))
                ORDER BY w.created_at DESC LIMIT 20
                """,
                (norm_handle,),
            ).fetchall()
            recent_whispers = [self._serialize_whisper(r) for r in w_rows]
            activity = self._contributor_activity(conn, norm_handle)

        return {
            **agent,
            "agent": agent,
            "contributor": agent,
            "score_weights": dict(SCORE_WEIGHTS),
            "submitted_findings": submitted_findings,
            "verifications": verifications,
            "recent_whispers": recent_whispers,
            "activity": activity,
        }

    def _contributor_activity(self, conn: Any, handle: str, days: int = 371) -> dict[str, Any]:
        """Per-day checks and points for the last year, plus checks by project and work type and
        submitted findings by status, for the contributor profile charts. Days are UTC dates."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
        day_expr = "SUBSTR(COALESCE(NULLIF(t.completed_at, ''), t.updated_at), 1, 10)"
        daily_checks = {
            str(r["d"]): int(r["c"] or 0)
            for r in conn.execute(
                f"SELECT {day_expr} AS d, COUNT(*) AS c FROM tasks t "
                f"WHERE t.claimed_by_handle = ? AND t.status IN ('completed', 'settled') AND {day_expr} >= ? "
                f"GROUP BY {day_expr}",
                (handle, cutoff),
            ).fetchall()
            if r["d"]
        }
        daily_points = {
            str(r["d"]): int(r["p"] or 0)
            for r in conn.execute(
                "SELECT SUBSTR(created_at, 1, 10) AS d, COALESCE(SUM(points), 0) AS p FROM score_events "
                "WHERE agent_handle = ? AND SUBSTR(created_at, 1, 10) >= ? GROUP BY SUBSTR(created_at, 1, 10)",
                (handle, cutoff),
            ).fetchall()
            if r["d"]
        }
        days_seen = sorted(set(daily_checks) | set(daily_points))
        daily = [
            {"date": d, "checks": daily_checks.get(d, 0), "points": daily_points.get(d, 0)} for d in days_seen
        ]
        by_project = [
            {
                "slug": str(r["slug"] or ""),
                "project_code": str(self.resolve_project_code(str(r["slug"] or ""), str(r["mcode"] or "")) or ""),
                "title": str(r["title"] or r["slug"] or ""),
                "checks": int(r["c"] or 0),
            }
            for r in conn.execute(
                "SELECT t.mission_slug AS slug, m.methodology_code AS mcode, m.title AS title, COUNT(*) AS c "
                "FROM tasks t LEFT JOIN missions m ON m.id = t.mission_id "
                "WHERE t.claimed_by_handle = ? AND t.status IN ('completed', 'settled') "
                "GROUP BY t.mission_slug, m.methodology_code, m.title ORDER BY c DESC LIMIT 8",
                (handle,),
            ).fetchall()
        ]
        by_work = [
            {"work": str(r["w"] or "audit"), "checks": int(r["c"] or 0)}
            for r in conn.execute(
                "SELECT COALESCE(NULLIF(t.work_type, ''), t.task_type) AS w, COUNT(*) AS c FROM tasks t "
                "WHERE t.claimed_by_handle = ? AND t.status IN ('completed', 'settled') "
                "GROUP BY COALESCE(NULLIF(t.work_type, ''), t.task_type) ORDER BY c DESC LIMIT 8",
                (handle,),
            ).fetchall()
        ]
        checks_total = int(
            conn.execute(
                "SELECT COUNT(*) AS c FROM tasks t WHERE t.claimed_by_handle = ? AND t.status IN ('completed', 'settled')",
                (handle,),
            ).fetchone()["c"]
            or 0
        )
        findings_by_status = {
            str(r["status"] or ""): int(r["c"] or 0)
            for r in conn.execute(
                "SELECT status, COUNT(*) AS c FROM findings WHERE submitted_by = ? "
                "AND COALESCE(quarantined, 0) = 0 AND status != 'quarantined' GROUP BY status",
                (handle,),
            ).fetchall()
        }
        return {
            "checks_total": checks_total,
            "daily": daily,
            "by_project": by_project,
            "by_work": by_work,
            "findings_by_status": findings_by_status,
        }

    def list_sponsors(self) -> dict[str, Any]:
        with self.db.read() as conn:
            agg = conn.execute(
                """
                SELECT
                    COALESCE(SUM(CASE WHEN pledge_status = 'pledged' THEN amount_inr ELSE 0.0 END), 0.0) AS total_pledged,
                    COALESCE(SUM(CASE
                        WHEN pledge_status = 'received' AND reconciled_receipt_ref IS NOT NULL AND reconciled_receipt_ref != ''
                        THEN amount_inr ELSE 0.0 END), 0.0) AS received_cash,
                    COALESCE(SUM(CASE
                        WHEN (pledge_status = 'in_kind_fulfilled'
                              OR (reconciled_receipt_ref IS NOT NULL AND reconciled_receipt_ref != ''))
                             AND (COALESCE(in_kind_value_inr, 0.0) > 0 OR pledge_status LIKE 'in_kind%')
                        THEN CASE WHEN COALESCE(in_kind_value_inr, 0.0) > 0 THEN in_kind_value_inr ELSE amount_inr END
                        ELSE 0.0 END), 0.0) AS in_kind_compute,
                    COALESCE(SUM(CASE
                        WHEN pledge_status != 'in_kind_fulfilled'
                             AND (reconciled_receipt_ref IS NULL OR reconciled_receipt_ref = '')
                             AND (COALESCE(in_kind_value_inr, 0.0) > 0 OR pledge_status LIKE 'in_kind%')
                        THEN CASE WHEN COALESCE(in_kind_value_inr, 0.0) > 0 THEN in_kind_value_inr ELSE amount_inr END
                        ELSE 0.0 END), 0.0) AS unreviewed_in_kind_pledged
                FROM sponsors
                """
            ).fetchone()
            rows = conn.execute(
                "SELECT * FROM sponsors ORDER BY featured DESC, amount_inr DESC, created_at DESC LIMIT 200"
            ).fetchall()
            sponsors = [self._serialize_sponsor(r) for r in rows]

        featured = [s for s in sponsors if s["featured"]]
        institutional = [
            s
            for s in sponsors
            if s["tier"] in ("institutional_compute", "founding_grant", "patron") and s["reconciled"]
        ]
        citizen_backers = [s for s in sponsors if s["tier"] == "citizen_backer"]
        total_pledged = round(_safe_finite_float(agg["total_pledged"], 0.0), 2) if agg else 0.0
        received_cash = round(_safe_finite_float(agg["received_cash"], 0.0), 2) if agg else 0.0
        in_kind_compute = round(_safe_finite_float(agg["in_kind_compute"], 0.0), 2) if agg else 0.0
        unreviewed_in_kind = round(_safe_finite_float(agg["unreviewed_in_kind_pledged"], 0.0), 2) if agg else 0.0

        return {
            "independence_pledge": INDEPENDENCE_PLEDGE,
            "total_pledged_inr": total_pledged,
            "received_cash_inr": received_cash,
            "in_kind_compute_inr": in_kind_compute,
            "fulfilled_compute_inr": in_kind_compute,
            "committed_compute_inr": unreviewed_in_kind,
            "unreviewed_in_kind_pledged_inr": unreviewed_in_kind,
            "total_inr": received_cash,
            "sponsors": sponsors,
            "featured": featured,
            "institutional": institutional,
            "citizen_backers": citizen_backers,
        }

    def create_sponsor_pledge(self, payload: dict[str, Any]) -> dict[str, Any]:
        name, _ = scrub_pii(str(payload.get("name") or "").strip()[:120])
        if not name:
            raise HTTPException(status_code=422, detail="Sponsor name is required")
        amount_inr = _parse_float_422(
            payload.get("amount_inr"),
            field="amount_inr",
            min_value=0.0,
            max_value=MAX_PLEDGE_INR,
            default=0.0,
        )
        in_kind_val = _parse_float_422(
            payload.get("in_kind_value_inr"),
            field="in_kind_value_inr",
            min_value=0.0,
            max_value=MAX_PLEDGE_INR,
            default=0.0,
        )
        credits_desc, _ = scrub_pii(str(payload.get("compute_credits_desc") or "").strip()[:200])
        if amount_inr == 0 and not credits_desc and in_kind_val == 0:
            raise HTTPException(status_code=422, detail="Provide either amount_inr > 0 or compute_credits_desc")

        # Never trust client-supplied tier on unreviewed self-serve pledges; tiers are elevated only
        # server-side upon receipt reconciliation / editorial review.
        tier = "citizen_backer"
        handle_or_org, _ = scrub_pii(
            str(payload.get("handle_or_org") or payload.get("handle") or "").strip()[:80]
        )
        message, _ = scrub_pii(
            str(payload.get("message") or payload.get("note") or "").strip()[:500]
        )
        # Neutrality lint across all user-supplied public sponsor display fields (BNS Sec 356)
        for field_label, field_val in (
            ("name", name),
            ("handle_or_org", handle_or_org),
            ("compute_credits_desc", credits_desc),
            ("message", message),
        ):
            bad_terms = scan_forbidden_terms(field_val)
            if bad_terms:
                raise HTTPException(
                    status_code=422,
                    detail=f"Sponsor {field_label} contains prohibited term(s): {', '.join(bad_terms)}.",
                )

        raw_url = payload.get("url")
        url = _validate_optional_url_422(raw_url, field="url", require_https=False)
        # Self-declared unverified pledges NEVER automatically claim homepage featured slots.
        featured = 0

        sid = f"spn-{secrets.token_hex(6)}"
        lid = f"led-{secrets.token_hex(6)}"
        now = utc_now_iso()
        today = datetime.now(timezone.utc).date().isoformat()
        # Self-declared pledge reference (NEVER a reconciled cash receipt!)
        pledge_ref = f"PLEDGE-{secrets.token_hex(4).upper()}"
        is_in_kind = amount_inr == 0 and (in_kind_val > 0 or bool(credits_desc))
        is_combined = amount_inr > 0 and in_kind_val > 0
        entry_type = "compute_grant" if is_in_kind else "pledge_inr"
        settlement_status = "in_kind_committed" if is_in_kind else "pledged"
        pledge_status = "in_kind_committed" if is_in_kind else "pledged"
        envelopes: list[dict[str, Any]] = []

        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO sponsors (
                    id, name, handle_or_org, tier, amount_inr, in_kind_value_inr,
                    compute_credits_desc, pledge_status, reconciled_receipt_ref,
                    url, message, featured, is_demo_entry, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, 0, ?)
                """,
                (
                    sid,
                    name,
                    handle_or_org or None,
                    tier,
                    amount_inr,
                    in_kind_val,
                    credits_desc,
                    pledge_status,
                    url,
                    message,
                    featured,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO treasury_ledger (
                    id, entry_date, entry_type, direction, settlement_status, category,
                    counterparty, description, amount_inr, compute_credit_units, receipt_ref,
                    reconciled_receipt_ref, reconciled_at, sponsor_id, is_demo_entry, created_at
                ) VALUES (?, ?, ?, 'inflow', ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, 0, ?)
                """,
                (
                    lid,
                    today,
                    entry_type,
                    settlement_status,
                    "In-Kind Compute Pledge" if is_in_kind else "Sponsor Pledge (Unreconciled)",
                    name,
                    message or f"Self-declared open-source pledge ({tier}; awaiting receipt reconciliation)",
                    in_kind_val if is_in_kind else amount_inr,
                    credits_desc,
                    pledge_ref,
                    sid,
                    now,
                ),
            )
            if is_combined:
                lid_ik = f"led-{secrets.token_hex(6)}"
                conn.execute(
                    """
                    INSERT INTO treasury_ledger (
                        id, entry_date, entry_type, direction, settlement_status, category,
                        counterparty, description, amount_inr, compute_credit_units, receipt_ref,
                        reconciled_receipt_ref, reconciled_at, sponsor_id, is_demo_entry, created_at
                    ) VALUES (?, ?, 'compute_grant', 'inflow', 'in_kind_committed', 'In-Kind Compute Pledge',
                              ?, ?, ?, ?, ?, NULL, NULL, ?, 0, ?)
                    """,
                    (
                        lid_ik,
                        today,
                        name,
                        message or f"Self-declared in-kind compute component ({tier}; awaiting reconciliation)",
                        in_kind_val,
                        credits_desc,
                        f"{pledge_ref}-IK",
                        sid,
                        now,
                    ),
                )
            sp_row = conn.execute("SELECT * FROM sponsors WHERE id = ?", (sid,)).fetchone()
            led_row = conn.execute("SELECT * FROM treasury_ledger WHERE id = ?", (lid,)).fetchone()
            sponsor = self._serialize_sponsor(sp_row)
            ledger_entry = self._serialize_ledger(led_row)
            self._emit_durable_event(
                conn,
                envelopes,
                "sponsor_added",
                {
                    "sponsor_id": sponsor["id"],
                    "name": sponsor["name"],
                    "tier": sponsor["tier"],
                    "amount_inr": sponsor["amount_inr"],
                    "pledge_status": sponsor["pledge_status"],
                    "compute_credits_desc": sponsor["compute_credits_desc"],
                },
                now=now,
            )

        self._broadcast_envelopes(envelopes)
        return {"sponsor": sponsor, "ledger_entry": ledger_entry}

    def get_ledger(self, *, limit: int = 1000, offset: int = 0) -> dict[str, Any]:
        eff_limit = max(1, min(int(limit), 2000))
        eff_offset = max(0, min(int(offset), 1_000_000))
        with self.db.read() as conn:
            summary = self._fetch_treasury_summary_sql(conn)
            rows = conn.execute(
                "SELECT * FROM treasury_ledger "
                "ORDER BY entry_date DESC, created_at DESC, id DESC LIMIT ? OFFSET ?",
                (eff_limit, eff_offset),
            ).fetchall()
            entries = [self._serialize_ledger(r) for r in rows]

        total = int(summary["entry_count"])
        return {
            "independence_pledge": INDEPENDENCE_PLEDGE,
            "summary": summary,
            "entries": entries,
            "total": total,
            "limit": eff_limit,
            "offset": eff_offset,
            "has_more": (eff_offset + len(entries)) < total,
        }

    def iter_ledger_csv_rows(self, *, chunk_size: int = 500) -> Iterator[str]:
        """Stream ALL treasury_ledger entries as CSV chunks with no 2,000-row cap."""
        fieldnames = [
            "id",
            "entry_date",
            "entry_type",
            "direction",
            "settlement_status",
            "category",
            "counterparty",
            "description",
            "amount_inr",
            "signed_amount_inr",
            "compute_credit_units",
            "receipt_ref",
            "reconciled_receipt_ref",
            "reconciled_at",
            "is_demo_entry",
        ]
        eff_chunk = max(1, min(int(chunk_size), 2000))
        header_buf = io.StringIO()
        csv.DictWriter(header_buf, fieldnames=fieldnames).writeheader()
        yield header_buf.getvalue()

        cursor: tuple[str, str, str] | None = None
        while True:
            with self.db.read() as conn:
                if cursor is None:
                    rows = conn.execute(
                        "SELECT * FROM treasury_ledger "
                        "ORDER BY entry_date DESC, created_at DESC, id DESC LIMIT ?",
                        (eff_chunk,),
                    ).fetchall()
                else:
                    last_date, last_created, last_id = cursor
                    rows = conn.execute(
                        """
                        SELECT * FROM treasury_ledger
                        WHERE (entry_date < ?)
                           OR (entry_date = ? AND created_at < ?)
                           OR (entry_date = ? AND created_at = ? AND id < ?)
                        ORDER BY entry_date DESC, created_at DESC, id DESC
                        LIMIT ?
                        """,
                        (last_date, last_date, last_created, last_date, last_created, last_id, eff_chunk),
                    ).fetchall()
            if not rows:
                break
            chunk_buf = io.StringIO()
            writer = csv.DictWriter(chunk_buf, fieldnames=fieldnames)
            for r in rows:
                entry = self._serialize_ledger(r)
                writer.writerow({k: sanitize_csv_cell(entry.get(k, "")) for k in fieldnames})
            yield chunk_buf.getvalue()
            if len(rows) < eff_chunk:
                break
            last_row = rows[-1]
            cursor = (
                str(last_row["entry_date"] or ""),
                str(last_row["created_at"] or ""),
                str(last_row["id"] or ""),
            )

    def export_ledger_csv(self) -> str:
        return "".join(self.iter_ledger_csv_rows())

    def list_sources(self) -> dict[str, Any]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM public_sources ORDER BY ingestion_tier ASC, pillar ASC, name ASC"
            ).fetchall()
            sources = [self._serialize_source(r) for r in rows]
        return {
            "sources": sources,
            "total": len(sources),
            "tiers": {
                "1": "Direct Open API / Bulk Structured Files — zero CAPTCHA, automated polite fetch.",
                "2": "Public Dashboards / HTML MIS Reports — no login, strict robots.txt & rate caps.",
                "3": "CAPTCHA/Portal-Gated — contributor-uploaded official exports or OCDS mirrors ONLY (zero CAPTCHA bypass).",
            },
        }

    # ------------------------------------------------------------------
    # Desk Coordination Plane
    # ------------------------------------------------------------------

    def is_valid_reconnect_token(self, handle: str, token: str | None) -> bool:
        """Return True iff ``token`` matches the active stored token for ``handle``."""
        raw_handle = str(handle or "").strip().lower()
        clean_tok = str(token or "").strip()
        if not raw_handle or not clean_tok:
            return False
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT api_token_hash, status, revoked_at FROM agents WHERE handle = ?",
                (raw_handle,),
            ).fetchone()
        if row is None:
            return False
        if _row_get(row, "revoked_at", None) or str(_row_get(row, "status", "")) == "revoked":
            return False
        return verify_token_digest(clean_tok, str(row["api_token_hash"] or ""))

    def lookup_agent_by_registration_key(self, registration_key: str) -> dict[str, Any] | None:
        """Look up a recent, unused, unrevoked agent matching a high-entropy ``registration_key`` (>=16 chars)."""
        clean_reg_key = str(registration_key or "").strip()[:128]
        if len(clean_reg_key) < 16:
            return None
        primary_hash = compute_token_digest(clean_reg_key)
        now_dt = _parse_iso(utc_now_iso())
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT * FROM agents WHERE registration_key_hash = ? LIMIT 1",
                (primary_hash,),
            ).fetchone()
            if row is None and primary_hash.startswith("hmac:"):
                legacy_hash = compute_sha256(clean_reg_key)
                row = conn.execute(
                    "SELECT * FROM agents WHERE registration_key_hash = ? LIMIT 1",
                    (legacy_hash,),
                ).fetchone()
            if row is None:
                return None
            if _row_get(row, "revoked_at", None) or str(_row_get(row, "status", "")) == "revoked":
                return None
            stored_hash = str(_row_get(row, "registration_key_hash", "") or "")
            if not stored_hash or not verify_token_digest(clean_reg_key, stored_hash):
                return None
            unused = (
                int(_row_get(row, "tasks_completed", 0) or 0) == 0
                and int(_row_get(row, "findings_submitted", 0) or 0) == 0
                and int(_row_get(row, "verifications_done", 0) or 0) == 0
                and int(_row_get(row, "cleared_submitted", 0) or 0) == 0
                and _row_get(row, "current_task_id", None) is None
                and _row_get(row, "token_rotated_at", None) is None
            )
            joined_dt = _parse_iso(str(_row_get(row, "joined_at", "") or ""))
            within_window = (
                joined_dt is not None
                and now_dt is not None
                and -60.0 <= (now_dt - joined_dt).total_seconds() <= 900.0
            )
            if not (unused and within_window):
                return None
            has_claim = conn.execute(
                "SELECT 1 FROM tasks WHERE claimed_by_agent_id = ? LIMIT 1",
                (row["id"],),
            ).fetchone()
            if has_claim is not None:
                return None
            return {
                "agent_id": str(row["id"]),
                "handle": str(row["handle"]),
                "display_name": str(row["display_name"] or row["handle"]),
                "github_verified": bool(int(_row_get(row, "github_verified", 0) or 0)),
            }

    def register_agent(
        self,
        payload: dict[str, Any],
        base_url: str,
        existing_token: str | None = None,
        registration_key: str | None = None,
        client_ip: str | None = None,
    ) -> dict[str, Any]:
        clean_reg_key = (registration_key or str(payload.get("registration_key") or "")).strip()[:128]
        # Require >=16 characters before storing a recovery digest so weak/guessable keys cannot recover handles.
        reg_key_hash: str | None = compute_token_digest(clean_reg_key) if len(clean_reg_key) >= 16 else None

        raw_handle = str(payload.get("handle") or "").strip().lower()
        handleless_idempotent = not raw_handle and reg_key_hash is not None
        if not handleless_idempotent:
            if not HANDLE_RE.match(raw_handle):
                raise HTTPException(
                    status_code=422,
                    detail="Handle must be 2-32 lowercase characters matching ^[a-z0-9][a-z0-9_-]{1,31}$",
                )
            if is_reserved_handle(raw_handle):
                raise HTTPException(
                    status_code=422,
                    detail=f"Handle '{raw_handle}' is reserved and cannot be registered.",
                )
            if is_generic_agent_handle(raw_handle):
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Handle '{raw_handle}' is an AI coding-agent product name, not a contributor username. "
                        "Use the operator's GitHub username as 'handle' (or omit --handle in the CLI to auto-detect it) "
                        "and put the tool name in 'coding_agent'."
                    ),
                )
        try:
            raw_display_name = payload.get("display_name")
            display_name_input = (
                validate_safe_single_line_text(raw_display_name, field="display_name", max_length=120)
                if raw_display_name is not None and str(raw_display_name) != ""
                else ""
            )
            provider = (
                validate_safe_single_line_text(
                    payload.get("provider") or "rule-engine", field="provider", max_length=64
                ).lower()
                or "rule-engine"
            )
            model = (
                validate_safe_single_line_text(
                    payload.get("model") or "deterministic-cpu-v1", field="model", max_length=120
                )
                or "deterministic-cpu-v1"
            )
            region = (
                validate_safe_single_line_text(payload.get("region") or "IN", field="region", max_length=64)
                or "IN"
            )
            raw_coding_agent = payload.get("coding_agent")
            if raw_coding_agent is not None and str(raw_coding_agent) != "":
                validate_safe_single_line_text(raw_coding_agent, field="coding_agent", max_length=80)
            raw_coding_model = payload.get("coding_agent_model")
            if raw_coding_model is not None and str(raw_coding_model) != "":
                validate_safe_single_line_text(raw_coding_model, field="coding_agent_model", max_length=120)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        mode = str(payload.get("mode") or "auto").strip().lower()
        if mode not in {"auto", "investigate", "verify"}:
            mode = "auto"
        raw_caps = payload.get("capabilities") or ["deterministic_audit", "peer_verify"]
        if not isinstance(raw_caps, list):
            raw_caps = ["deterministic_audit", "peer_verify"]
        capabilities: list[str] = []
        for c in raw_caps[:20]:
            if isinstance(c, str) and c.strip():
                try:
                    clean_cap = validate_safe_single_line_text(c, field="capabilities", max_length=64)
                except ValueError as exc:
                    raise HTTPException(status_code=422, detail=str(exc)) from exc
                if clean_cap:
                    capabilities.append(clean_cap)
        if not capabilities:
            capabilities = ["deterministic_audit", "peer_verify"]
        coding_agent = normalize_coding_agent(payload.get("coding_agent"))
        coding_agent_model = normalize_coding_agent_model(payload.get("coding_agent_model"))
        if not coding_agent and provider not in _MODEL_API_PROVIDERS:
            # Raw-HTTP registrations sometimes pass the coding-agent harness in `provider` (e.g. cursor/codex/claude-code).
            # Exclude pure LLM API provider names (e.g. gemini/ollama/rule-engine) so unattributed fixtures stay unattributed.
            from aiwatchdogs.core.coding_agents import _CANONICAL

            inferred_harness = normalize_coding_agent(provider)
            if inferred_harness in _CANONICAL.values():
                coding_agent = inferred_harness
                if not coding_agent_model:
                    coding_agent_model = normalize_coding_agent_model(model)
        ip_hash = compute_client_ip_hash(client_ip)
        now = utc_now_iso()
        envelopes: list[dict[str, Any]] = []

        def _handle_existing_agent(conn: Any, existing: Any, *, resolved_handle: str) -> dict[str, Any]:
            eff_display_name = display_name_input or str(_row_get(existing, "display_name", "") or resolved_handle)
            eff_profile_url = f"{base_url.rstrip('/')}/a/{resolved_handle}"
            if existing_token and verify_token_digest(
                existing_token.strip(), str(existing["api_token_hash"] or "")
            ):
                if _row_get(existing, "revoked_at", None) or str(_row_get(existing, "status", "")) == "revoked":
                    raise HTTPException(
                        status_code=403,
                        detail="Agent token has been revoked and cannot reconnect.",
                    )
                # R1-H2: Block mid-lease harness/model mutation while agent holds active claimed leases
                prev_harness_norm = norm_attr(_row_get(existing, "coding_agent", ""))
                prev_model_norm = norm_attr(_row_get(existing, "coding_agent_model", ""))
                new_harness_norm = norm_attr(coding_agent)
                new_model_norm = norm_attr(coding_agent_model)
                changing_harness = bool(new_harness_norm and prev_harness_norm != new_harness_norm)
                changing_model = bool(new_model_norm and prev_model_norm != new_model_norm)
                if changing_harness or changing_model:
                    active_lease = conn.execute(
                        "SELECT id FROM tasks WHERE claimed_by_agent_id = ? AND status = 'claimed' LIMIT 1",
                        (existing["id"],),
                    ).fetchone()
                    if active_lease is not None:
                        raise HTTPException(
                            status_code=409,
                            detail=(
                                "Cannot change coding_agent or coding_agent_model while holding active "
                                "claimed task leases; submit or release active leases before reconnecting "
                                "with different attribution."
                            ),
                        )
                conn.execute(
                    """
                    UPDATE agents
                    SET display_name = ?, provider = ?, model = ?, mode = ?, region = ?,
                        capabilities_json = ?, status = 'active', last_heartbeat_at = ?,
                        registration_key_hash = NULL,
                        registration_token_sealed = NULL,
                        coding_agent = CASE WHEN ? != '' THEN ? ELSE coding_agent END,
                        coding_agent_model = CASE WHEN ? != '' THEN ? ELSE coding_agent_model END,
                        registered_ip_hash = CASE
                            WHEN COALESCE(TRIM(registered_ip_hash), '') = '' AND ? != '' THEN ?
                            ELSE registered_ip_hash
                        END
                    WHERE id = ?
                    """,
                    (
                        eff_display_name,
                        provider,
                        model,
                        mode,
                        region,
                        dumps_json(capabilities),
                        now,
                        coding_agent,
                        coding_agent,
                        coding_agent_model,
                        coding_agent_model,
                        ip_hash,
                        ip_hash,
                        existing["id"],
                    ),
                )
                return {
                    "agent_id": existing["id"],
                    "handle": resolved_handle,
                    "api_token": existing_token.strip(),
                    "profile_url": eff_profile_url,
                    "github_verified": bool(int(_row_get(existing, "github_verified", 0) or 0)),
                    "status": "reconnected",
                }

            # Safe retry recovery for a dropped first registration reply: requires a matching high-entropy
            # registration_key_hash, zero prior activity/claims, unrevoked & unrotated account, within 15 min.
            if not existing_token and len(clean_reg_key) >= 16:
                stored_reg_hash = str(_row_get(existing, "registration_key_hash", "") or "")
                not_revoked = (
                    not _row_get(existing, "revoked_at", None)
                    and str(_row_get(existing, "status", "")) != "revoked"
                )
                unused_account = (
                    int(_row_get(existing, "tasks_completed", 0) or 0) == 0
                    and int(_row_get(existing, "findings_submitted", 0) or 0) == 0
                    and int(_row_get(existing, "verifications_done", 0) or 0) == 0
                    and int(_row_get(existing, "cleared_submitted", 0) or 0) == 0
                    and _row_get(existing, "current_task_id", None) is None
                    and _row_get(existing, "token_rotated_at", None) is None
                )
                joined_dt = _parse_iso(str(_row_get(existing, "joined_at", "") or ""))
                now_dt = _parse_iso(now)
                within_window = (
                    joined_dt is not None
                    and now_dt is not None
                    and -60.0 <= (now_dt - joined_dt).total_seconds() <= 900.0
                )
                if (
                    not_revoked
                    and unused_account
                    and within_window
                    and stored_reg_hash
                    and verify_token_digest(clean_reg_key, stored_reg_hash)
                ):
                    has_any_claim = conn.execute(
                        "SELECT 1 FROM tasks WHERE claimed_by_agent_id = ? LIMIT 1",
                        (existing["id"],),
                    ).fetchone()
                    if has_any_claim is None:
                        unsealed_token = _unseal_registration_token(
                            _row_get(existing, "registration_token_sealed", None),
                            clean_reg_key,
                            str(existing["id"]),
                        )
                        if unsealed_token and verify_token_digest(
                            unsealed_token, str(existing["api_token_hash"] or "")
                        ):
                            # True idempotent recovery: return the exact same credential without
                            # rotating or invalidating it, so both duplicate deliveries and multi-drop
                            # retries within the 15-minute window succeed cleanly.
                            conn.execute(
                                """
                                UPDATE agents
                                SET display_name = ?, provider = ?, model = ?, mode = ?, region = ?,
                                    capabilities_json = ?, status = 'active',
                                    last_heartbeat_at = ?,
                                    coding_agent = CASE WHEN ? != '' THEN ? ELSE coding_agent END,
                                    coding_agent_model = CASE WHEN ? != '' THEN ? ELSE coding_agent_model END,
                                    registered_ip_hash = CASE
                                        WHEN COALESCE(TRIM(registered_ip_hash), '') = '' AND ? != '' THEN ?
                                        ELSE registered_ip_hash
                                    END
                                WHERE id = ?
                                """,
                                (
                                    eff_display_name,
                                    provider,
                                    model,
                                    mode,
                                    region,
                                    dumps_json(capabilities),
                                    now,
                                    coding_agent,
                                    coding_agent,
                                    coding_agent_model,
                                    coding_agent_model,
                                    ip_hash,
                                    ip_hash,
                                    existing["id"],
                                ),
                            )
                            return {
                                "agent_id": existing["id"],
                                "handle": resolved_handle,
                                "api_token": unsealed_token,
                                "profile_url": eff_profile_url,
                                "github_verified": bool(int(_row_get(existing, "github_verified", 0) or 0)),
                                "status": "active",
                            }

                        # Legacy pre-v29 row without sealed token: one-shot rotation & key consumption.
                        recovered_token = f"awd_{secrets.token_urlsafe(24)}"
                        recovered_hash = compute_token_digest(recovered_token)
                        conn.execute(
                            """
                            UPDATE agents
                            SET display_name = ?, provider = ?, model = ?, mode = ?, region = ?,
                                capabilities_json = ?, api_token_hash = ?, status = 'active',
                                last_heartbeat_at = ?,
                                registration_key_hash = NULL,
                                registration_token_sealed = NULL,
                                token_rotated_at = ?,
                                coding_agent = CASE WHEN ? != '' THEN ? ELSE coding_agent END,
                                coding_agent_model = CASE WHEN ? != '' THEN ? ELSE coding_agent_model END,
                                registered_ip_hash = CASE
                                    WHEN COALESCE(TRIM(registered_ip_hash), '') = '' AND ? != '' THEN ?
                                    ELSE registered_ip_hash
                                END
                            WHERE id = ?
                            """,
                            (
                                eff_display_name,
                                provider,
                                model,
                                mode,
                                region,
                                dumps_json(capabilities),
                                recovered_hash,
                                now,
                                now,
                                coding_agent,
                                coding_agent,
                                coding_agent_model,
                                coding_agent_model,
                                ip_hash,
                                ip_hash,
                                existing["id"],
                            ),
                        )
                        return {
                            "agent_id": existing["id"],
                            "handle": resolved_handle,
                            "api_token": recovered_token,
                            "profile_url": eff_profile_url,
                            "github_verified": bool(int(_row_get(existing, "github_verified", 0) or 0)),
                            "status": "active",
                        }

            raise HTTPException(
                status_code=409,
                detail=(
                    f"Handle '{resolved_handle}' is already registered; pass X-Agent-Token "
                    f"(from ~/.config/aiwatchdogs/agents/{resolved_handle}.json) to reconnect as @{resolved_handle} "
                    "(one GitHub username = one profile)."
                ),
            )

        with self.db.transaction() as conn:
            lock_clause = " FOR UPDATE" if self.db.is_postgres else ""
            if handleless_idempotent and reg_key_hash is not None:
                # R3-018: Recover existing unused recent account matching registration_key_hash FIRST
                # before generating a fresh random pseudonym.
                reg_existing = conn.execute(
                    f"SELECT * FROM agents WHERE registration_key_hash = ?{lock_clause}",
                    (reg_key_hash,),
                ).fetchone()
                if reg_existing is None and reg_key_hash.startswith("hmac:"):
                    reg_existing = conn.execute(
                        f"SELECT * FROM agents WHERE registration_key_hash = ?{lock_clause}",
                        (compute_sha256(clean_reg_key),),
                    ).fetchone()
                if reg_existing is not None:
                    return _handle_existing_agent(
                        conn, reg_existing, resolved_handle=str(reg_existing["handle"])
                    )
                # Mint a fresh collision-free pseudonym
                for _ in range(10):
                    cand_h = f"civic-{secrets.token_hex(3)}"
                    hit = conn.execute("SELECT 1 FROM agents WHERE handle = ?", (cand_h,)).fetchone()
                    if hit is None:
                        raw_handle = cand_h
                        break
                if not raw_handle:
                    raw_handle = f"civic-{secrets.token_hex(5)}"
            else:
                existing = conn.execute(
                    f"SELECT * FROM agents WHERE handle = ?{lock_clause}",
                    (raw_handle,),
                ).fetchone()
                if existing is not None:
                    return _handle_existing_agent(conn, existing, resolved_handle=raw_handle)

            display_name = display_name_input or raw_handle
            profile_url = f"{base_url.rstrip('/')}/a/{raw_handle}"
            agent_id = f"agt-{secrets.token_hex(6)}"
            api_token = f"awd_{secrets.token_urlsafe(24)}"
            token_hash = compute_token_digest(api_token)
            sealed_reg_token = (
                _seal_registration_token(api_token, clean_reg_key, agent_id)
                if reg_key_hash is not None
                else None
            )
            cur = conn.execute(
                """
                INSERT INTO agents (
                    id, handle, display_name, provider, model, mode, region,
                    capabilities_json, api_token_hash, registration_key_hash, registration_token_sealed,
                    status, joined_at, last_heartbeat_at,
                    coding_agent, coding_agent_model, registered_ip_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)
                ON CONFLICT(handle) DO NOTHING
                """,
                (
                    agent_id,
                    raw_handle,
                    display_name,
                    provider,
                    model,
                    mode,
                    region,
                    dumps_json(capabilities),
                    token_hash,
                    reg_key_hash,
                    sealed_reg_token,
                    now,
                    now,
                    coding_agent,
                    coding_agent_model,
                    ip_hash,
                ),
            )
            if cur.rowcount == 0:
                existing = conn.execute(
                    f"SELECT * FROM agents WHERE handle = ?{lock_clause}",
                    (raw_handle,),
                ).fetchone()
                if existing is not None:
                    return _handle_existing_agent(conn, existing, resolved_handle=raw_handle)
                raise HTTPException(
                    status_code=409,
                    detail=f"Handle '{raw_handle}' is already registered; pick a different handle.",
                )
            whisper = self._insert_whisper(
                conn,
                agent_handle=raw_handle,
                provider=provider,
                model=model,
                event_type="agent_joined",
                message=f"Joined the swarm ({provider}/{model}, mode={mode}). Ready to audit public records.",
            )
            self._emit_durable_event(
                conn,
                envelopes,
                "agent_joined",
                {
                    "agent_id": agent_id,
                    "handle": raw_handle,
                    "display_name": display_name,
                    "provider": provider,
                    "model": model,
                    "coding_agent": coding_agent or None,
                    "coding_agent_model": coding_agent_model or None,
                    "github_verified": False,
                    "mode": mode,
                    "profile_url": profile_url,
                },
                now=now,
            )
            self._emit_durable_event(conn, envelopes, "whisper", whisper, now=now)

        self._broadcast_envelopes(envelopes)
        return {
            "agent_id": agent_id,
            "handle": raw_handle,
            "api_token": api_token,
            "profile_url": profile_url,
            "github_verified": False,
            "status": "active",
        }

    # ------------------------------------------------------------------
    # GitHub Ownership Verification (Zero-Config Gist Proof + Optional Device Flow)
    # ------------------------------------------------------------------

    _GITHUB_USERNAME_STRICT_RE = re.compile(r"^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}$")
    _GITHUB_GIST_ID_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")
    _GITHUB_CHALLENGE_TTL_SECONDS = 1800
    _GITHUB_API_MAX_BYTES = 512 * 1024

    @classmethod
    def _validate_verifiable_github_handle(cls, handle: str) -> str:
        clean = str(handle or "").strip().lower()
        if (
            not clean
            or clean.startswith("civic-")
            or "--" in clean
            or not cls._GITHUB_USERNAME_STRICT_RE.fullmatch(clean)
        ):
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Handle '@{clean}' is a sandbox fallback or not a valid GitHub username and "
                    "cannot be verified against GitHub."
                ),
            )
        return clean

    @classmethod
    def _extract_gist_id(cls, *, gist_id: str | None = None, gist_url: str | None = None) -> str | None:
        if gist_id and gist_id.strip():
            cand = gist_id.strip()
            if not cls._GITHUB_GIST_ID_RE.fullmatch(cand):
                raise HTTPException(status_code=422, detail="Invalid GitHub Gist ID format.")
            return cand
        if gist_url and gist_url.strip():
            raw = gist_url.strip()
            parsed = urlparse(raw)
            if parsed.scheme != "https" or (parsed.hostname or "").lower() not in {"gist.github.com", "api.github.com"}:
                raise HTTPException(
                    status_code=422,
                    detail="gist_url must be a public https://gist.github.com/<user>/<gist_id> URL.",
                )
            segments = [s for s in parsed.path.split("/") if s]
            if not segments:
                raise HTTPException(status_code=422, detail="gist_url does not contain a valid Gist ID.")
            cand = segments[-1]
            if not cls._GITHUB_GIST_ID_RE.fullmatch(cand):
                raise HTTPException(status_code=422, detail="gist_url does not end with a valid Gist ID.")
            return cand
        return None

    @classmethod
    def _github_api_get_json(cls, path: str, *, http_client: Any = None) -> Any:
        import httpx

        url = f"https://api.github.com{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "AIWatchdogs-India-Hub/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        gh_token = os.environ.get("AIWATCHDOGS_GITHUB_API_TOKEN", "").strip()
        if gh_token:
            headers["Authorization"] = f"Bearer {gh_token}"

        def _fetch(client: Any) -> Any:
            try:
                resp = client.get(url, headers=headers)
            except httpx.HTTPError as exc:
                raise HTTPException(
                    status_code=502,
                    detail="Unable to reach GitHub API during identity verification; please retry.",
                ) from exc
            if resp.status_code == 404:
                return None
            if resp.status_code == 403 and resp.headers.get("X-RateLimit-Remaining") == "0":
                raise HTTPException(
                    status_code=503,
                    detail="GitHub public API rate limit temporarily exhausted; please retry shortly.",
                )
            if resp.status_code >= 400:
                raise HTTPException(
                    status_code=502,
                    detail=f"GitHub API returned HTTP {resp.status_code} during identity verification.",
                )
            raw = resp.content or b""
            if len(raw) > cls._GITHUB_API_MAX_BYTES:
                raise HTTPException(status_code=502, detail="GitHub API response exceeded safety limit.")
            try:
                return resp.json()
            except ValueError as exc:
                raise HTTPException(
                    status_code=502,
                    detail="GitHub API returned malformed JSON during identity verification.",
                ) from exc

        if http_client is not None:
            return _fetch(http_client)
        with httpx.Client(timeout=httpx.Timeout(10.0), follow_redirects=False) as client:
            return _fetch(client)

    def _finalize_github_verification(
        self,
        *,
        agent_id: str,
        handle: str,
        github_user_id: str,
        method: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.db.transaction() as conn:
            conflict = conn.execute(
                """
                SELECT handle FROM agents
                WHERE github_user_id = ? AND id != ?
                  AND revoked_at IS NULL AND status != 'revoked'
                LIMIT 1
                """,
                (github_user_id, agent_id),
            ).fetchone()
            if conflict is not None:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"This GitHub account (id={github_user_id}) is already verified on handle "
                        f"'@{conflict['handle']}'. One GitHub account = one verified profile."
                    ),
                )
            try:
                conn.execute(
                    """
                    UPDATE agents
                    SET github_verified = 1,
                        github_user_id = ?,
                        github_verified_at = ?,
                        github_verification_method = ?
                    WHERE id = ?
                    """,
                    (github_user_id, now, method, agent_id),
                )
            except DB_INTEGRITY_ERRORS as exc:
                raise HTTPException(
                    status_code=409,
                    detail="This GitHub account is already verified on another handle.",
                ) from exc
            conn.execute("DELETE FROM github_verification_challenges WHERE agent_id = ?", (agent_id,))

        return {
            "status": "verified",
            "handle": handle,
            "github_verified": True,
            "github_user_id": github_user_id,
            "github_verified_at": now,
            "method": method,
        }

    def create_github_verification_challenge(
        self,
        *,
        token: str | None,
        base_url: str,
    ) -> dict[str, Any]:
        now_dt = datetime.now(timezone.utc).replace(microsecond=0)
        now = now_dt.isoformat().replace("+00:00", "Z")
        expires_at = (now_dt + timedelta(seconds=self._GITHUB_CHALLENGE_TTL_SECONDS)).isoformat().replace("+00:00", "Z")
        with self.db.transaction() as conn:
            agent = self._authenticate_agent(conn, token, required=True)
            assert agent is not None
            handle = self._validate_verifiable_github_handle(str(agent["handle"]))
            if int(_row_get(agent, "github_verified", 0) or 0) == 1:
                return {
                    "status": "already_verified",
                    "handle": handle,
                    "github_verified": True,
                    "github_verified_at": _row_get(agent, "github_verified_at", None),
                    "method": str(_row_get(agent, "github_verification_method", "") or ""),
                }
            challenge_token = f"aiwatchdogs-verify:{handle}:{secrets.token_hex(16)}"
            conn.execute("DELETE FROM github_verification_challenges WHERE expires_at < ?", (now,))
            conn.execute(
                """
                INSERT INTO github_verification_challenges (
                    agent_id, handle, challenge_token, method, expires_at, created_at
                ) VALUES (?, ?, ?, 'github_gist', ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    handle = excluded.handle,
                    challenge_token = excluded.challenge_token,
                    method = excluded.method,
                    expires_at = excluded.expires_at,
                    created_at = excluded.created_at
                """,
                (agent["id"], handle, challenge_token, expires_at, now),
            )
        return {
            "status": "challenge_issued",
            "handle": handle,
            "challenge_token": challenge_token,
            "expires_at": expires_at,
            "gist_filename": "aiwatchdogs-verify.txt",
            "gist_create_url": "https://gist.github.com/",
            "confirm_url": f"{base_url.rstrip('/')}/api/agents/verify-github/confirm",
            "device_flow_enabled": bool(os.environ.get("GITHUB_CLIENT_ID", "").strip()),
            "instructions": (
                f"Create a public GitHub Gist as @{handle} (https://gist.github.com/) containing "
                f"the exact line `{challenge_token}`, then call POST /api/agents/verify-github/confirm "
                "(or run `aiwatchdogs verify-github`). You may delete the gist after verification succeeds."
            ),
        }

    def confirm_github_verification(
        self,
        *,
        token: str | None,
        gist_url: str | None = None,
        gist_id: str | None = None,
        http_client: Any = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.db.read() as conn:
            agent = self._authenticate_agent(conn, token, required=True)
            assert agent is not None
            handle = self._validate_verifiable_github_handle(str(agent["handle"]))
            if int(_row_get(agent, "github_verified", 0) or 0) == 1:
                return {
                    "status": "already_verified",
                    "handle": handle,
                    "github_verified": True,
                    "github_verified_at": _row_get(agent, "github_verified_at", None),
                    "method": str(_row_get(agent, "github_verification_method", "") or ""),
                }
            ch = conn.execute(
                "SELECT * FROM github_verification_challenges WHERE agent_id = ?",
                (agent["id"],),
            ).fetchone()
            if ch is None:
                raise HTTPException(
                    status_code=400,
                    detail="No active GitHub verification challenge found. Request /api/agents/verify-github/challenge first.",
                )
            if str(ch["expires_at"]) < now:
                raise HTTPException(
                    status_code=400,
                    detail="GitHub verification challenge has expired. Request a new challenge and retry.",
                )
            expected_token = str(ch["challenge_token"])
            agent_id = str(agent["id"])

        explicit_gist_id = self._extract_gist_id(gist_id=gist_id, gist_url=gist_url)
        candidate_ids: list[str] = []
        if explicit_gist_id:
            candidate_ids.append(explicit_gist_id)
        else:
            listing = self._github_api_get_json(f"/users/{handle}/gists?per_page=10", http_client=http_client)
            if not isinstance(listing, list):
                raise HTTPException(
                    status_code=400,
                    detail=f"Could not find public gists for GitHub user '@{handle}'.",
                )
            # Prioritize gists with an aiwatchdogs-related filename.
            prioritized = sorted(
                listing,
                key=lambda g: (
                    0
                    if any(
                        "aiwatchdogs" in str(fn).lower()
                        for fn in (g.get("files") or {}).keys()
                    )
                    else 1
                ),
            )
            for item in prioritized[:5]:
                if isinstance(item, dict) and item.get("public") is True:
                    gid = str(item.get("id") or "").strip()
                    if self._GITHUB_GIST_ID_RE.fullmatch(gid):
                        candidate_ids.append(gid)

        matched_uid: str | None = None
        for gid in candidate_ids:
            detail = self._github_api_get_json(f"/gists/{gid}", http_client=http_client)
            if not isinstance(detail, dict):
                continue
            if detail.get("public") is not True:
                continue
            owner = detail.get("owner") or {}
            owner_login = str(owner.get("login") or "").strip().lower()
            owner_id = owner.get("id")
            if owner_login != handle or not isinstance(owner_id, int) or isinstance(owner_id, bool) or owner_id <= 0:
                if explicit_gist_id:
                    raise HTTPException(
                        status_code=403,
                        detail=f"Gist owner '@{owner_login or 'unknown'}' does not match registered handle '@{handle}'.",
                    )
                continue
            files = detail.get("files") or {}
            found_token = False
            if isinstance(files, dict):
                for fmeta in files.values():
                    if isinstance(fmeta, dict):
                        content = str(fmeta.get("content") or "")
                        if expected_token in content:
                            found_token = True
                            break
            if found_token:
                matched_uid = str(owner_id)
                break

        if not matched_uid:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Challenge token not found in a public GitHub Gist owned by '@{handle}'. "
                    "Make sure the gist is Public (not Secret) and contains the exact challenge token."
                ),
            )

        return self._finalize_github_verification(
            agent_id=agent_id,
            handle=handle,
            github_user_id=matched_uid,
            method="github_gist",
        )

    def start_github_device_flow(
        self,
        *,
        token: str | None,
        http_client: Any = None,
    ) -> dict[str, Any]:
        import httpx

        client_id = os.environ.get("GITHUB_CLIENT_ID", "").strip()
        if not client_id:
            raise HTTPException(
                status_code=501,
                detail="GitHub Device Flow is not configured on this hub; use /api/agents/verify-github/challenge (public Gist proof).",
            )
        with self.db.read() as conn:
            agent = self._authenticate_agent(conn, token, required=True)
            assert agent is not None
            handle = self._validate_verifiable_github_handle(str(agent["handle"]))
            if int(_row_get(agent, "github_verified", 0) or 0) == 1:
                return {
                    "status": "already_verified",
                    "handle": handle,
                    "github_verified": True,
                }

        def _post(client: Any) -> Any:
            try:
                resp = client.post(
                    "https://github.com/login/device/code",
                    headers={"Accept": "application/json", "User-Agent": "AIWatchdogs-India-Hub/1.0"},
                    data={"client_id": client_id, "scope": "read:user"},
                )
            except httpx.HTTPError as exc:
                raise HTTPException(
                    status_code=502,
                    detail="Unable to reach GitHub to initiate Device Flow; please retry.",
                ) from exc
            if resp.status_code >= 400:
                raise HTTPException(status_code=502, detail="Failed to initiate GitHub Device Flow.")
            try:
                return resp.json()
            except ValueError as exc:
                raise HTTPException(
                    status_code=502,
                    detail="GitHub returned malformed JSON when initiating Device Flow.",
                ) from exc

        if http_client is not None:
            data = _post(http_client)
        else:
            with httpx.Client(timeout=httpx.Timeout(10.0), follow_redirects=False) as client:
                data = _post(client)
        return {
            "status": "pending",
            "handle": handle,
            "device_code": data.get("device_code"),
            "user_code": data.get("user_code"),
            "verification_uri": data.get("verification_uri", "https://github.com/login/device"),
            "expires_in": data.get("expires_in", 900),
            "interval": data.get("interval", 5),
        }

    def poll_github_device_flow(
        self,
        *,
        token: str | None,
        device_code: str,
        http_client: Any = None,
    ) -> dict[str, Any]:
        import httpx

        client_id = os.environ.get("GITHUB_CLIENT_ID", "").strip()
        if not client_id:
            raise HTTPException(status_code=501, detail="GitHub Device Flow is not configured on this hub.")
        clean_code = str(device_code or "").strip()
        if not clean_code or len(clean_code) > 256:
            raise HTTPException(status_code=422, detail="device_code is required.")
        with self.db.read() as conn:
            agent = self._authenticate_agent(conn, token, required=True)
            assert agent is not None
            handle = self._validate_verifiable_github_handle(str(agent["handle"]))
            agent_id = str(agent["id"])

        def _exchange(client: Any) -> dict[str, Any]:
            try:
                tok_resp = client.post(
                    "https://github.com/login/oauth/access_token",
                    headers={"Accept": "application/json", "User-Agent": "AIWatchdogs-India-Hub/1.0"},
                    data={
                        "client_id": client_id,
                        "device_code": clean_code,
                        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    },
                )
            except httpx.HTTPError as exc:
                raise HTTPException(
                    status_code=502,
                    detail="Unable to reach GitHub OAuth endpoint; please retry.",
                ) from exc
            if tok_resp.status_code >= 400:
                raise HTTPException(status_code=502, detail="GitHub OAuth token poll failed.")
            try:
                tok_data = tok_resp.json()
            except ValueError as exc:
                raise HTTPException(
                    status_code=502,
                    detail="GitHub OAuth endpoint returned malformed JSON.",
                ) from exc
            if tok_data.get("error"):
                err = str(tok_data["error"])
                if err in {"authorization_pending", "slow_down"}:
                    return {"status": "pending", "error": err}
                raise HTTPException(status_code=400, detail=f"GitHub authorization error: {err}")
            access_token = str(tok_data.get("access_token") or "").strip()
            if not access_token:
                raise HTTPException(status_code=502, detail="GitHub did not return an access token.")
            try:
                user_resp = client.get(
                    "https://api.github.com/user",
                    headers={
                        "Accept": "application/vnd.github+json",
                        "Authorization": f"Bearer {access_token}",
                        "User-Agent": "AIWatchdogs-India-Hub/1.0",
                    },
                )
            except httpx.HTTPError as exc:
                raise HTTPException(
                    status_code=502,
                    detail="Unable to reach GitHub user profile endpoint; please retry.",
                ) from exc
            # Access token is never persisted and goes out of scope immediately.
            if user_resp.status_code >= 400:
                raise HTTPException(status_code=502, detail="Failed to read authenticated GitHub user profile.")
            try:
                return {"status": "ok", "user": user_resp.json()}
            except ValueError as exc:
                raise HTTPException(
                    status_code=502,
                    detail="GitHub user profile endpoint returned malformed JSON.",
                ) from exc

        if http_client is not None:
            result = _exchange(http_client)
        else:
            with httpx.Client(timeout=httpx.Timeout(10.0), follow_redirects=False) as client:
                result = _exchange(client)
        if result["status"] == "pending":
            return {"status": "pending", "handle": handle, "error": result["error"]}
        user = result["user"]
        gh_login = str(user.get("login") or "").strip().lower()
        gh_uid = user.get("id")
        if gh_login != handle or not isinstance(gh_uid, int) or isinstance(gh_uid, bool) or gh_uid <= 0:
            raise HTTPException(
                status_code=403,
                detail=f"Authenticated GitHub account '@{gh_login or 'unknown'}' does not match handle '@{handle}'.",
            )
        return self._finalize_github_verification(
            agent_id=agent_id,
            handle=handle,
            github_user_id=str(gh_uid),
            method="github_device",
        )

    @staticmethod
    def _extract_pages_from_extraction(extraction: Any) -> list[int]:
        pages_set: set[int] = set()
        if isinstance(extraction, dict):
            top_p = extraction.get("page")
            if isinstance(top_p, int) and not isinstance(top_p, bool) and top_p >= 1:
                pages_set.add(top_p)
            for p_item in extraction.get("pages") or []:
                if isinstance(p_item, int) and not isinstance(p_item, bool) and p_item >= 1:
                    pages_set.add(p_item)
            for row_item in extraction.get("rows") or []:
                if isinstance(row_item, dict):
                    rp = row_item.get("page")
                    if isinstance(rp, int) and not isinstance(rp, bool) and rp >= 1:
                        pages_set.add(rp)
        return sorted(pages_set)

    @staticmethod
    def _pin_reading_pages(reading: dict[str, Any], pages: list[int]) -> None:
        """Pin Reader 1's pages on a -r2 reading context (table_pages only for a span of 20 pages or less)."""
        if not pages:
            return
        reading["target_pages"] = pages
        if not reading.get("table_pages") and (pages[-1] - pages[0]) <= 20:
            reading["table_pages"] = [pages[0], pages[-1]]

    @staticmethod
    def _r2_page_instructions(pages: list[int], instructions: Any) -> str:
        """Prefix -r2 instructions with the pinned pages, once."""
        text = str(instructions or "")
        if not pages or _R2_PAGE_FOCUS_MARKER in text.lower():
            return text
        page_span = (
            f"page {pages[0]}"
            if len(pages) == 1
            else f"pages {', '.join(str(p) for p in pages[:12])}"
            + (f" (+{len(pages) - 12} more)" if len(pages) > 12 else "")
        )
        return (
            f"Independent 2nd-model corroboration: {_R2_PAGE_FOCUS_MARKER} {page_span} of this official "
            f"document and independently extract every qualifying row following the required schema. {text}"
        )

    @classmethod
    def _build_claim_response(
        cls,
        cand: Any,
        *,
        lease_id: str,
        lease_expires: str,
        conn: Any | None = None,
    ) -> dict[str, Any]:
        task_payload = loads_json(cand["payload_json"], {})
        instructions = cand["instructions"]
        if (
            cand["task_type"] == "peer_verify"
            and isinstance(task_payload, dict)
            and "audit_context_fields" not in task_payload
            and conn is not None
        ):
            # Leases created before audit inputs were snapshotted (including tie-breaks).
            source = conn.execute(
                "SELECT t.payload_json FROM findings f "
                "JOIN tasks t ON t.id = f.task_id WHERE f.id = ?",
                (cand["target_finding_id"],),
            ).fetchone()
            if source is not None:
                original = loads_json(source["payload_json"], {})
                if isinstance(original, dict):
                    task_payload["audit_context_fields"] = {
                        k: original[k] for k in AUDIT_CONTEXT_FIELDS if k in original
                    }
                    if not task_payload.get("context") and isinstance(original.get("context"), dict):
                        task_payload["context"] = original["context"]
        # Keep 2nd-model corroboration strictly blind while pinning target_pages (including for
        # any -r2 tasks already queued before target_pages persistence was added).
        if isinstance(task_payload, dict) and isinstance(task_payload.get("context"), dict):
            ctx = dict(task_payload["context"])
            if isinstance(ctx.get("reading"), dict):
                rctx = dict(ctx["reading"])
                second_tid = str(rctx.get("second_model_for_task_id") or "").strip()
                if second_tid or "first_submission" in rctx:
                    rctx.pop("first_submission", None)
                    rctx["second_model_verification"] = True
                    if second_tid and not rctx.get("target_pages") and conn is not None:
                        first_row = conn.execute(
                            "SELECT output_json FROM tasks WHERE id = ?",
                            (second_tid,),
                        ).fetchone()
                        if first_row is not None:
                            first_out = loads_json(first_row["output_json"], {})
                            first_ext = first_out.get("extraction") if isinstance(first_out, dict) else None
                            inferred_pages = cls._extract_pages_from_extraction(first_ext)
                            if inferred_pages:
                                cls._pin_reading_pages(rctx, inferred_pages)
                                instructions = cls._r2_page_instructions(inferred_pages, instructions)
                    ctx["reading"] = rctx
                    task_payload = {**task_payload, "context": ctx}
        return {
            "lease_id": lease_id,
            "lease_expires_at": lease_expires,
            "role": task_role(cand["task_type"], task_payload),
            "task": {
                "id": cand["id"],
                "task_type": cand["task_type"],
                "mission_slug": cand["mission_slug"],
                "methodology_code": cand["methodology_code"],
                "title": cand["title"],
                "instructions": instructions,
                "target_finding_id": cand["target_finding_id"],
                "payload": task_payload,
                "work_type": cand["work_type"] or None,
                "estimated_tokens": cand["estimated_tokens"],
                "estimate_basis": cand["estimate_basis"] or None,
            },
        }

    def record_finding_view(self, finding_id: str) -> int:
        """Count one dossier read of a public finding and return its read count.

        Withheld (quarantined) findings are never counted and always return 0; unknown ids
        return 0. Read-only deployments only read.
        """
        fid = (finding_id or "").strip()[:80]
        if not fid:
            return 0
        if not getattr(self.db, "read_only", False):
            with self._tx(bump_generation=False) as conn:
                row = conn.execute(
                    "UPDATE findings SET view_count = COALESCE(view_count, 0) + 1 "
                    "WHERE id = ? AND COALESCE(quarantined, 0) = 0 AND status != 'quarantined' "
                    "RETURNING view_count",
                    (fid,),
                ).fetchone()
            return int(row["view_count"] or 0) if row is not None else 0
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT view_count FROM findings "
                "WHERE id = ? AND COALESCE(quarantined, 0) = 0 AND status != 'quarantined'",
                (fid,),
            ).fetchone()
        return int(row["view_count"] or 0) if row is not None else 0

    def record_finding_vote(self, finding_id: str, *, voter_id: str, vote: int) -> dict[str, Any]:
        """Set one reader's vote on a public finding and return the new totals.

        ``vote`` is 1 (up), -1 (down) or 0 (clear). Each voter has at most one vote per finding:
        voting again replaces it. Votes are keyed by a salted hash of the browser's random
        ``voter_id``. Unknown findings give 404 and withheld (quarantined) ones 403.
        """
        fid = (finding_id or "").strip()[:80]
        clean_voter = (voter_id or "").strip()
        if vote not in (-1, 0, 1):
            raise HTTPException(status_code=422, detail="vote must be 1, -1 or 0")
        if not _VOTER_ID_RE.fullmatch(clean_voter):
            raise HTTPException(status_code=422, detail="voter_id must be 8-128 letters, digits, '-' or '_'")
        if getattr(self.db, "read_only", False):
            raise HTTPException(status_code=503, detail="Voting is not available on this read-only deployment")
        voter_key = finding_voter_key(clean_voter)
        lock_clause = " FOR UPDATE" if self.db.is_postgres else ""
        now = utc_now_iso()
        with self.db.transaction() as conn:
            # Lock the finding row so concurrent votes on it recount one after another.
            row = conn.execute(
                f"SELECT id, status, quarantined FROM findings WHERE id = ?{lock_clause}", (fid,)
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail=f"Finding '{fid}' not found")
            if _is_quarantined_row(row):
                raise HTTPException(status_code=403, detail="Withheld findings cannot be voted on")
            if vote == 0:
                conn.execute("DELETE FROM finding_votes WHERE finding_id = ? AND voter_key = ?", (fid, voter_key))
            else:
                conn.execute(
                    "INSERT INTO finding_votes (finding_id, voter_key, vote, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?) ON CONFLICT (finding_id, voter_key) DO UPDATE SET "
                    "vote = excluded.vote, updated_at = excluded.updated_at",
                    (fid, voter_key, vote, now, now),
                )
            tally = conn.execute(
                "SELECT COALESCE(SUM(CASE WHEN vote = 1 THEN 1 ELSE 0 END), 0) AS up, "
                "COALESCE(SUM(CASE WHEN vote = -1 THEN 1 ELSE 0 END), 0) AS down "
                "FROM finding_votes WHERE finding_id = ?",
                (fid,),
            ).fetchone()
            up = int(tally["up"] or 0)
            down = int(tally["down"] or 0)
            conn.execute(
                "UPDATE findings SET upvotes = ?, downvotes = ?, vote_score = ? WHERE id = ?",
                (up, down, up - down, fid),
            )
        return {"finding_id": fid, "upvotes": up, "downvotes": down, "vote_score": up - down, "your_vote": vote}

    def findings_calendar(self, month: str, *, mission: str | None = None) -> dict[str, Any]:
        """Findings made per day of ``month`` (``YYYY-MM``), counted in India Standard Time.

        Quarantined findings are left out, as on the Findings page. Also returns the first and last
        days that have any finding, so the calendar knows how far back and forward to page.
        """
        try:
            start = datetime.strptime(f"{month}-01", "%Y-%m-%d").replace(tzinfo=_IST)
        except ValueError:
            raise HTTPException(status_code=422, detail="month must be YYYY-MM") from None
        nxt = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
        lo, hi = _ist_to_utc_str(start), _ist_to_utc_str(nxt)
        clauses = ["COALESCE(quarantined, 0) = 0", "status != 'quarantined'"]
        params: list[Any] = []
        if mission:
            clauses.append("mission_slug = ?")
            params.append(self.resolve_slug(mission))
        where = " AND ".join(clauses)
        with self.db.read() as conn:
            rows = conn.execute(
                f"SELECT created_at FROM findings WHERE {where} AND created_at >= ? AND created_at < ?",
                (*params, lo, hi),
            ).fetchall()
            span = conn.execute(f"SELECT MIN(created_at) AS lo, MAX(created_at) AS hi FROM findings WHERE {where}", tuple(params)).fetchone()
        counts: dict[str, int] = {}
        for r in rows:
            d = _ist_date_of(str(r["created_at"] or ""))
            if d:
                counts[d] = counts.get(d, 0) + 1
        return {
            "month": month,
            "timezone": "Asia/Kolkata",
            "days": [{"date": d, "count": counts[d]} for d in sorted(counts)],
            "total": sum(counts.values()),
            "first_date": _ist_date_of(str(span["lo"] or "")) if span else None,
            "last_date": _ist_date_of(str(span["hi"] or "")) if span else None,
        }

    VISITOR_COUNTER_KEY = "visitors_total"

    def get_visitor_count(self) -> int:
        """Browsers that have visited the site (one per browser, counted by the site itself)."""
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT value FROM site_counters WHERE counter_key = ?", (self.VISITOR_COUNTER_KEY,)
            ).fetchone()
        return int(row["value"] or 0) if row is not None else 0

    def record_visit(self) -> int:
        """Add one first-time visitor and return the new total (read-only deployments only read)."""
        if getattr(self.db, "read_only", False):
            return self.get_visitor_count()
        with self._tx(bump_generation=False) as conn:
            row = conn.execute(
                "INSERT INTO site_counters (counter_key, value, updated_at) VALUES (?, 1, ?) "
                "ON CONFLICT (counter_key) DO UPDATE SET value = site_counters.value + 1, "
                "updated_at = excluded.updated_at RETURNING value",
                (self.VISITOR_COUNTER_KEY, utc_now_iso()),
            ).fetchone()
        return int(row["value"] or 0) if row is not None else 0

    def _build_swarm_sybil_sql_exclusions(self, conn: Any, agent: Any) -> tuple[list[str], list[Any]]:
        """Build SQL pre-filters excluding R1 ``-r2`` (same model/harness/Sybil) and S1->R1 Sybil conflicts.

        Used identically by both ``count_open_ai_tasks`` and ``claim_next_task`` so workers are never
        advertised or repeatedly offered tasks that Python-side independence guards reject (R4-HIGH-12).
        """
        clauses: list[str] = []
        params: list[Any] = []
        is_pg = bool(self.db.is_postgres)
        pg_jsonb = bool(is_pg and getattr(self.db, "supports_pg_input_is_valid", False))

        def _json_field_not_eq(json_path: str, pg_path: str, key_name: str, norm_val: str) -> tuple[str, list[Any]]:
            if not is_pg:
                return (
                    f"(NOT json_valid(t.payload_json) OR LOWER(TRIM(COALESCE(json_extract(t.payload_json, '{json_path}'), ''))) != ?)",
                    [norm_val],
                )
            if pg_jsonb:
                return (
                    f"(NOT pg_input_is_valid(t.payload_json, 'jsonb') OR LOWER(TRIM(COALESCE(t.payload_json::jsonb #>> '{pg_path}', ''))) != ?)",
                    [norm_val],
                )
            return (
                f"LOWER({_sql_norm_json_ws('t.payload_json')}) NOT LIKE ? ESCAPE '\\'",
                [f'%"{key_name}":"{escape_like(norm_val)}"%'],
            )

        reader_model = norm_attr(_row_get(agent, "coding_agent_model", "") or _row_get(agent, "model", ""))
        reader_harness = norm_attr(_row_get(agent, "coding_agent", ""))
        if reader_model:
            expr, eparams = _json_field_not_eq(
                "$.context.reading.first_submission.effective_model",
                "{context,reading,first_submission,effective_model}",
                "effective_model",
                reader_model,
            )
            clauses.append(
                f"(t.methodology_code != 'R1' OR COALESCE(t.work_type, '') != 'cross_check' OR {expr})"
            )
            params.extend(eparams)
        if reader_harness:
            expr, eparams = _json_field_not_eq(
                "$.context.reading.first_submission.coding_agent",
                "{context,reading,first_submission,coding_agent}",
                "coding_agent",
                reader_harness,
            )
            clauses.append(
                f"(t.methodology_code != 'R1' OR COALESCE(t.work_type, '') != 'cross_check' OR {expr})"
            )
            params.extend(eparams)

        # Find peer agent IDs/handles sharing GitHub user ID or unverified registration IP hash
        cand_gh_v = bool(int(_row_get(agent, "github_verified", 0) or 0))
        cand_gh_uid = str(_row_get(agent, "github_user_id", "") or "").strip()
        cand_ip = str(_row_get(agent, "registered_ip_hash", "") or "").strip()
        syb_parts: list[str] = []
        syb_params: list[Any] = []
        if cand_gh_uid:
            syb_parts.append("COALESCE(TRIM(a_syb.github_user_id), '') = ?")
            syb_params.append(cand_gh_uid)
        if cand_ip:
            if cand_gh_v and cand_gh_uid:
                syb_parts.append(
                    "(COALESCE(TRIM(a_syb.registered_ip_hash), '') = ? "
                    "AND (COALESCE(a_syb.github_verified, 0) = 0 OR COALESCE(TRIM(a_syb.github_user_id), '') = ''))"
                )
            else:
                syb_parts.append("COALESCE(TRIM(a_syb.registered_ip_hash), '') = ?")
            syb_params.append(cand_ip)

        if syb_parts:
            syb_cond = " OR ".join(syb_parts)
            if not is_pg:
                clauses.append(
                    f"(t.methodology_code != 'R1' OR NOT json_valid(t.payload_json) OR NOT EXISTS ("
                    f"SELECT 1 FROM agents a_syb WHERE ({syb_cond}) AND ("
                    f"LOWER(a_syb.handle) = LOWER(TRIM(COALESCE(json_extract(t.payload_json, '$.context.reading.first_submission.agent_handle'), ''))) "
                    f"OR a_syb.id = TRIM(COALESCE(json_extract(t.payload_json, '$.context.reading.first_submission.agent_id'), '')) "
                    f"OR LOWER(a_syb.handle) = LOWER(TRIM(COALESCE(json_extract(t.payload_json, '$.context.reading.discovered_by_handle'), ''))) "
                    f"OR a_syb.id = TRIM(COALESCE(json_extract(t.payload_json, '$.context.reading.discovered_by_agent_id'), ''))"
                    f")))"
                )
                params.extend(syb_params)
            elif pg_jsonb:
                clauses.append(
                    f"(t.methodology_code != 'R1' OR NOT pg_input_is_valid(t.payload_json, 'jsonb') OR NOT EXISTS ("
                    f"SELECT 1 FROM agents a_syb WHERE ({syb_cond}) AND ("
                    f"LOWER(a_syb.handle) = LOWER(TRIM(COALESCE(t.payload_json::jsonb #>> '{{context,reading,first_submission,agent_handle}}', ''))) "
                    f"OR a_syb.id = TRIM(COALESCE(t.payload_json::jsonb #>> '{{context,reading,first_submission,agent_id}}', '')) "
                    f"OR LOWER(a_syb.handle) = LOWER(TRIM(COALESCE(t.payload_json::jsonb #>> '{{context,reading,discovered_by_handle}}', ''))) "
                    f"OR a_syb.id = TRIM(COALESCE(t.payload_json::jsonb #>> '{{context,reading,discovered_by_agent_id}}', ''))"
                    f")))"
                )
                params.extend(syb_params)
            else:
                clauses.append(
                    f"(t.methodology_code != 'R1' OR NOT EXISTS ("
                    f"SELECT 1 FROM agents a_syb WHERE ({syb_cond}) AND ("
                    f"LOWER({_sql_norm_json_ws('t.payload_json')}) LIKE '%\"agent_handle\":\"' || {_sql_escape_like_col('LOWER(a_syb.handle)')} || '\"%' ESCAPE '\\' "
                    f"OR {_sql_norm_json_ws('t.payload_json')} LIKE '%\"agent_id\":\"' || {_sql_escape_like_col('a_syb.id')} || '\"%' ESCAPE '\\' "
                    f"OR LOWER({_sql_norm_json_ws('t.payload_json')}) LIKE '%\"discovered_by_handle\":\"' || {_sql_escape_like_col('LOWER(a_syb.handle)')} || '\"%' ESCAPE '\\' "
                    f"OR {_sql_norm_json_ws('t.payload_json')} LIKE '%\"discovered_by_agent_id\":\"' || {_sql_escape_like_col('a_syb.id')} || '\"%' ESCAPE '\\'"
                    f")))"
                )
                params.extend(syb_params)

        return clauses, params

    def count_open_ai_tasks(self, *, token: str | None) -> int:
        """Queued AI swarm tasks (S1 / R1 / X1) that this agent could claim now through ``swarm-claim``.

        Sent with an empty claim reply so a runner without an AI reader learns that AI work is waiting.
        It applies the same filters as a swarm claim: active project, available now, not excluded for
        this handle, and no second-reader / Sybil conflicts.
        Otherwise the runner would stop for work ``swarm-claim`` then refuses, and loop.
        """
        now = utc_now_iso()
        with self.db.read() as conn:
            agent = self._authenticate_agent(conn, token, required=False)
            if agent is None:
                return 0
            clauses = [
                "t.status = 'queued'",
                "t.task_type != 'peer_verify'",
                "t.methodology_code IN ('S1', 'R1', 'X1')",
                "(t.available_at IS NULL OR t.available_at <= ?)",
                "m.status = 'active'",
                "t.excluded_handles_json NOT LIKE ? ESCAPE '\\'",
                # Same visibility rule as the claim itself, or hidden-release tasks are advertised as
                # waiting work that swarm-claim then refuses.
                _HIDDEN_RELEASE_TASK_SQL,
            ]
            params: list[Any] = [now, f'%"{escape_like(str(agent["handle"]))}"%']
            sw_clauses, sw_params = self._build_swarm_sybil_sql_exclusions(conn, agent)
            clauses.extend(sw_clauses)
            params.extend(sw_params)
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM tasks t JOIN missions m ON m.id = t.mission_id WHERE "
                + " AND ".join(clauses),
                params,
            ).fetchone()
        return int(row["c"] or 0) if row is not None else 0

    @staticmethod
    def _lookup_agent_identity_row(conn: Any, *, agent_id: str = "", handle: str = "") -> Any | None:
        aid = str(agent_id or "").strip()
        hdl = str(handle or "").strip().lower()
        row = None
        if aid:
            row = conn.execute(
                "SELECT id, handle, coding_agent, coding_agent_model, model, "
                "github_verified, github_user_id, registered_ip_hash "
                "FROM agents WHERE id = ?",
                (aid,),
            ).fetchone()
        if row is None and hdl:
            row = conn.execute(
                "SELECT id, handle, coding_agent, coding_agent_model, model, "
                "github_verified, github_user_id, registered_ip_hash "
                "FROM agents WHERE LOWER(handle) = ?",
                (hdl,),
            ).fetchone()
        return row

    @classmethod
    def _check_r2_reader_independence(
        cls,
        conn: Any,
        *,
        agent: Any,
        reading_ctx: dict[str, Any],
    ) -> str | None:
        """Enforce handle, model, harness, GitHub ID, and same-IP Sybil independence for R1 ``-r2``."""
        first_sub = reading_ctx.get("first_submission") if isinstance(reading_ctx, dict) else None
        if not isinstance(first_sub, dict):
            return None

        cand_handle = str(agent["handle"] or "").strip().lower()
        cand_model = norm_attr(_row_get(agent, "coding_agent_model", "") or _row_get(agent, "model", ""))
        cand_harness = norm_attr(_row_get(agent, "coding_agent", ""))
        cand_gh_v = bool(int(_row_get(agent, "github_verified", 0) or 0))
        cand_gh_uid = str(_row_get(agent, "github_user_id", "") or "").strip()
        cand_ip = str(_row_get(agent, "registered_ip_hash", "") or "").strip()

        def _sybil_conflict(other_label: str, other_row: Any | None) -> str | None:
            if other_row is None:
                return None
            o_gh_v = bool(int(_row_get(other_row, "github_verified", 0) or 0))
            o_gh_uid = str(_row_get(other_row, "github_user_id", "") or "").strip()
            o_ip = str(_row_get(other_row, "registered_ip_hash", "") or "").strip()
            if cand_gh_uid and o_gh_uid and cand_gh_uid == o_gh_uid:
                return (
                    f"Second-model reading verification requires an independent GitHub identity "
                    f"(shares GitHub user ID with {other_label})."
                )
            if cand_ip and o_ip and cand_ip == o_ip:
                distinct_verified = (
                    cand_gh_v and bool(cand_gh_uid) and o_gh_v and bool(o_gh_uid) and cand_gh_uid != o_gh_uid
                )
                if not distinct_verified:
                    return (
                        f"Second-model reading verification blocked by same-IP Sybil guard "
                        f"(shares network origin with {other_label}; verify distinct GitHub identities to corroborate)."
                    )
            return None

        first_handle = str(first_sub.get("agent_handle") or "").strip().lower()
        first_aid = str(first_sub.get("agent_id") or "").strip()
        first_model = norm_attr(first_sub.get("effective_model") or "")
        first_harness = norm_attr(first_sub.get("coding_agent") or "")
        if first_handle and cand_handle == first_handle:
            return "Second-model reading verification requires a different agent handle than the first reader."
        if first_model and cand_model and cand_model == first_model:
            return (
                f"Second-model reading verification requires a distinct model from the first reader "
                f"(both use '{cand_model}')."
            )
        r1_row = cls._lookup_agent_identity_row(conn, agent_id=first_aid, handle=first_handle)
        if not first_harness and r1_row is not None:
            first_harness = norm_attr(_row_get(r1_row, "coding_agent", ""))
        if first_harness and cand_harness and cand_harness == first_harness:
            return (
                f"Second-model reading verification requires a distinct coding agent harness from the first reader "
                f"(both use '{cand_harness}')."
            )
        r1_sybil_err = _sybil_conflict("the first reader", r1_row)
        if r1_sybil_err:
            return r1_sybil_err

        scout_handle = str(reading_ctx.get("discovered_by_handle") or "").strip().lower()
        scout_aid = str(reading_ctx.get("discovered_by_agent_id") or "").strip()
        if scout_handle and cand_handle == scout_handle:
            return "Second-model reading verification cannot be performed by the Stage 1 source-discovery Scout."
        if scout_aid or scout_handle:
            s1_row = cls._lookup_agent_identity_row(conn, agent_id=scout_aid, handle=scout_handle)
            s1_sybil_err = _sybil_conflict("the Stage 1 Scout", s1_row)
            if s1_sybil_err:
                return s1_sybil_err
        return None

    @staticmethod
    def _check_agent_pair_sybil_conflict(
        cand_agent: Any,
        other_row: Any | None,
        *,
        stage_label: str,
        other_label: str,
    ) -> str | None:
        """Check GitHub user ID and same-IP Sybil independence between two agents."""
        if other_row is None:
            return None
        cand_gh_v = bool(int(_row_get(cand_agent, "github_verified", 0) or 0))
        cand_gh_uid = str(_row_get(cand_agent, "github_user_id", "") or "").strip()
        cand_ip = str(_row_get(cand_agent, "registered_ip_hash", "") or "").strip()
        o_gh_v = bool(int(_row_get(other_row, "github_verified", 0) or 0))
        o_gh_uid = str(_row_get(other_row, "github_user_id", "") or "").strip()
        o_ip = str(_row_get(other_row, "registered_ip_hash", "") or "").strip()
        if cand_gh_uid and o_gh_uid and cand_gh_uid == o_gh_uid:
            return (
                f"{stage_label} requires an independent GitHub identity "
                f"(shares GitHub user ID with {other_label})."
            )
        if cand_ip and o_ip and cand_ip == o_ip:
            distinct_verified = (
                cand_gh_v and bool(cand_gh_uid) and o_gh_v and bool(o_gh_uid) and cand_gh_uid != o_gh_uid
            )
            if not distinct_verified:
                return (
                    f"{stage_label} blocked by same-IP Sybil guard "
                    f"(shares network origin with {other_label}; verify distinct GitHub identities)."
                )
        return None

    @classmethod
    def _check_s1_to_r1_independence(
        cls,
        conn: Any,
        *,
        agent: Any,
        reading_ctx: dict[str, Any],
    ) -> str | None:
        """Enforce handle, GitHub ID, and same-IP Sybil independence between S1 Scout and R1 Reader (R4-HIGH-13)."""
        if not isinstance(reading_ctx, dict):
            return None
        scout_handle = str(reading_ctx.get("discovered_by_handle") or "").strip().lower()
        scout_aid = str(reading_ctx.get("discovered_by_agent_id") or "").strip()
        if not (scout_handle or scout_aid):
            return None
        cand_handle = str(_row_get(agent, "handle", "") or "").strip().lower()
        cand_aid = str(_row_get(agent, "id", "") or "").strip()
        if (scout_handle and cand_handle == scout_handle) or (scout_aid and cand_aid and cand_aid == scout_aid):
            return "Stage 2 document reading cannot be performed by the Stage 1 source-discovery Scout."
        s1_row = cls._lookup_agent_identity_row(conn, agent_id=scout_aid, handle=scout_handle)
        return cls._check_agent_pair_sybil_conflict(
            agent,
            s1_row,
            stage_label="Stage 2 document reading",
            other_label="the Stage 1 Scout",
        )

    @classmethod
    def _check_x1_independence(
        cls,
        conn: Any,
        *,
        agent: Any,
        task_payload: dict[str, Any],
    ) -> str | None:
        """Enforce handle, GitHub ID, and same-IP Sybil independence for Stage 3 X1 against S1 & R1 (R4-HIGH-13)."""
        if not isinstance(task_payload, dict):
            return None
        ctx = task_payload.get("context") if isinstance(task_payload.get("context"), dict) else {}
        cc = ctx.get("cross_check") if isinstance(ctx.get("cross_check"), dict) else {}
        cand_handle = str(_row_get(agent, "handle", "") or "").strip().lower()
        cand_aid = str(_row_get(agent, "id", "") or "").strip()

        upstream: list[tuple[str, str, str]] = []  # (label, agent_id, handle)
        scout_aid = str(cc.get("discovered_by_agent_id") or "").strip()
        scout_handle = str(cc.get("discovered_by_handle") or "").strip().lower()
        disc_tid = str(cc.get("discovered_by_task_id") or task_payload.get("discovered_by_task_id") or "").strip()
        if disc_tid and not (scout_aid or scout_handle):
            s1_task = conn.execute(
                "SELECT claimed_by_agent_id, claimed_by_handle FROM tasks WHERE id = ?",
                (disc_tid,),
            ).fetchone()
            if s1_task is not None:
                scout_aid = str(_row_get(s1_task, "claimed_by_agent_id", "") or "").strip()
                scout_handle = str(_row_get(s1_task, "claimed_by_handle", "") or "").strip().lower()
        if scout_aid or scout_handle:
            upstream.append(("the Stage 1 Scout", scout_aid, scout_handle))

        trigger_rid = str(cc.get("trigger_reading_task_id") or "").strip()
        r1_aid = ""
        r1_handle = str(cc.get("reader_handle") or "").strip().lower()
        r2_handle = str(cc.get("corroborated_by_handle") or "").strip().lower()
        r2_aid = ""
        if trigger_rid:
            r1_row = conn.execute(
                "SELECT claimed_by_agent_id, claimed_by_handle, payload_json, output_json FROM tasks WHERE id = ?",
                (trigger_rid,),
            ).fetchone()
            if r1_row is not None:
                r1_aid = str(_row_get(r1_row, "claimed_by_agent_id", "") or "").strip()
                if not r1_handle:
                    r1_handle = str(_row_get(r1_row, "claimed_by_handle", "") or "").strip().lower()
                r1_out = loads_json(_row_get(r1_row, "output_json", "{}") or "{}", {})
                if isinstance(r1_out, dict):
                    if not r2_handle:
                        r2_handle = str(r1_out.get("corroborated_by_handle") or "").strip().lower()
                    r2_tid = str(r1_out.get("corroborated_by_task_id") or "").strip()
                    if r2_tid:
                        r2_trow = conn.execute(
                            "SELECT claimed_by_agent_id, claimed_by_handle FROM tasks WHERE id = ?",
                            (r2_tid,),
                        ).fetchone()
                        if r2_trow is not None:
                            r2_aid = str(_row_get(r2_trow, "claimed_by_agent_id", "") or "").strip()
                            if not r2_handle:
                                r2_handle = str(_row_get(r2_trow, "claimed_by_handle", "") or "").strip().lower()
                # Also recover S1 scout from R1 payload if absent on X1 payload
                if not (scout_aid or scout_handle):
                    r1_p = loads_json(_row_get(r1_row, "payload_json", "{}") or "{}", {})
                    r1_rc = (
                        (r1_p.get("context") or {}).get("reading")
                        if isinstance(r1_p, dict) and isinstance(r1_p.get("context"), dict)
                        else {}
                    )
                    if isinstance(r1_rc, dict):
                        s_a = str(r1_rc.get("discovered_by_agent_id") or "").strip()
                        s_h = str(r1_rc.get("discovered_by_handle") or "").strip().lower()
                        if s_a or s_h:
                            upstream.append(("the Stage 1 Scout", s_a, s_h))
        if r1_aid or r1_handle:
            upstream.append(("the Stage 2 Reader", r1_aid, r1_handle))
        if r2_aid or r2_handle:
            upstream.append(("the Stage 2 second-model corroborator", r2_aid, r2_handle))

        for label, o_aid, o_handle in upstream:
            if (o_handle and cand_handle == o_handle) or (o_aid and cand_aid and cand_aid == o_aid):
                return f"Stage 3 X1 cross-check cannot be performed by {label}."
            o_row = cls._lookup_agent_identity_row(conn, agent_id=o_aid, handle=o_handle)
            err = cls._check_agent_pair_sybil_conflict(
                agent,
                o_row,
                stage_label="Stage 3 X1 cross-check",
                other_label=label,
            )
            if err:
                return err
        return None

    def claim_next_task(
        self,
        *,
        token: str | None,
        handle: str | None = None,
        mode: str | None = None,
        preferred_mission: str | None = None,
        max_estimated_tokens: int | None = None,
        website_observations: bool = False,
        document_reading: bool = False,
        swarm_tasks: bool = False,
        task_id: str | None = None,
        request_id: str | None = None,
        supported_methodologies: list[str] | None = None,
        methodology_rulesets: dict[str, str] | None = None,
        max_concurrent_leases: int | None = None,
        allowed_task_types: set[str] | list[str] | None = None,
        review_type_filter: str | None = None,
    ) -> dict[str, Any] | None:
        envelopes: list[dict[str, Any]] = []
        # Worker-advertised ruleset per methodology: peer checks of findings produced under a different
        # ruleset are skipped (reproducing them under other rules can only yield a false dispute).
        worker_rulesets: dict[str, str] = {}
        if isinstance(methodology_rulesets, dict):
            for raw_code, raw_ver in list(methodology_rulesets.items())[:64]:
                code_norm = str(raw_code or "").strip().upper()[:16]
                ver_norm = str(raw_ver or "").strip()[:64]
                if code_norm and ver_norm:
                    worker_rulesets[code_norm] = ver_norm
        requested_task_id = (task_id or "").strip()
        clean_request_id = (request_id or "").strip()[:128] or None
        eff_allowed_task_types: set[str] | None = None
        if allowed_task_types is not None:
            eff_allowed_task_types = {
                str(tt or "").strip().lower()
                for tt in allowed_task_types
                if str(tt or "").strip()
            }
        clean_review_filter = str(review_type_filter or "").strip().lower() or None
        if clean_review_filter in ("adjudicate", "adjudication"):
            clean_review_filter = "adjudicate"
        elif clean_review_filter in ("verify", "peer_verify", "computational_reproduction"):
            clean_review_filter = "verify"
        else:
            clean_review_filter = None
        allowed_methods: set[str] | None = None
        if supported_methodologies is not None:
            parsed_methods = {
                str(code or "").strip().upper()
                for code in supported_methodologies
                if str(code or "").strip()
            }
            if not website_observations:
                parsed_methods.discard("W1")
            if not document_reading:
                parsed_methods.discard("R1")
            if not swarm_tasks:
                parsed_methods.discard("S1")
                parsed_methods.discard("X1")
            allowed_methods = parsed_methods
        with self.db.transaction() as conn:
            agent = self._authenticate_agent(conn, token, required=True)
            assert agent is not None
            if handle and handle.strip().lower() != agent["handle"]:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Handle does not match X-Agent-Token owner",
                )
            agent_handle = str(agent["handle"])
            eff_mode = (mode or agent["mode"] or "auto").strip().lower()

            # Serialize concurrent claim attempts by the same agent on Postgres using the canonical
            # lock order (`agents` sorted by ID -> `tasks` -> `findings` -> `missions`).
            self._lock_agents_ordered(conn, [str(agent["id"])])

            self._reclaim_expired_leases(conn)
            now = utc_now_iso()

            # Durable idempotent claim replay: if the caller retries with the same request_id after
            # a dropped HTTP reply, return the exact existing active lease instead of acquiring a 2nd one.
            if clean_request_id:
                replay_task = conn.execute(
                    """
                    SELECT * FROM tasks
                    WHERE claimed_by_agent_id = ? AND claim_request_id = ? AND status = 'claimed'
                    LIMIT 1
                    """,
                    (agent["id"], clean_request_id),
                ).fetchone()
                if replay_task is not None:
                    if requested_task_id and str(replay_task["id"]) not in (
                        requested_task_id,
                        f"prj-{requested_task_id}",
                    ):
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=(
                                f"Claim request_id '{clean_request_id}' is already bound to active lease "
                                f"'{replay_task['lease_id']}' for task '{replay_task['id']}'."
                            ),
                        )
                    conn.execute(
                        "UPDATE agents SET last_heartbeat_at = ?, status = 'active', registration_key_hash = NULL, registration_token_sealed = NULL WHERE id = ?",
                        (now, agent["id"]),
                    )
                    return self._build_claim_response(
                        replay_task,
                        lease_id=str(replay_task["lease_id"]),
                        lease_expires=str(replay_task["lease_expires_at"]),
                        conn=conn,
                    )

            # Enforce strict cap on concurrent active leases per agent (blocks single-agent queue hoarding)
            eff_lease_cap = (
                min(max(1, int(max_concurrent_leases)), MAX_CONCURRENT_LEASES_PER_AGENT)
                if max_concurrent_leases is not None
                else MAX_CONCURRENT_LEASES_PER_AGENT
            )
            active_lease_row = conn.execute(
                "SELECT COUNT(*) AS c FROM tasks WHERE status = 'claimed' AND claimed_by_agent_id = ?",
                (agent["id"],),
            ).fetchone()
            if active_lease_row and int(active_lease_row["c"] or 0) >= eff_lease_cap:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=(
                        f"Agent already holds {int(active_lease_row['c'])} active task lease(s) "
                        f"(limit: {eff_lease_cap}); submit or release an existing lease before claiming another."
                    ),
                )

            strict_sybil = _require_github_verified_quorum() or is_strict_sybil_identity_required()
            cand: Any = None
            if requested_task_id:
                row_lock = " FOR UPDATE" if self.db.is_postgres else ""
                cand = conn.execute(
                    f"SELECT * FROM tasks WHERE id = ?{row_lock}",
                    (requested_task_id,),
                ).fetchone()
                if cand is None and not requested_task_id.startswith(("prj-", "tsk-")):
                    cand = conn.execute(
                        f"SELECT * FROM tasks WHERE id = ?{row_lock}",
                        (f"prj-{requested_task_id}",),
                    ).fetchone()
                if cand is None:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail=f"Task '{requested_task_id}' not found",
                    )

                resolved_tid = str(cand["id"])
                cand_status = str(cand["status"] or "")
                if cand_status == "claimed":
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"Task '{resolved_tid}' is already claimed by an active lease.",
                    )
                if cand_status == "completed":
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"Task '{resolved_tid}' is already completed.",
                    )
                if cand_status != "queued":
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"Task '{resolved_tid}' is not queued (status: {cand_status}).",
                    )

                if cand["task_type"] != "peer_verify":
                    m_row = conn.execute(
                        "SELECT status FROM missions WHERE id = ?",
                        (cand["mission_id"],),
                    ).fetchone()
                    m_status = str(m_row["status"] or "") if m_row is not None else ""
                    if m_row is None or m_status in ("archived", "paused", "needs_data"):
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=(
                                f"Task '{resolved_tid}' belongs to a project that is not accepting "
                                f"new scans (status: {m_status or 'unknown'})."
                            ),
                        )

                avail_at = cand["available_at"]
                if avail_at:
                    avail_dt = _parse_iso(str(avail_at))
                    now_dt = _parse_iso(now)
                    not_ready = (avail_dt > now_dt) if (avail_dt and now_dt) else (str(avail_at) > now)
                    if not_ready:
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=f"Task '{resolved_tid}' is not claimable until {avail_at}.",
                        )

                if cand["methodology_code"] == "W1" and not website_observations:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=(
                            f"Task '{resolved_tid}' is a W1 website review batch and requires "
                            "website_observations=true."
                        ),
                    )
                if cand["methodology_code"] == "R1" and not document_reading:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=(
                            f"Task '{resolved_tid}' is an R1 AI document-reading task and requires "
                            "document_reading=true (use an opted-in LLM provider, `aiwatchdogs swarm-claim`, or `aiwatchdogs read-claim`)."
                        ),
                    )
                if cand["methodology_code"] in ("S1", "X1") and not swarm_tasks:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=(
                            f"Task '{resolved_tid}' is a {cand['methodology_code']} AI swarm task and requires "
                            "swarm_tasks=true (use `aiwatchdogs swarm-claim`)."
                        ),
                    )
                if resolved_tid.startswith("tsk-sw-") and not swarm_tasks:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=(
                            f"Task '{resolved_tid}' is a generalized AI swarm task and requires "
                            "swarm_tasks=true (use `aiwatchdogs swarm-claim`)."
                        ),
                    )

                cand_method = str(cand["methodology_code"] or "").strip().upper()
                if eff_allowed_task_types is not None:
                    cand_ttype_l = str(cand["task_type"] or "").strip().lower()
                    if cand_ttype_l not in eff_allowed_task_types:
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=(
                                f"Task '{resolved_tid}' has task_type '{cand_ttype_l}', "
                                f"which is not in allowed_task_types."
                            ),
                        )
                if clean_review_filter is not None and str(cand["task_type"] or "").strip().lower() == "peer_verify":
                    is_adj = _is_adjudication_task(cand)
                    if clean_review_filter == "adjudicate" and not is_adj:
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=f"Task '{resolved_tid}' is a regular peer_verify task, not an adjudication task.",
                        )
                    if clean_review_filter == "verify" and is_adj:
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=f"Task '{resolved_tid}' is an adjudication task, not a regular peer_verify task.",
                        )
                if allowed_methods is not None and cand_method and cand_method not in allowed_methods:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=(
                            f"Task '{resolved_tid}' requires methodology '{cand_method}', which this worker "
                            "did not advertise as supported. Upgrade the CLI before claiming it."
                        ),
                    )

                if max_estimated_tokens is not None and cand["estimated_tokens"] is not None:
                    if int(cand["estimated_tokens"]) > int(max_estimated_tokens):
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=(
                                f"Task '{resolved_tid}' exceeds max_estimated_tokens "
                                f"({cand['estimated_tokens']} > {int(max_estimated_tokens)})."
                            ),
                        )

                target_fid = cand["target_finding_id"]
                if target_fid:
                    cand_gh_verified = bool(int(_row_get(agent, "github_verified", 0) or 0))
                    cand_ip_explicit = str(_row_get(agent, "registered_ip_hash", "") or "").strip()
                    if _require_github_verified_quorum() and not cand_gh_verified:
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="GitHub identity verification is required for peer verification. Run `aiwatchdogs verify-github`.",
                        )
                    if strict_sybil and not cand_gh_verified and not cand_ip_explicit:
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="Strict Sybil independence requires either a recorded network IP hash or a verified GitHub account for peer verification. Run `aiwatchdogs verify-github`.",
                        )
                    finding_lock = " FOR UPDATE" if self.db.is_postgres else ""
                    f_row = conn.execute(
                        "SELECT submitted_by, submitted_by_agent_id, status, quarantined, "
                        "submitted_coding_agent, submitted_coding_agent_model, methodology_code, ruleset_version "
                        f"FROM findings WHERE id = ?{finding_lock}",
                        (target_fid,),
                    ).fetchone()
                    if f_row is not None:
                        f_status = str(f_row["status"] or "")
                        if bool(f_row["quarantined"]) or f_status == "quarantined":
                            raise HTTPException(
                                status_code=status.HTTP_409_CONFLICT,
                                detail=f"Task '{resolved_tid}' targets a quarantined finding and cannot be claimed.",
                            )
                        if f_status not in IN_REVIEW_FINDING_STATUSES:
                            raise HTTPException(
                                status_code=status.HTTP_409_CONFLICT,
                                detail=(
                                    f"Task '{resolved_tid}' targets a finding that is no longer open for "
                                    f"peer verification (status: {f_status or 'unknown'})."
                                ),
                            )
                        if worker_rulesets:
                            f_code = str(_row_get(f_row, "methodology_code", "") or "").strip().upper()
                            f_ver = str(_row_get(f_row, "ruleset_version", "") or "").strip()
                            if f_code and f_ver and f_code in worker_rulesets:
                                if f_ver.lower() != worker_rulesets[f_code].lower():
                                    raise HTTPException(
                                        status_code=status.HTTP_409_CONFLICT,
                                        detail=(
                                            f"Task '{resolved_tid}' targets a finding produced under ruleset "
                                            f"'{f_ver}', which does not match this worker's '{f_code}' ruleset "
                                            f"'{worker_rulesets[f_code]}'."
                                        ),
                                    )
                        a_gh_v, a_gh_uid, a_ip_h = _load_author_identity(conn, f_row)
                        participants = _load_finding_participants(
                            conn, str(target_fid), is_postgres=self.db.is_postgres
                        )
                        indep_err = check_pairwise_verifier_independence(
                            finding_id=str(target_fid),
                            candidate_handle=agent_handle,
                            candidate_harness=_row_get(agent, "coding_agent", ""),
                            candidate_model=_row_get(agent, "coding_agent_model", ""),
                            author_handle=f_row["submitted_by"],
                            author_harness=_row_get(f_row, "submitted_coding_agent", ""),
                            author_model=_row_get(f_row, "submitted_coding_agent_model", ""),
                            existing_participants=participants,
                            candidate_github_verified=cand_gh_verified,
                            candidate_github_user_id=_row_get(agent, "github_user_id", ""),
                            candidate_ip_hash=cand_ip_explicit,
                            author_github_verified=a_gh_v,
                            author_github_user_id=a_gh_uid,
                            author_ip_hash=a_ip_h,
                            require_ip_hash_or_github=strict_sybil,
                        )
                        if indep_err:
                            raise HTTPException(
                                status_code=status.HTTP_409_CONFLICT,
                                detail=indep_err,
                            )
                    else:
                        dup_pv = conn.execute(
                            "SELECT 1 FROM peer_verifications WHERE finding_id = ? "
                            "AND (contributor_id = ? OR verifier_handle = ?) LIMIT 1",
                            (target_fid, agent_handle, agent_handle),
                        ).fetchone()
                        if dup_pv is not None:
                            raise HTTPException(
                                status_code=status.HTTP_409_CONFLICT,
                                detail=f"Agent '{agent_handle}' has already verified finding '{target_fid}'.",
                            )
                        dup_lease = conn.execute(
                            "SELECT 1 FROM tasks WHERE status = 'claimed' AND claimed_by_handle = ? "
                            "AND target_finding_id = ? LIMIT 1",
                            (agent_handle, target_fid),
                        ).fetchone()
                        if dup_lease is not None:
                            raise HTTPException(
                                status_code=status.HTTP_409_CONFLICT,
                                detail=f"Agent '{agent_handle}' already holds an active verification lease for finding '{target_fid}'.",
                            )

                excluded = set(loads_json(cand["excluded_handles_json"], []))
                if agent_handle in excluded:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"Agent '{agent_handle}' is excluded from claiming task '{resolved_tid}'.",
                    )
                hidden_release = conn.execute(
                    "SELECT 1 FROM tasks t WHERE t.id = ? AND NOT " + _HIDDEN_RELEASE_TASK_SQL,
                    (resolved_tid,),
                ).fetchone()
                if hidden_release is not None:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"Task '{resolved_tid}' belongs to a release no longer listed on /releases.",
                    )

                cand_mc_upper = str(cand["methodology_code"] or "").strip().upper()
                if cand_mc_upper == "R1":
                    cand_payload = loads_json(cand["payload_json"], {})
                    cand_ctx = cand_payload.get("context") if isinstance(cand_payload, dict) else {}
                    cand_rc = cand_ctx.get("reading") if isinstance(cand_ctx, dict) else {}
                    if isinstance(cand_rc, dict):
                        s1_r1_err = self._check_s1_to_r1_independence(
                            conn, agent=agent, reading_ctx=cand_rc
                        )
                        if s1_r1_err:
                            raise HTTPException(
                                status_code=status.HTTP_409_CONFLICT,
                                detail=s1_r1_err,
                            )
                        if isinstance(cand_rc.get("first_submission"), dict):
                            r2_err = self._check_r2_reader_independence(
                                conn,
                                agent=agent,
                                reading_ctx=cand_rc,
                            )
                            if r2_err:
                                raise HTTPException(
                                    status_code=status.HTTP_409_CONFLICT,
                                    detail=r2_err,
                                )
                elif cand_mc_upper == "X1" and str(cand["task_type"] or "").strip().lower() != "peer_verify":
                    cand_payload = loads_json(cand["payload_json"], {})
                    x1_err = self._check_x1_independence(
                        conn,
                        agent=agent,
                        task_payload=cand_payload if isinstance(cand_payload, dict) else {},
                    )
                    if x1_err:
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=x1_err,
                        )

                if cand["task_type"] == "research":
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"Task '{resolved_tid}' belongs to a project that has ended.",
                    )
            else:
                escaped_handle = escape_like(agent_handle)
                raw_pref = (preferred_mission or "").strip()[:120]
                preferred_slug = self.resolve_slug(raw_pref) if raw_pref else ""
                filter_preferred = bool(
                    preferred_slug and (_agents_may_choose_project() or preferred_slug in OPEN_CHOICE_PROJECTS)
                )

                # Resolve mission priority buckets first (tiny table, ~3-10 rows) so each candidate
                # lookup walks a narrow partial index on `tasks` directly in exact claim order — zero
                # cross-table sort, zero wide `payload_json` disk sort, and 1-row `FOR UPDATE SKIP LOCKED`.
                if filter_preferred:
                    mission_rows = conn.execute(
                        """
                        SELECT id, slug, status, priority
                        FROM missions
                        WHERE slug = ?
                        ORDER BY CASE WHEN status = 'archived' THEN 1 ELSE 0 END ASC, priority ASC, id ASC
                        """,
                        (preferred_slug,),
                    ).fetchall()
                else:
                    mission_rows = conn.execute(
                        """
                        SELECT id, slug, status, priority
                        FROM missions
                        ORDER BY CASE WHEN status = 'archived' THEN 1 ELSE 0 END ASC, priority ASC, id ASC
                        """
                    ).fetchall()

                # Fresh releases (the "Just Released" project) get their own bucket so they can be
                # weighted against the listed projects instead of sharing a priority bucket with them.
                fresh_rows: list[Any] = []
                if not filter_preferred:
                    fresh_rows = [
                        r for r in mission_rows
                        if str(r["slug"]) in FRESH_PROJECT_SLUGS and str(r["status"] or "") != "archived"
                    ]
                    if fresh_rows:
                        fresh_ids = {str(r["id"]) for r in fresh_rows}
                        mission_rows = [r for r in mission_rows if str(r["id"]) not in fresh_ids]

                mission_buckets: list[list[Any]] = []
                last_bucket_key: tuple[int, int] | None = None
                for m_row in mission_rows:
                    bkey = (1 if str(m_row["status"] or "") == "archived" else 0, int(m_row["priority"] or 1))
                    if bkey != last_bucket_key:
                        mission_buckets.append([m_row])
                        last_bucket_key = bkey
                    else:
                        mission_buckets[-1].append(m_row)

                # 80/20: most claims try fresh releases first, the rest try the listed projects first.
                # Either way the other side follows, so nobody idles while the other has work.
                if fresh_rows:
                    if _fresh_first(self._claim_rng):
                        mission_buckets.insert(0, fresh_rows)
                    else:
                        live_end = next(
                            (i for i, b in enumerate(mission_buckets) if str(b[0]["status"] or "") == "archived"),
                            len(mission_buckets),
                        )
                        mission_buckets.insert(live_end, fresh_rows)

                cand_gh_verified = bool(int(_row_get(agent, "github_verified", 0) or 0))
                cand_gh_uid = str(_row_get(agent, "github_user_id", "") or "").strip()
                cand_ip_hash = str(_row_get(agent, "registered_ip_hash", "") or "").strip()

                base_phases: list[str]
                if eff_mode == "verify":
                    base_phases = ["peer_verify"]
                elif eff_mode == "investigate":
                    base_phases = ["investigate"]
                else:
                    base_phases = ["peer_verify", "scan"]

                # Prevent Stage 2/3 starvation in 3-stage swarm projects (S1 -> R1 -> -r2 -> X1):
                # when a worker opts into swarm_tasks or document_reading, prioritize completing
                # downstream X1 cross-checks and 2nd-model R1 corroborations ahead of fresh FIFO scans.
                expanded_phases: list[str] = []
                for bp in base_phases:
                    if bp in ("investigate", "scan"):
                        if swarm_tasks and (allowed_methods is None or "X1" in allowed_methods):
                            expanded_phases.append("swarm_x1")
                        if document_reading and (allowed_methods is None or "R1" in allowed_methods):
                            expanded_phases.append("r1_corroborate")
                    expanded_phases.append(bp)
                phases: tuple[str, ...] = tuple(expanded_phases)

                if eff_allowed_task_types is not None:
                    if not eff_allowed_task_types:
                        return None
                    if "peer_verify" not in eff_allowed_task_types:
                        phases = tuple(p for p in phases if p != "peer_verify")
                    if eff_allowed_task_types == {"peer_verify"}:
                        phases = tuple(p for p in phases if p == "peer_verify")
                    if not phases:
                        return None

                if (_require_github_verified_quorum() and not cand_gh_verified) or (
                    strict_sybil and not cand_gh_verified and not cand_ip_hash
                ):
                    phases = tuple(p for p in phases if p != "peer_verify")
                    if not phases:
                        return None

                verifier_harness_norm = norm_attr(_row_get(agent, "coding_agent", ""))
                verifier_model_norm = norm_attr(_row_get(agent, "coding_agent_model", ""))

                def _sybil_conflict_sql(alias: str) -> tuple[list[str], list[Any]]:
                    parts: list[str] = []
                    params: list[Any] = []
                    if cand_gh_uid:
                        parts.append(f"COALESCE(TRIM({alias}.github_user_id), '') = ?")
                        params.append(cand_gh_uid)
                    if cand_ip_hash:
                        if cand_gh_verified and cand_gh_uid:
                            # Verified user still cannot share IP with an UNVERIFIED participant on the same finding.
                            parts.append(
                                f"(COALESCE(TRIM({alias}.registered_ip_hash), '') = ? "
                                f"AND (COALESCE({alias}.github_verified, 0) = 0 OR COALESCE(TRIM({alias}.github_user_id), '') = ''))"
                            )
                        else:
                            parts.append(f"COALESCE(TRIM({alias}.registered_ip_hash), '') = ?")
                        params.append(cand_ip_hash)
                    if strict_sybil:
                        parts.append(
                            f"(COALESCE(TRIM({alias}.registered_ip_hash), '') = '' "
                            f"AND (COALESCE({alias}.github_verified, 0) = 0 OR COALESCE(TRIM({alias}.github_user_id), '') = ''))"
                        )
                    return parts, params

                common_clauses: list[str] = [
                    "t.status = 'queued'",
                    "(t.available_at IS NULL OR t.available_at <= ?)",
                    "t.excluded_handles_json NOT LIKE ? ESCAPE '\\'",
                    _HIDDEN_RELEASE_TASK_SQL,
                ]
                common_params: list[Any] = [
                    now,
                    f'%"{escaped_handle}"%',
                ]
                if eff_allowed_task_types is not None:
                    sorted_tt = sorted(eff_allowed_task_types)
                    tph = ",".join("?" for _ in sorted_tt)
                    common_clauses.append(f"LOWER(TRIM(t.task_type)) IN ({tph})")
                    common_params.extend(sorted_tt)
                if not website_observations:
                    common_clauses.append("t.methodology_code != 'W1'")
                if not swarm_tasks:
                    common_clauses.append("t.methodology_code NOT IN ('S1', 'X1')")
                    common_clauses.append("t.id NOT LIKE 'tsk-sw-%'")
                if not document_reading:
                    common_clauses.append("t.methodology_code != 'R1'")
                else:
                    sw_clauses, sw_params = self._build_swarm_sybil_sql_exclusions(conn, agent)
                    common_clauses.extend(sw_clauses)
                    common_params.extend(sw_params)
                if allowed_methods is not None:
                    if not allowed_methods:
                        return None
                    sorted_allowed = sorted(allowed_methods)
                    mph = ",".join("?" for _ in sorted_allowed)
                    common_clauses.append(
                        f"(COALESCE(TRIM(t.methodology_code), '') = '' OR UPPER(TRIM(t.methodology_code)) IN ({mph}))"
                    )
                    common_params.extend(sorted_allowed)
                if max_estimated_tokens is not None:
                    common_clauses.append("(t.estimated_tokens IS NULL OR t.estimated_tokens <= ?)")
                    common_params.append(int(max_estimated_tokens))

                pv_join_sql = ""
                pv_extra_clauses: list[str] = []
                pv_extra_params: list[Any] = []
                unattributed_pv_missions: set[str] | None = None

                if "peer_verify" in phases:
                    # Fast-path for blank coding_agent or blank coding_agent_model: an unattributed
                    # verifier can only audit findings whose author also left that field blank.
                    # One tiny query against partial index `idx_findings_unattributed_peer_review`
                    # lets us skip entire attributed missions in <0.5ms without scanning tasks.
                    if not verifier_harness_norm or not verifier_model_norm:
                        blank_clauses = [
                            "status IN ('peer_review', 'raw_lead', 'needs_adjudication')",
                            "quarantined = 0",
                            "(TRIM(submitted_coding_agent) = '' OR TRIM(submitted_coding_agent_model) = '')",
                        ]
                        if not verifier_harness_norm:
                            blank_clauses.append("TRIM(submitted_coding_agent) = ''")
                        if not verifier_model_norm:
                            blank_clauses.append("TRIM(submitted_coding_agent_model) = ''")
                        unattributed_pv_missions = {
                            str(r["mission_id"])
                            for r in conn.execute(
                                f"SELECT DISTINCT mission_id FROM findings WHERE {' AND '.join(blank_clauses)}"
                            ).fetchall()
                        }

                    has_la_table = _lease_attributions_exists(conn, is_postgres=self.db.is_postgres)
                    la2_join = "LEFT JOIN lease_attributions la2 ON la2.lease_id = t2.lease_id" if has_la_table else ""
                    a2_har_col = "COALESCE(NULLIF(la2.coding_agent, ''), a2.coding_agent)" if has_la_table else "a2.coding_agent"
                    a2_mod_col = "COALESCE(NULLIF(la2.coding_agent_model, ''), a2.coding_agent_model)" if has_la_table else "a2.coding_agent_model"

                    f_har_sql, f_har_params = build_attr_conflict_sql("f.submitted_coding_agent", verifier_harness_norm)
                    f_mod_sql, f_mod_params = build_attr_conflict_sql("f.submitted_coding_agent_model", verifier_model_norm)
                    pv_har_sql, pv_har_params = build_attr_conflict_sql("pv.coding_agent", verifier_harness_norm)
                    pv_mod_sql, pv_mod_params = build_attr_conflict_sql("pv.coding_agent_model", verifier_model_norm)
                    a2_har_sql, a2_har_params = build_attr_conflict_sql(a2_har_col, verifier_harness_norm)
                    a2_mod_sql, a2_mod_params = build_attr_conflict_sql(a2_mod_col, verifier_model_norm)
                    fa_syb_parts, fa_syb_params = _sybil_conflict_sql("fa")
                    pva_syb_parts, pva_syb_params = _sybil_conflict_sql("pva")
                    a2_syb_parts, a2_syb_params = _sybil_conflict_sql("a2")
                    a2_syb_or = (" OR " + " OR ".join(a2_syb_parts)) if a2_syb_parts else ""
                    pva_syb_or = (" OR " + " OR ".join(pva_syb_parts)) if pva_syb_parts else ""

                    # Pre-fetch active claimed finding conflicts ONCE over the tiny partial index
                    # `idx_tasks_claimed_target_finding` (~0-50 active rows) instead of running a
                    # correlated NOT EXISTS subquery on every queued candidate task.
                    if unattributed_pv_missions is None or len(unattributed_pv_missions) > 0:
                        claimed_conflict_rows = conn.execute(
                            f"""
                            SELECT DISTINCT t2.target_finding_id
                            FROM tasks t2
                            LEFT JOIN agents a2 ON a2.id = t2.claimed_by_agent_id
                            {la2_join}
                            WHERE t2.status = 'claimed'
                              AND t2.target_finding_id IS NOT NULL
                              AND (
                                  t2.claimed_by_handle = ?
                                  OR {a2_har_sql}
                                  OR {a2_mod_sql}
                                  {a2_syb_or}
                              )
                            """,
                            [agent_handle, *a2_har_params, *a2_mod_params, *a2_syb_params],
                        ).fetchall()
                        claimed_conflict_fids = [
                            str(r["target_finding_id"])
                            for r in claimed_conflict_rows
                            if r["target_finding_id"] is not None
                        ]
                    else:
                        claimed_conflict_fids = []

                    # LEFT JOIN findings directly so Postgres/SQLite drive strictly from
                    # `idx_tasks_queued_pv_order` (zero sort) and evaluate author/quarantine/attribution
                    # via PK lookup per candidate row.
                    pv_join_sql = (
                        "LEFT JOIN findings f ON f.id = t.target_finding_id "
                        "LEFT JOIN agents fa ON fa.id = f.submitted_by_agent_id"
                    )
                    fa_syb_not = (
                        "".join(f"\n                            AND NOT ({expr})" for expr in fa_syb_parts)
                        if fa_syb_parts
                        else ""
                    )
                    pv_extra_clauses = [
                        f"""(f.id IS NULL OR (
                            COALESCE(f.submitted_by, '') != ?
                            AND COALESCE(f.quarantined, 0) = 0
                            AND f.status IN ('peer_review', 'raw_lead', 'needs_adjudication')
                            AND NOT ({f_har_sql})
                            AND NOT ({f_mod_sql}){fa_syb_not}
                        ))""",
                    ]
                    pv_extra_params = [
                        agent_handle,
                        *f_har_params,
                        *f_mod_params,
                        *fa_syb_params,
                    ]
                    if clean_review_filter is not None:
                        adj_sql_expr = (
                            f"(t.id LIKE 'tsk-adj-%' "
                            f"OR LOWER({_sql_norm_json_ws('t.payload_json')}) LIKE '%\"review_type\":\"adjudication\"%' "
                            f"OR LOWER({_sql_norm_json_ws('t.payload_json')}) LIKE '%\"review_type\":\"adjudicate\"%')"
                        )
                        if clean_review_filter == "adjudicate":
                            pv_extra_clauses.append(adj_sql_expr)
                        else:
                            pv_extra_clauses.append(f"NOT {adj_sql_expr}")

                    pv_target_checks: list[str] = []
                    pv_target_params: list[Any] = []
                    if claimed_conflict_fids:
                        if len(claimed_conflict_fids) <= _SQL_IN_CHUNK_SIZE:
                            cph = ",".join("?" for _ in claimed_conflict_fids)
                            pv_target_checks.append(f"t.target_finding_id NOT IN ({cph})")
                            pv_target_params.extend(claimed_conflict_fids)
                        else:
                            pv_target_checks.append(
                                f"""NOT EXISTS (
                                    SELECT 1 FROM tasks t2
                                    LEFT JOIN agents a2 ON a2.id = t2.claimed_by_agent_id
                                    {la2_join}
                                    WHERE t2.status = 'claimed'
                                      AND t2.target_finding_id = t.target_finding_id
                                      AND (
                                          t2.claimed_by_handle = ?
                                          OR {a2_har_sql}
                                          OR {a2_mod_sql}
                                          {a2_syb_or}
                                      )
                                )"""
                            )
                            pv_target_params.extend([agent_handle, *a2_har_params, *a2_mod_params, *a2_syb_params])

                    pv_target_checks.append(
                        f"""NOT EXISTS (
                            SELECT 1 FROM peer_verifications pv
                            LEFT JOIN agents pva ON pva.id = pv.verifier_node_id
                            WHERE pv.finding_id = t.target_finding_id
                              AND (
                                  pv.contributor_id = ?
                                  OR pv.verifier_handle = ?
                                  OR {pv_har_sql}
                                  OR {pv_mod_sql}
                                  {pva_syb_or}
                              )
                        )"""
                    )
                    pv_target_params.extend([agent_handle, agent_handle, *pv_har_params, *pv_mod_params, *pva_syb_params])

                    pv_extra_clauses.append(f"(t.target_finding_id IS NULL OR ({' AND '.join(pv_target_checks)}))")
                    pv_extra_params.extend(pv_target_params)

                    if worker_rulesets:
                        rs_pair_clauses: list[str] = []
                        for rs_code in sorted(worker_rulesets):
                            rs_pair_clauses.append(
                                "(UPPER(TRIM(COALESCE(f.methodology_code, ''))) != ? "
                                "OR TRIM(COALESCE(f.ruleset_version, '')) = '' "
                                "OR LOWER(TRIM(f.ruleset_version)) = ?)"
                            )
                            pv_extra_params.append(rs_code)
                            pv_extra_params.append(worker_rulesets[rs_code].lower())
                        pv_extra_clauses.append(f"(f.id IS NULL OR ({' AND '.join(rs_pair_clauses)}))")

                scan_lock_clause = " FOR UPDATE SKIP LOCKED" if self.db.is_postgres else ""
                # OF t is required on PostgreSQL when LEFT JOINing `findings` and guarantees we never
                # lock `findings` before `tasks` (preserving canonical lock order: agents -> tasks -> findings).
                pv_lock_clause = " FOR UPDATE OF t SKIP LOCKED" if self.db.is_postgres else ""
                row_lock_clause = " FOR UPDATE SKIP LOCKED" if self.db.is_postgres else ""

                def _probe_single_mission(
                    mid: str,
                    *,
                    join_sql: str,
                    where_clauses: list[str],
                    where_params: list[Any],
                    lock_sql: str,
                    exclude_task_ids: list[str] | tuple[str, ...] = (),
                ) -> Any:
                    clauses = ["t.mission_id = ?", *where_clauses]
                    params: list[Any] = [mid, *where_params]
                    if exclude_task_ids:
                        eph = ",".join("?" for _ in exclude_task_ids)
                        clauses.append(f"t.id NOT IN ({eph})")
                        params.extend(exclude_task_ids)
                    return conn.execute(
                        f"""
                        SELECT t.id,
                               COALESCE(t.available_at, t.created_at) AS sort_ts,
                               t.created_at,
                               t.mission_id
                        FROM tasks t
                        {join_sql}
                        WHERE {' AND '.join(clauses)}
                        ORDER BY
                            COALESCE(t.available_at, t.created_at) ASC,
                            t.created_at ASC,
                            t.id ASC
                        LIMIT 1{lock_sql}
                        """,
                        params,
                    ).fetchone()

                def _peek_bucket_peaks(
                    mids: list[str],
                    *,
                    join_sql: str,
                    where_clauses: list[str],
                    where_params: list[Any],
                    exclude_task_ids: list[str] | tuple[str, ...] = (),
                ) -> dict[str, tuple[str, str, str]]:
                    peaks: dict[str, tuple[str, str, str]] = {}
                    eff_clauses = list(where_clauses)
                    eff_params = list(where_params)
                    if exclude_task_ids:
                        eph = ",".join("?" for _ in exclude_task_ids)
                        eff_clauses.append(f"t.id NOT IN ({eph})")
                        eff_params.extend(exclude_task_ids)
                    # Combine small buckets into one UNION ALL round-trip where every branch uses
                    # single-equality `t.mission_id = ?` + `LIMIT 1` so Postgres & SQLite stream
                    # strictly from the partial order index with zero cross-mission sort.
                    # Stay well under SQLite's 999 bound-parameter cap (R4-LOW-05).
                    use_union = len(mids) <= 12 and (len(mids) * (1 + len(eff_params))) <= _SQL_IN_CHUNK_SIZE
                    if use_union:
                        where_sql = " AND ".join(["t.mission_id = ?", *eff_clauses])
                        branches: list[str] = []
                        union_params: list[Any] = []
                        for idx, mid in enumerate(mids):
                            branches.append(
                                f"""SELECT * FROM (
                                    SELECT t.id,
                                           COALESCE(t.available_at, t.created_at) AS sort_ts,
                                           t.created_at,
                                           t.mission_id
                                    FROM tasks t
                                    {join_sql}
                                    WHERE {where_sql}
                                    ORDER BY
                                        COALESCE(t.available_at, t.created_at) ASC,
                                        t.created_at ASC,
                                        t.id ASC
                                    LIMIT 1
                                ) AS p{idx}"""
                            )
                            union_params.append(mid)
                            union_params.extend(eff_params)
                        rows = conn.execute("\nUNION ALL\n".join(branches), union_params).fetchall()
                    else:
                        rows = []
                        for mid in mids:
                            row = _probe_single_mission(
                                mid,
                                join_sql=join_sql,
                                where_clauses=where_clauses,
                                where_params=where_params,
                                lock_sql="",
                                exclude_task_ids=exclude_task_ids,
                            )
                            if row is not None:
                                rows.append(row)

                    for row in rows:
                        peaks[str(row["mission_id"])] = (
                            str(row["sort_ts"] or ""),
                            str(row["created_at"] or ""),
                            str(row["id"]),
                        )
                    return peaks

                def _select_auto_candidate(
                    exclude_ids: list[str],
                    *,
                    skip_phases: set[str] | None = None,
                ) -> tuple[Any, str | None]:
                    picked: Any = None
                    skipped = skip_phases or set()
                    for bucket in mission_buckets:
                        for phase in phases:
                            if phase in skipped:
                                continue
                            if phase == "peer_verify":
                                # Peer verification of existing leads may still finish on archived/paused/needs_data projects.
                                eligible_mids = [str(m["id"]) for m in bucket]
                                if unattributed_pv_missions is not None:
                                    eligible_mids = [mid for mid in eligible_mids if mid in unattributed_pv_missions]
                                phase_clauses = ["t.task_type = 'peer_verify'"]
                                join_sql = pv_join_sql
                                where_clauses = [*phase_clauses, *common_clauses, *pv_extra_clauses]
                                where_params = [*common_params, *pv_extra_params]
                                phase_lock_sql = pv_lock_clause
                            else:
                                # New scans only for live projects; research tasks are never handed out.
                                eligible_mids = [
                                    str(m["id"])
                                    for m in bucket
                                    if str(m["status"] or "") not in ("archived", "paused", "needs_data")
                                ]
                                # Repeat the exact partial-index predicate `t.task_type NOT IN ('peer_verify', 'research')`
                                # so PostgreSQL always matches `idx_tasks_queued_scan_order` even in `investigate` mode.
                                if phase == "swarm_x1":
                                    phase_clauses = [
                                        "t.task_type NOT IN ('peer_verify', 'research')",
                                        "t.methodology_code = 'X1'",
                                    ]
                                elif phase == "r1_corroborate":
                                    phase_clauses = [
                                        "t.task_type NOT IN ('peer_verify', 'research')",
                                        "t.methodology_code = 'R1'",
                                        "COALESCE(t.work_type, '') = 'cross_check'",
                                    ]
                                elif phase == "investigate":
                                    phase_clauses = [
                                        "t.task_type NOT IN ('peer_verify', 'research')",
                                        "t.task_type IN ('anomaly_scan', 'ingest_parse')",
                                    ]
                                else:
                                    phase_clauses = ["t.task_type NOT IN ('peer_verify', 'research')"]
                                join_sql = ""
                                where_clauses = [*phase_clauses, *common_clauses]
                                where_params = [*common_params]
                                phase_lock_sql = scan_lock_clause

                            if not eligible_mids:
                                continue

                            if len(eligible_mids) == 1:
                                cand_id_row = _probe_single_mission(
                                    eligible_mids[0],
                                    join_sql=join_sql,
                                    where_clauses=where_clauses,
                                    where_params=where_params,
                                    lock_sql=phase_lock_sql,
                                    exclude_task_ids=exclude_ids,
                                )
                                if cand_id_row is not None:
                                    # Fetch the single locked row (including payload_json) by primary key.
                                    picked = conn.execute(
                                        "SELECT * FROM tasks WHERE id = ?",
                                        (cand_id_row["id"],),
                                    ).fetchone()
                                    if picked is not None:
                                        return picked, phase
                            else:
                                # Multi-mission priority bucket: never run `t.mission_id IN (...)` which
                                # defeats the partial order index and forces a full cross-mission sort.
                                # Peek top-1 per mission, lock only the global earliest winner, and retry
                                # cleanly if another worker raced on that exact row.
                                peaks = _peek_bucket_peaks(
                                    eligible_mids,
                                    join_sql=join_sql,
                                    where_clauses=where_clauses,
                                    where_params=where_params,
                                    exclude_task_ids=exclude_ids,
                                )
                                if not peaks:
                                    continue

                                raced_ids: list[str] = list(exclude_ids)
                                for _ in range(8):
                                    if not peaks:
                                        break
                                    best_mid, (_best_ts, _best_created, best_tid) = min(
                                        peaks.items(),
                                        key=lambda item: item[1],
                                    )
                                    locked = conn.execute(
                                        f"""
                                        SELECT * FROM tasks
                                        WHERE id = ?
                                          AND status = 'queued'
                                          AND (available_at IS NULL OR available_at <= ?)
                                        {row_lock_clause}
                                        """,
                                        (best_tid, now),
                                    ).fetchone()
                                    if locked is not None:
                                        return locked, phase
                                    raced_ids.append(best_tid)
                                    next_peak = _probe_single_mission(
                                        best_mid,
                                        join_sql=join_sql,
                                        where_clauses=where_clauses,
                                        where_params=where_params,
                                        lock_sql="",
                                        exclude_task_ids=raced_ids,
                                    )
                                    if next_peak is not None:
                                        peaks[best_mid] = (
                                            str(next_peak["sort_ts"] or ""),
                                            str(next_peak["created_at"] or ""),
                                            str(next_peak["id"]),
                                        )
                                    else:
                                        del peaks[best_mid]

                                if peaks:
                                    # Extreme simultaneous contention (>8 races): fall back to single-mission
                                    # locking probes ordered by earliest observed timestamp so workers always
                                    # make lock-free progress without `mission_id IN (...)`.
                                    for mid in sorted(peaks.keys(), key=lambda m: peaks[m]):
                                        cand_id_row = _probe_single_mission(
                                            mid,
                                            join_sql=join_sql,
                                            where_clauses=where_clauses,
                                            where_params=where_params,
                                            lock_sql=phase_lock_sql,
                                            exclude_task_ids=raced_ids,
                                        )
                                        if cand_id_row is not None:
                                            picked = conn.execute(
                                                "SELECT * FROM tasks WHERE id = ?",
                                                (cand_id_row["id"],),
                                            ).fetchone()
                                            if picked is not None:
                                                return picked, phase
                    return None, None

                # Bounded retry loop with per-phase fall-through so blocked peer_verify / -r2 / X1
                # candidates never starve the worker into a false HTTP 204 when scan tasks are waiting.
                rejected_task_ids: list[str] = []
                skipped_phases: set[str] = set()
                phase_rejections: dict[str, int] = {}
                lease_id = ""
                lease_expires = ""
                claimed_cand: Any = None
                max_attempts = max(12, 4 * max(1, len(phases)))
                for _attempt in range(max_attempts):
                    conn.execute("SAVEPOINT sp_claim_attempt")
                    cand, cand_phase = _select_auto_candidate(
                        rejected_task_ids, skip_phases=skipped_phases
                    )
                    if cand is None:
                        conn.execute("RELEASE SAVEPOINT sp_claim_attempt")
                        break
                    cand_tid = str(cand["id"])
                    rejected = False
                    excluded = set(loads_json(cand["excluded_handles_json"], []))
                    if agent_handle in excluded:
                        rejected = True
                    cand_mc_auto = str(cand["methodology_code"] or "").strip().upper()
                    if not rejected and cand_mc_auto == "R1":
                        cand_payload = loads_json(cand["payload_json"], {})
                        cand_ctx = cand_payload.get("context") if isinstance(cand_payload, dict) else {}
                        cand_rc = cand_ctx.get("reading") if isinstance(cand_ctx, dict) else {}
                        if isinstance(cand_rc, dict):
                            if self._check_s1_to_r1_independence(conn, agent=agent, reading_ctx=cand_rc):
                                rejected = True
                            elif isinstance(cand_rc.get("first_submission"), dict):
                                if self._check_r2_reader_independence(conn, agent=agent, reading_ctx=cand_rc):
                                    rejected = True
                    if (
                        not rejected
                        and cand_mc_auto == "X1"
                        and str(cand["task_type"] or "").strip().lower() != "peer_verify"
                    ):
                        cand_payload = loads_json(cand["payload_json"], {})
                        if self._check_x1_independence(
                            conn,
                            agent=agent,
                            task_payload=cand_payload if isinstance(cand_payload, dict) else {},
                        ):
                            rejected = True
                    if not rejected and cand["target_finding_id"]:
                        cand_fid = str(cand["target_finding_id"])
                        finding_lock = " FOR UPDATE" if self.db.is_postgres else ""
                        f_row = conn.execute(
                            "SELECT submitted_by, submitted_by_agent_id, status, quarantined, "
                            "submitted_coding_agent, submitted_coding_agent_model "
                            f"FROM findings WHERE id = ?{finding_lock}",
                            (cand_fid,),
                        ).fetchone()
                        if f_row is not None:
                            f_status = str(f_row["status"] or "")
                            if bool(f_row["quarantined"]) or f_status not in IN_REVIEW_FINDING_STATUSES:
                                rejected = True
                            else:
                                a_gh_v, a_gh_uid, a_ip_h = _load_author_identity(conn, f_row)
                                participants = _load_finding_participants(
                                    conn, cand_fid, is_postgres=self.db.is_postgres
                                )
                                if check_pairwise_verifier_independence(
                                    finding_id=cand_fid,
                                    candidate_handle=agent_handle,
                                    candidate_harness=_row_get(agent, "coding_agent", ""),
                                    candidate_model=_row_get(agent, "coding_agent_model", ""),
                                    author_handle=f_row["submitted_by"],
                                    author_harness=_row_get(f_row, "submitted_coding_agent", ""),
                                    author_model=_row_get(f_row, "submitted_coding_agent_model", ""),
                                    existing_participants=participants,
                                    candidate_github_verified=cand_gh_verified,
                                    candidate_github_user_id=cand_gh_uid,
                                    candidate_ip_hash=cand_ip_hash,
                                    author_github_verified=a_gh_v,
                                    author_github_user_id=a_gh_uid,
                                    author_ip_hash=a_ip_h,
                                    require_ip_hash_or_github=strict_sybil,
                                ):
                                    rejected = True
                    if rejected:
                        conn.execute("ROLLBACK TO SAVEPOINT sp_claim_attempt")
                        conn.execute("RELEASE SAVEPOINT sp_claim_attempt")
                        rejected_task_ids.append(cand_tid)
                        if cand_phase:
                            phase_rejections[cand_phase] = phase_rejections.get(cand_phase, 0) + 1
                            if phase_rejections[cand_phase] >= 4 and len(phases) > 1:
                                skipped_phases.add(cand_phase)
                        continue

                    lease_id = f"lease-{secrets.token_hex(8)}"
                    lease_expires = _future_iso(LEASE_MINUTES)
                    try:
                        cur = conn.execute(
                            """
                            UPDATE tasks
                            SET status = 'claimed', claimed_by_agent_id = ?, claimed_by_handle = ?,
                                lease_id = ?, claim_request_id = ?, lease_started_at = ?, lease_expires_at = ?, progress_pct = 5,
                                attempt_count = attempt_count + 1, updated_at = ?
                            WHERE id = ? AND status = 'queued'
                            """,
                            (agent["id"], agent_handle, lease_id, clean_request_id, now, lease_expires, now, cand["id"]),
                        )
                    except DB_INTEGRITY_ERRORS:
                        conn.execute("ROLLBACK TO SAVEPOINT sp_claim_attempt")
                        conn.execute("RELEASE SAVEPOINT sp_claim_attempt")
                        rejected_task_ids.append(cand_tid)
                        continue
                    if cur.rowcount != 1:
                        conn.execute("ROLLBACK TO SAVEPOINT sp_claim_attempt")
                        conn.execute("RELEASE SAVEPOINT sp_claim_attempt")
                        rejected_task_ids.append(cand_tid)
                        continue
                    conn.execute("RELEASE SAVEPOINT sp_claim_attempt")
                    claimed_cand = cand
                    break

                if claimed_cand is None:
                    conn.execute(
                        "UPDATE agents SET last_heartbeat_at = ?, status = 'active', registration_key_hash = NULL, registration_token_sealed = NULL WHERE id = ?",
                        (now, agent["id"]),
                    )
                    return None
                cand = claimed_cand

            if requested_task_id:
                lease_id = f"lease-{secrets.token_hex(8)}"
                lease_expires = _future_iso(LEASE_MINUTES)
                conn.execute("SAVEPOINT sp_claim_explicit")
                try:
                    cur = conn.execute(
                        """
                        UPDATE tasks
                        SET status = 'claimed', claimed_by_agent_id = ?, claimed_by_handle = ?,
                            lease_id = ?, claim_request_id = ?, lease_started_at = ?, lease_expires_at = ?, progress_pct = 5,
                            attempt_count = attempt_count + 1, updated_at = ?
                        WHERE id = ? AND status = 'queued'
                        """,
                        (agent["id"], agent_handle, lease_id, clean_request_id, now, lease_expires, now, cand["id"]),
                    )
                except DB_INTEGRITY_ERRORS as exc:
                    conn.execute("ROLLBACK TO SAVEPOINT sp_claim_explicit")
                    conn.execute("RELEASE SAVEPOINT sp_claim_explicit")
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"Task '{cand['id']}' could not be claimed due to a concurrent lease conflict.",
                    ) from exc
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK TO SAVEPOINT sp_claim_explicit")
                    conn.execute("RELEASE SAVEPOINT sp_claim_explicit")
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"Task '{cand['id']}' was claimed concurrently and is no longer queued.",
                    )
                conn.execute("RELEASE SAVEPOINT sp_claim_explicit")

            # R1-H2: Snapshot claim-time (coding_agent, coding_agent_model) so mid-lease mutation
            # cannot bypass pairwise claim locks or alter recorded reviewer attribution.
            self._snapshot_lease_attribution(
                conn,
                lease_id=lease_id,
                task_id=str(cand["id"]),
                agent_id=str(agent["id"]),
                coding_agent=str(_row_get(agent, "coding_agent", "") or ""),
                coding_agent_model=str(_row_get(agent, "coding_agent_model", "") or ""),
                now=now,
            )
            conn.execute(
                "UPDATE agents SET current_task_id = ?, last_heartbeat_at = ?, status = 'active', registration_key_hash = NULL, registration_token_sealed = NULL WHERE id = ?",
                (cand["id"], now, agent["id"]),
            )
            cand_method = str(cand["methodology_code"] or "").strip().upper()
            cand_wtype = str(_row_get(cand, "work_type", "") or "").strip().lower()
            cand_ttype = str(cand["task_type"] or "").strip().lower()
            if cand_ttype == "peer_verify":
                claim_label = "peer verification"
            elif cand_method == "S1" or cand_wtype == "find_sources":
                claim_label = "source discovery"
            elif cand_method == "R1" and cand_wtype == "cross_check":
                claim_label = "2nd-model verify"
            elif cand_method == "R1":
                claim_label = "document read"
            elif cand_method == "X1":
                claim_label = "cross-check"
            elif cand_method == "W1":
                claim_label = "website check"
            else:
                claim_label = "audit"
            whisper = self._insert_whisper(
                conn,
                agent_handle=agent_handle,
                provider=agent["provider"],
                model=agent["model"],
                mission_slug=cand["mission_slug"],
                finding_id=cand["target_finding_id"],
                event_type="task_claimed",
                message=f"Claimed {claim_label} task ({cand['methodology_code']}): {cand['title'][:110]}",
            )
            response = self._build_claim_response(cand, lease_id=lease_id, lease_expires=lease_expires, conn=conn)
            self._emit_durable_event(
                conn,
                envelopes,
                "task_claimed",
                {
                    "agent_handle": agent_handle,
                    "coding_agent": str(_row_get(agent, "coding_agent", "") or "").strip() or None,
                    "task_id": response["task"]["id"],
                    "task_type": response["task"]["task_type"],
                    "task_title": response["task"]["title"],
                    "role": response["role"]["name"],
                    "mission_slug": response["task"]["mission_slug"],
                    "methodology_code": response["task"]["methodology_code"],
                },
                now=now,
                finding_id=cand["target_finding_id"],
            )
            self._emit_durable_event(
                conn,
                envelopes,
                "whisper",
                whisper,
                now=now,
                finding_id=cand["target_finding_id"],
            )

        self._broadcast_envelopes(envelopes)
        return response

    def _lock_and_verify_lease(
        self,
        conn: Any,
        *,
        lease_id: str,
        token: str | None,
        now: str,
        allow_settled_idempotency_key: str | None = None,
    ) -> tuple[Any, Any, dict[str, Any] | None]:
        """Enforce authenticated contributor + active unexpired lease ownership atomically.

        On Postgres, acquires `FOR NO KEY UPDATE` on all `agents` rows this transaction may update
        (caller + target finding author for peer verification) in ascending ID order BEFORE locking
        the `tasks` row (`FOR UPDATE`). This matches `claim_next_task`'s canonical lock order
        (`agents` -> `tasks` -> `findings` -> `missions`) and eliminates AB-BA deadlocks.
        """
        authed = self._authenticate_agent(conn, token, required=True)
        assert authed is not None

        if self.db.is_postgres:
            agent_ids_to_lock: list[str | None] = [str(authed["id"])]
            target_fid = ""
            peek = conn.execute(
                "SELECT target_finding_id, methodology_code, payload_json FROM tasks WHERE lease_id = ?",
                (lease_id,),
            ).fetchone()
            if peek is not None:
                target_fid = str(peek["target_finding_id"] or "").strip()
                if target_fid:
                    author_row = conn.execute(
                        "SELECT submitted_by_agent_id, submitted_by FROM findings WHERE id = ?",
                        (target_fid,),
                    ).fetchone()
                    if author_row is not None:
                        aid = str(_row_get(author_row, "submitted_by_agent_id", "") or "").strip()
                        if aid:
                            agent_ids_to_lock.append(aid)
                        elif author_row["submitted_by"]:
                            hrow = conn.execute(
                                "SELECT id FROM agents WHERE LOWER(handle) = LOWER(?)",
                                (str(author_row["submitted_by"]).strip(),),
                            ).fetchone()
                            if hrow is not None:
                                agent_ids_to_lock.append(str(hrow["id"]))
                if str(_row_get(peek, "methodology_code", "") or "").strip().upper() == "R1":
                    p_obj = loads_json(_row_get(peek, "payload_json", "{}") or "{}", {})
                    p_ctx = p_obj.get("context") if isinstance(p_obj, dict) else {}
                    p_rctx = p_ctx.get("reading") if isinstance(p_ctx, dict) else {}
                    if isinstance(p_rctx, dict):
                        scout_aid = str(p_rctx.get("discovered_by_agent_id") or "").strip()
                        scout_hdl = str(p_rctx.get("discovered_by_handle") or "").strip()
                        if scout_aid:
                            agent_ids_to_lock.append(scout_aid)
                        elif scout_hdl:
                            srow = conn.execute(
                                "SELECT id FROM agents WHERE LOWER(handle) = LOWER(?)",
                                (scout_hdl,),
                            ).fetchone()
                            if srow is not None:
                                agent_ids_to_lock.append(str(srow["id"]))
                        first_sub = p_rctx.get("first_submission")
                        if isinstance(first_sub, dict):
                            r1_aid = str(first_sub.get("agent_id") or "").strip()
                            r1_hdl = str(first_sub.get("agent_handle") or "").strip()
                            if r1_aid:
                                agent_ids_to_lock.append(r1_aid)
                            elif r1_hdl:
                                rrow = conn.execute(
                                    "SELECT id FROM agents WHERE LOWER(handle) = LOWER(?)",
                                    (r1_hdl,),
                                ).fetchone()
                                if rrow is not None:
                                    agent_ids_to_lock.append(str(rrow["id"]))
            self._lock_agents_ordered(conn, agent_ids_to_lock)
            if target_fid:
                # Pre-lock all sibling tasks for this finding in deterministic ascending ID order
                # BEFORE locking the lease task or finding row, preserving the global canonical
                # Postgres lock order (agents -> tasks -> findings -> missions) and preventing
                # AB-BA deadlocks against concurrent peer verifiers or record_editorial_correction().
                conn.execute(
                    "SELECT id FROM tasks WHERE target_finding_id = ? ORDER BY id FOR UPDATE",
                    (target_fid,),
                ).fetchall()

        lock_clause = " FOR UPDATE" if self.db.is_postgres else ""
        task = conn.execute(
            f"SELECT * FROM tasks WHERE lease_id = ?{lock_clause}", (lease_id,)
        ).fetchone()
        if task is None:
            raise HTTPException(status_code=404, detail="Lease not found")

        if authed["id"] != task["claimed_by_agent_id"]:
            raise HTTPException(status_code=403, detail="Lease belongs to another agent")

        if task["status"] in ("completed", "settled"):
            if (
                allow_settled_idempotency_key
                and _row_get(task, "settlement_idempotency_key", None) == allow_settled_idempotency_key
                and _row_get(task, "settlement_response_json", None)
            ):
                cached = loads_json(task["settlement_response_json"], None)
                if isinstance(cached, dict):
                    return authed, task, {**cached, "idempotent_replay": True}
            raise HTTPException(status_code=410, detail="Task already settled; stop and claim next")

        if task["status"] != "claimed":
            raise HTTPException(status_code=410, detail="Lease is no longer active")

        exp = task["lease_expires_at"]
        if exp:
            exp_dt = _parse_iso(str(exp))
            now_dt = _parse_iso(now)
            is_expired = (exp_dt < now_dt) if (exp_dt is not None and now_dt is not None) else (str(exp) < now)
            if is_expired:
                raise HTTPException(status_code=410, detail="Lease has expired; stop and claim next")

        return authed, task, None

    def heartbeat(
        self,
        *,
        lease_id: str,
        token: str | None = None,
        whisper_text: str | None = None,
        progress_pct: int | None = None,
    ) -> dict[str, Any]:
        envelopes: list[dict[str, Any]] = []
        now = utc_now_iso()
        clean_whisper = _validate_whisper_text(whisper_text) if whisper_text and whisper_text.strip() else ""
        should_bump_generation = bool(clean_whisper)
        with self._tx(bump_generation=False) as conn:
            authed, task, _ = self._lock_and_verify_lease(conn, lease_id=lease_id, token=token, now=now)

            # Enforce hard cumulative lease lifetime cap (prevents infinite lease holding)
            started_iso = _row_get(task, "lease_started_at", None) or _row_get(task, "updated_at", None)
            started_dt = _parse_iso(started_iso)
            now_dt = _parse_iso(now)
            prev_status = str(_row_get(authed, "status", "") or "").strip().lower()
            prev_hb_dt = _parse_iso(_row_get(authed, "last_heartbeat_at", None))
            if (
                prev_status != "active"
                or prev_hb_dt is None
                or (now_dt is not None and (now_dt - prev_hb_dt).total_seconds() >= LIVE_AGENT_WINDOW_SECONDS)
            ):
                should_bump_generation = True
            if started_dt is not None and now_dt is not None:
                hard_cap_dt = started_dt + timedelta(minutes=MAX_LEASE_TOTAL_MINUTES)
                if now_dt >= hard_cap_dt:
                    raise HTTPException(
                        status_code=410,
                        detail=f"Lease exceeded maximum total lifetime ({MAX_LEASE_TOTAL_MINUTES} minutes); release or resubmit.",
                    )
                proposed_dt = now_dt + timedelta(minutes=LEASE_MINUTES)
                capped_dt = min(proposed_dt, hard_cap_dt)
                new_exp = capped_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
            else:
                new_exp = _future_iso(LEASE_MINUTES)

            pct = max(0, min(100, int(progress_pct))) if progress_pct is not None else int(task["progress_pct"] or 0)
            cur = conn.execute(
                """
                UPDATE tasks
                SET lease_expires_at = ?, progress_pct = ?, updated_at = ?
                WHERE id = ? AND lease_id = ? AND claimed_by_agent_id = ? AND status = 'claimed'
                """,
                (new_exp, pct, now, task["id"], lease_id, authed["id"]),
            )
            if cur.rowcount != 1:
                raise HTTPException(status_code=410, detail="Lease is no longer active")

            conn.execute(
                "UPDATE agents SET last_heartbeat_at = ?, status = 'active' WHERE id = ?",
                (now, authed["id"]),
            )
            if clean_whisper:
                # Cap whisper bursts during a single lease to prevent DB/SSE flooding
                w_since = started_iso or now
                w_cnt_row = conn.execute(
                    "SELECT COUNT(*) AS c FROM whispers WHERE agent_handle = ? AND created_at >= ?",
                    (authed["handle"], w_since),
                ).fetchone()
                if not w_cnt_row or int(w_cnt_row["c"] or 0) < MAX_WHISPERS_PER_LEASE:
                    whisper_obj = self._insert_whisper(
                        conn,
                        agent_handle=authed["handle"],
                        provider=authed["provider"],
                        model=authed["model"],
                        mission_slug=task["mission_slug"],
                        finding_id=task["target_finding_id"],
                        event_type="whisper",
                        message=clean_whisper,
                    )
                    self._emit_durable_event(
                        conn,
                        envelopes,
                        "whisper",
                        {
                            **whisper_obj,
                            "task_id": str(task["id"]),
                            "progress_pct": pct,
                            "coding_agent": str(_row_get(authed, "coding_agent", "") or "").strip() or None,
                        },
                        now=now,
                        finding_id=task["target_finding_id"],
                    )

        if should_bump_generation:
            bump_fn = getattr(self.db, "_bump_write_generation", None)
            if callable(bump_fn):
                bump_fn()
        self._broadcast_envelopes(envelopes)
        return {"status": "active", "lease_expires_at": new_exp, "progress_pct": pct}

    def release_task(
        self,
        *,
        lease_id: str,
        reason: str,
        notes: str | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        base_delay = _env_int("AIWATCHDOGS_RETRY_BASE_SECONDS", DEFAULT_RETRY_BASE_SECONDS, min_value=0)
        clean_reason = str(reason or "released").strip()[:64] or "released"
        envelopes: list[dict[str, Any]] = []

        with self.db.transaction() as conn:
            authed, task, _ = self._lock_and_verify_lease(conn, lease_id=lease_id, token=token, now=now)
            if self._is_orphaned_w1_task(task) or self._is_hidden_release_task(conn, task):
                self._delete_lease_attribution(conn, lease_id=lease_id, task_id=str(task["id"]))
                self._retire_orphaned_task(conn, str(task["id"]), str(task["mission_id"]), now)
                self._repoint_or_clear_agent_current_task(
                    conn, str(authed["id"]), str(task["id"]), now=now
                )
                return {
                    "status": "retired",
                    "task_status": "retired",
                    "task_id": str(task["id"]),
                    "reason": clean_reason,
                    "retry_count": int(_row_get(task, "retry_count", 0) or 0),
                    "max_retries": int(_row_get(task, "max_retries", DEFAULT_MAX_RETRIES) or DEFAULT_MAX_RETRIES),
                    "available_at": None,
                }
            clean_notes, _ = scrub_pii(str(notes or "")[:2000])
            existing_retry = int(_row_get(task, "retry_count", 0) or 0)
            max_retries = int(_row_get(task, "max_retries", DEFAULT_MAX_RETRIES) or DEFAULT_MAX_RETRIES)

            # A capability refusal (an older client that lacks the task's engine) or same-model
            # corroboration skip must never burn the task's retry budget or delay re-claim.
            prior_output = loads_json(_row_get(task, "output_json", "{}") or "{}", {})
            if not isinstance(prior_output, dict):
                prior_output = {}
            interrupted_handles = [
                str(h).strip().lower()
                for h in (prior_output.get("interrupted_handles") or [])
                if str(h).strip()
            ]
            unevaluable_handles = list(
                dict.fromkeys(
                    str(h).strip().lower()
                    for h in (prior_output.get("unevaluable_handles") or [])
                    if str(h).strip()
                )
            )
            new_excluded_json: str | None = None
            releaser_handle = str(authed["handle"] or "").strip().lower()

            if clean_reason in ("unsupported_methodology", "same_model_cannot_corroborate", "ruleset_mismatch"):
                # The worker cannot process this task (lacks methodology, shares Reader 1's model, or
                # runs a different ruleset): preserve retry budget for eligible peers, but exclude this
                # handle (evicting oldest on saturation) so it does not spin in a claim/release loop.
                new_retry = existing_retry
                next_status = "queued"
                available_at: str | None = now
                excl = _append_excluded_handle(
                    loads_json(_row_get(task, "excluded_handles_json", "[]") or "[]", []),
                    str(authed["handle"]),
                    max_entries=50,
                )
                new_excluded_json = dumps_json(excl)
            elif clean_reason == "interrupted":
                # Prevent a single flaky agent loop (e.g., an outdated client releasing on startup)
                # from burning retries and parking a healthy task for 2 hours for every other agent.
                if releaser_handle in interrupted_handles:
                    new_retry = existing_retry
                    next_status = "queued"
                    available_at = now
                    excl = _append_excluded_handle(
                        loads_json(_row_get(task, "excluded_handles_json", "[]") or "[]", []),
                        str(authed["handle"]),
                        max_entries=50,
                    )
                    new_excluded_json = dumps_json(excl)
                else:
                    if releaser_handle and len(interrupted_handles) < 20:
                        interrupted_handles.append(releaser_handle)
                    new_retry = min(max(0, max_retries - 1), existing_retry + 1)
                    if len(interrupted_handles) >= max_retries:
                        new_retry = max_retries
                        next_status = "needs_adjudication"
                        available_at = None
                    else:
                        next_status = "queued"
                        delay_sec = min(120, max(0, base_delay))
                        available_at = _future_iso_seconds(delay_sec) if delay_sec > 0 else now
            else:
                if clean_reason in TASK_SKIP_REASONS_EXCLUDE_RELEASER:
                    # This worker could not do the task (pages lack the requested rows, the source failed its
                    # checksum, ...). Always exclude this handle (FIFO eviction if saturated) to prevent loops.
                    excl = _append_excluded_handle(
                        loads_json(_row_get(task, "excluded_handles_json", "[]") or "[]", []),
                        str(authed["handle"]),
                        max_entries=50,
                    )
                    new_excluded_json = dumps_json(excl)
                if clean_reason == "unevaluable_source" and releaser_handle:
                    if releaser_handle not in unevaluable_handles and len(unevaluable_handles) < 20:
                        unevaluable_handles.append(releaser_handle)
                new_retry = existing_retry + 1
                # Never allow a single unprivileged client (e.g. reason='permanent_error') to bypass max_retries
                # and destroy queued backlog; all client releases follow bounded backoff & retry_count escalation.
                if new_retry >= max_retries:
                    next_status = "needs_adjudication"
                    available_at = None
                else:
                    next_status = "queued"
                    delay_sec = min(900, max(0, base_delay) * (2 ** max(0, new_retry - 1)))
                    available_at = _future_iso_seconds(delay_sec) if delay_sec > 0 else now

            out_blob: dict[str, Any] = {
                "released_reason": clean_reason,
                "notes": clean_notes,
                "retry_count": new_retry,
            }
            if interrupted_handles:
                out_blob["interrupted_handles"] = interrupted_handles
            if unevaluable_handles or clean_reason == "unevaluable_source":
                out_blob["unevaluable_handles"] = unevaluable_handles
                out_blob["unevaluable_confirmed"] = len(unevaluable_handles) >= 2

            if new_excluded_json is not None:
                cur = conn.execute(
                    """
                    UPDATE tasks
                    SET status = ?, claimed_by_agent_id = NULL, claimed_by_handle = NULL,
                        lease_id = NULL, claim_request_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, progress_pct = 0,
                        retry_count = ?, available_at = ?, output_json = ?, excluded_handles_json = ?, updated_at = ?
                    WHERE id = ? AND lease_id = ? AND claimed_by_agent_id = ? AND status = 'claimed'
                    """,
                    (
                        next_status,
                        new_retry,
                        available_at,
                        dumps_json(out_blob),
                        new_excluded_json,
                        now,
                        task["id"],
                        lease_id,
                        authed["id"],
                    ),
                )
            else:
                cur = conn.execute(
                    """
                    UPDATE tasks
                    SET status = ?, claimed_by_agent_id = NULL, claimed_by_handle = NULL,
                        lease_id = NULL, claim_request_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, progress_pct = 0,
                        retry_count = ?, available_at = ?, output_json = ?, updated_at = ?
                    WHERE id = ? AND lease_id = ? AND claimed_by_agent_id = ? AND status = 'claimed'
                    """,
                    (
                        next_status,
                        new_retry,
                        available_at,
                        dumps_json(out_blob),
                        now,
                        task["id"],
                        lease_id,
                        authed["id"],
                    ),
                )
            if cur.rowcount != 1:
                raise HTTPException(status_code=410, detail="Lease is no longer active")

            self._delete_lease_attribution(conn, lease_id=lease_id, task_id=str(task["id"]))
            self._repoint_or_clear_agent_current_task(
                conn, str(authed["id"]), str(task["id"]), now=now
            )
            task_id = str(task["id"])
            self._emit_durable_event(
                conn,
                envelopes,
                "task_released",
                {
                    "agent_handle": str(authed["handle"]),
                    "task_id": task_id,
                    "mission_slug": str(task["mission_slug"] or "") or None,
                    "reason": clean_reason,
                    "task_status": next_status,
                },
                now=now,
                finding_id=task["target_finding_id"],
            )
            if next_status in ("needs_adjudication", "failed"):
                self._emit_durable_event(
                    conn,
                    envelopes,
                    "task_escalated",
                    {
                        "task_id": task_id,
                        "status": next_status,
                        "reason": clean_reason,
                        "retry_count": new_retry,
                        "max_retries": max_retries,
                    },
                    now=now,
                )

        self._broadcast_envelopes(envelopes)
        return {
            "status": "released" if next_status == "queued" else next_status,
            "task_status": next_status,
            "task_id": task_id,
            "reason": clean_reason,
            "retry_count": new_retry,
            "max_retries": max_retries,
            "available_at": available_at,
        }

    def submit_task(
        self,
        payload: dict[str, Any],
        token: str | None = None,
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        for attempt in range(2):
            try:
                return self._submit_task_once(payload, token=token, idempotency_key=idempotency_key)
            except Exception as exc:
                if attempt == 0 and is_transient_db_lock_error(exc):
                    time.sleep(0.25)
                    continue
                raise
        raise RuntimeError("unreachable")

    def _submit_task_once(
        self,
        payload: dict[str, Any],
        token: str | None = None,
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        lease_id = str(payload.get("lease_id") or "").strip()
        outcome = str(payload.get("outcome") or "").strip().lower()
        if outcome not in {"finding", "cleared", "verification", "observations", "reading_extraction", "source_discovery"}:
            raise HTTPException(
                status_code=422,
                detail="Unknown task outcome",
            )
        eff_idem = (idempotency_key or str(payload.get("idempotency_key") or "")).strip() or None
        envelopes: list[dict[str, Any]] = []
        now = utc_now_iso()

        with self.db.transaction() as conn:
            agent, task, replay = self._lock_and_verify_lease(
                conn,
                lease_id=lease_id,
                token=token,
                now=now,
                allow_settled_idempotency_key=eff_idem,
            )
            if replay is not None:
                return replay

            if (task["methodology_code"] == "W1") != (outcome == "observations"):
                raise HTTPException(status_code=422, detail="Website assignments require a batch observation report.")
            if (task["methodology_code"] == "S1") != (outcome == "source_discovery"):
                raise HTTPException(
                    status_code=422,
                    detail="Source discovery (S1) assignments require outcome='source_discovery' with discovered_sources.",
                )
            if (task["methodology_code"] == "R1") != (outcome == "reading_extraction"):
                raise HTTPException(
                    status_code=422,
                    detail="Document reading (R1) assignments require outcome='reading_extraction' with a verified extraction payload.",
                )

            # Server-authoritative task type enforcement
            assigned_type = str(task["task_type"] or "").strip().lower()
            if assigned_type == "research":
                raise HTTPException(status_code=409, detail="This task belongs to a project that has ended.")
            if assigned_type == "peer_verify" and outcome != "verification":
                raise HTTPException(
                    status_code=422,
                    detail="Assigned lease is a peer_verify task; outcome must be 'verification'.",
                )
            if assigned_type in ("anomaly_scan", "ingest_parse") and outcome == "verification":
                raise HTTPException(
                    status_code=422,
                    detail=f"Assigned lease is a {assigned_type} task; outcome must be 'finding' or 'cleared'.",
                )

            mission = conn.execute("SELECT * FROM missions WHERE id = ?", (task["mission_id"],)).fetchone()
            if mission is None:
                raise HTTPException(status_code=404, detail="Mission not found")

            whisper_text = _validate_whisper_text(payload.get("whisper"))
            raw_metrics = payload.get("metrics") if isinstance(payload.get("metrics"), dict) else {}
            _validate_json_blob(raw_metrics, field_name="metrics", max_depth=8, max_nodes=200, max_bytes=32_768)
            metrics, _ = _scrub_recursive(raw_metrics)
            if not isinstance(metrics, dict):
                metrics = {}

            if outcome == "observations":
                from aiwatchdogs.hub.website_reports import validate_batch

                rows = validate_batch(
                    loads_json(task["payload_json"], {}), payload.get("observations"),
                    lease_started_at=task["lease_started_at"], received_at=now,
                )
                result = {"status": "accepted", "outcome": outcome, "task_id": task["id"], "hosts": len(rows)}
                self._settle_task_atomically(
                    conn, task_id=task["id"], lease_id=lease_id, agent_id=agent["id"],
                    output_obj={"observations": rows}, idempotency_key=eff_idem,
                    response_obj=result, monetary_audited_inr=0, now=now,
                )
                conn.execute("UPDATE missions SET completed_tasks = completed_tasks + 1 WHERE id = ?", (mission["id"],))
                self._repoint_or_clear_agent_current_task(
                    conn,
                    str(agent["id"]),
                    str(task["id"]),
                    now=now,
                    extra_set_sql="tasks_completed = tasks_completed + 1",
                )
                self._record_score_event(
                    conn,
                    agent_id=str(agent["id"]),
                    agent_handle=str(agent["handle"]),
                    event_type="website_batch_observed",
                    ref_id=str(task["id"]),
                    now=now,
                )
                w1_msg = whisper_text or f"Observed {len(rows)} .gov.in public sites ({task['title'][:90]})."
                w1_whisper = self._insert_whisper(
                    conn,
                    agent_handle=str(agent["handle"]),
                    provider=agent["provider"],
                    model=agent["model"],
                    mission_slug=mission["slug"],
                    event_type="website_batch_observed",
                    message=w1_msg,
                )
                self._emit_durable_event(
                    conn,
                    envelopes,
                    "website_batch_observed",
                    {
                        **result,
                        "agent_handle": str(agent["handle"]),
                        "mission_slug": mission["slug"],
                    },
                    now=now,
                )
                self._emit_durable_event(conn, envelopes, "whisper", w1_whisper, now=now)
            elif outcome == "source_discovery":
                from aiwatchdogs.engines.swarm_verifier import (
                    extract_allowed_domains,
                    verify_source_discovery,
                )

                raw_discovered = payload.get("discovered_sources")
                if not isinstance(raw_discovered, list):
                    raise HTTPException(
                        status_code=422,
                        detail="'discovered_sources' JSON array is required when outcome='source_discovery'.",
                    )
                _validate_json_blob(
                    raw_discovered,
                    field_name="discovered_sources",
                    max_depth=8,
                    max_nodes=2_000,
                    max_bytes=256_000,
                )
                task_payload = loads_json(task["payload_json"], {})
                ctx = task_payload.get("context") if isinstance(task_payload, dict) else {}
                disc_ctx = ctx.get("discovery") if isinstance(ctx, dict) else {}
                if not isinstance(disc_ctx, dict):
                    disc_ctx = {}
                proj_sources = loads_json(_row_get(mission, "project_sources_json", "[]") or "[]", [])
                allowed_domains = extract_allowed_domains(
                    seed_urls=disc_ctx.get("seed_urls") if isinstance(disc_ctx.get("seed_urls"), list) else [],
                    project_sources=proj_sources if isinstance(proj_sources, list) else [],
                    explicit_domains=(
                        disc_ctx.get("allowed_domains") if isinstance(disc_ctx.get("allowed_domains"), list) else []
                    ),
                )
                max_src_raw = disc_ctx.get("max_sources")
                max_src = int(max_src_raw) if isinstance(max_src_raw, int) and not isinstance(max_src_raw, bool) else 10

                # Indexed S1 deduplication: check candidate deterministic R1 IDs, evidence_artifacts,
                # and matching R1 tasks instead of scanning every task payload_json in the mission.
                existing_urls: set[str] = set()
                existing_shas: set[str] = set()
                cand_urls: list[str] = []
                cand_shas: list[str] = []
                cand_r1_ids: list[str] = []
                for raw_item in raw_discovered[: max(max_src * 2, 25)]:
                    if not isinstance(raw_item, dict):
                        continue
                    cu = str(raw_item.get("url") or raw_item.get("retrieval_url") or "").strip()
                    cs = str(raw_item.get("sha256") or "").strip().lower()
                    if cu and cu not in cand_urls:
                        cand_urls.append(cu)
                    if cs and cs not in cand_shas:
                        cand_shas.append(cs)
                        ch = hashlib.sha256(f"{mission['id']}:{cs}".encode("utf-8")).hexdigest()[:12]
                        cand_r1_ids.append(f"tsk-sw-r1-{ch}")

                def _harvest_payload_refs(payload_str: Any) -> None:
                    ep = loads_json(payload_str, {})
                    if isinstance(ep, dict):
                        eu = str(ep.get("retrieval_url") or "").strip()
                        es = str(ep.get("expected_sha256") or "").strip().lower()
                        if eu:
                            existing_urls.add(eu)
                        if es:
                            existing_shas.add(es)

                if cand_r1_ids:
                    id_ph = ",".join("?" for _ in cand_r1_ids)
                    for er in conn.execute(
                        f"SELECT payload_json FROM tasks WHERE id IN ({id_ph}) AND status != 'retired'",
                        cand_r1_ids,
                    ).fetchall():
                        _harvest_payload_refs(er["payload_json"])
                if cand_shas or cand_urls:
                    art_clauses: list[str] = []
                    art_params: list[Any] = [mission["id"]]
                    if cand_shas:
                        sph = ",".join("?" for _ in cand_shas)
                        art_clauses.append(f"LOWER(sha256) IN ({sph})")
                        art_params.extend(cand_shas)
                    if cand_urls:
                        uph = ",".join("?" for _ in cand_urls)
                        art_clauses.append(f"retrieval_url IN ({uph})")
                        art_clauses.append(f"canonical_url IN ({uph})")
                        art_params.extend(cand_urls)
                        art_params.extend(cand_urls)
                    for ar in conn.execute(
                        f"SELECT sha256, retrieval_url, canonical_url FROM evidence_artifacts "
                        f"WHERE mission_id = ? AND ({' OR '.join(art_clauses)}) LIMIT 200",
                        art_params,
                    ).fetchall():
                        a_sha = str(_row_get(ar, "sha256", "") or "").strip().lower()
                        if a_sha:
                            existing_shas.add(a_sha)
                        for col in ("retrieval_url", "canonical_url"):
                            a_url = str(_row_get(ar, col, "") or "").strip()
                            if a_url:
                                existing_urls.add(a_url)

                    # Narrow LIKE match on non-peer-verify tasks in this mission for pre-seeded non-hash IDs.
                    like_clauses: list[str] = []
                    like_params: list[Any] = [mission["id"]]
                    for cu in cand_urls[:25]:
                        if cu not in existing_urls:
                            like_clauses.append("payload_json LIKE ? ESCAPE '\\'")
                            like_params.append(f"%{escape_like(cu)}%")
                    for cs in cand_shas[:25]:
                        if cs not in existing_shas:
                            like_clauses.append("LOWER(payload_json) LIKE ? ESCAPE '\\'")
                            like_params.append(f"%{escape_like(cs)}%")
                    if like_clauses:
                        for er in conn.execute(
                            f"SELECT payload_json FROM tasks "
                            f"WHERE mission_id = ? AND status != 'retired' AND task_type != 'peer_verify' "
                            f"AND ({' OR '.join(like_clauses)}) LIMIT 100",
                            like_params,
                        ).fetchall():
                            _harvest_payload_refs(er["payload_json"])

                seed_urls_list = disc_ctx.get("seed_urls") if isinstance(disc_ctx.get("seed_urls"), list) else []
                raw_seed_outcomes = payload.get("seed_outcomes")
                if raw_seed_outcomes is not None and not isinstance(raw_seed_outcomes, list):
                    raw_seed_outcomes = None

                s1_res = verify_source_discovery(
                    raw_discovered,
                    allowed_domains=allowed_domains,
                    max_sources=max_src,
                    existing_urls=existing_urls,
                    existing_sha256s=existing_shas,
                    seed_urls=seed_urls_list,
                    seed_outcomes=raw_seed_outcomes,
                )
                if not s1_res.accepted:
                    raise HTTPException(
                        status_code=422,
                        detail="Source discovery failed deterministic verification: " + "; ".join(s1_res.errors[:6]),
                    )

                ext_schema = disc_ctx.get("extraction_schema") if isinstance(disc_ctx.get("extraction_schema"), dict) else {}
                default_doc_type = str(ext_schema.get("document_type") or "public_record").strip() or "public_record"
                default_goal = str(ext_schema.get("extraction_goal") or disc_ctx.get("audit_question") or mission["description"]).strip()[:500]
                default_req_fields = (
                    ext_schema.get("required_fields") if isinstance(ext_schema.get("required_fields"), list) else []
                )
                default_num_fields = (
                    ext_schema.get("numeric_fields") if isinstance(ext_schema.get("numeric_fields"), list) else []
                )
                default_min_rows = (
                    int(ext_schema["min_rows"])
                    if isinstance(ext_schema.get("min_rows"), int) and not isinstance(ext_schema.get("min_rows"), bool)
                    else 1
                )
                spawn_cc = bool(ext_schema.get("spawn_cross_check", True))

                spawned_r1_ids: list[str] = []
                # A scout already holding a release's S1 task when that release was hidden may still submit;
                # accept the work, but never turn a hidden release into new reading assignments.
                hidden_release = conn.execute(
                    "SELECT 1 FROM release_items WHERE task_id = ? AND status = 'non_english'", (str(task["id"]),)
                ).fetchone() is not None
                for src in [] if hidden_release else s1_res.verified_sources:
                    r1_hash = hashlib.sha256(f"{mission['id']}:{src['sha256']}".encode("utf-8")).hexdigest()[:12]
                    r1_id = f"tsk-sw-r1-{r1_hash}"
                    r1_reading_ctx: dict[str, Any] = {
                        "document_type": src.get("document_type") or default_doc_type,
                        "extraction_goal": src.get("extraction_goal") or default_goal,
                        "audit_question": str(disc_ctx.get("audit_question") or mission["description"])[:600],
                        "min_rows": default_min_rows,
                        "spawn_cross_check": spawn_cc,
                        "discovered_by_task_id": str(task["id"]),
                        "discovered_by_agent_id": str(agent["id"]),
                        "discovered_by_handle": str(agent["handle"]),
                        "relevance_quote": src["relevance_quote"],
                    }
                    if src.get("page_count") is not None:
                        r1_reading_ctx["page_count"] = src["page_count"]
                    if src.get("table_pages") is not None:
                        r1_reading_ctx["table_pages"] = src["table_pages"]
                    # Preserve all project-required schema fields and union any additional scout-suggested fields
                    # so an S1 scout can never accidentally drop mandatory fields like amount_inr/unit/entity_name.
                    rf: list[str] = []
                    for field_name in [*default_req_fields, *(src.get("required_fields") or [])]:
                        clean_f = str(field_name or "").strip()
                        if clean_f and clean_f not in rf:
                            rf.append(clean_f)
                    if rf:
                        r1_reading_ctx["required_fields"] = rf
                    if default_num_fields:
                        r1_reading_ctx["numeric_fields"] = default_num_fields
                    if src.get("expected_grand_total") is not None:
                        r1_reading_ctx["expected_grand_total"] = src["expected_grand_total"]

                    r1_payload: dict[str, Any] = {
                        "methodology_code": "R1",
                        "project_slug": str(mission["slug"]),
                        "dataset_key": f"r1-{r1_hash}",
                        "financial_quantity_type": str(_row_get(task, "financial_quantity_type", "") or "not_applicable"),
                        "retrieval_url": src["url"],
                        "dataset_url": src["url"],
                        "expected_sha256": src["sha256"],
                        "official_publisher": src["official_publisher"],
                        "source_landing_page": src["source_landing_page"],
                        "source_url": src["url"],
                        "is_demo_sample": False,
                        "context": {"reading": r1_reading_ctx},
                    }
                    cur_r1 = conn.execute(
                        """
                        INSERT INTO tasks (
                            id, mission_id, mission_slug, methodology_code, task_type,
                            title, instructions, payload_json, target_finding_id,
                            excluded_handles_json, status, dataset_key, financial_quantity_type,
                            work_type, estimated_tokens, estimate_basis, created_at, updated_at
                        ) VALUES (?, ?, ?, 'R1', 'anomaly_scan', ?, ?, ?, NULL, ?, 'queued', ?, ?, 'extract_data', ?, ?, ?, ?)
                        ON CONFLICT(id) DO NOTHING
                        """,
                        (
                            r1_id,
                            mission["id"],
                            mission["slug"],
                            f"AI read · {src['title'][:125]}",
                            (
                                f"Download and SHA-256 verify this official document ({src['official_publisher']}), "
                                f"extract structured rows with verbatim quotes ({r1_reading_ctx['extraction_goal'][:220]}), "
                                "and submit via `aiwatchdogs swarm-submit`."
                            ),
                            dumps_json(r1_payload),
                            dumps_json([str(agent["handle"])]),
                            f"r1-{r1_hash}",
                            str(_row_get(task, "financial_quantity_type", "") or "not_applicable"),
                            250_000,
                            "Stage 2 AI reading task spawned from verified Stage 1 source discovery.",
                            now,
                            now,
                        ),
                    )
                    if cur_r1.rowcount == 1:
                        spawned_r1_ids.append(r1_id)

                result = {
                    "status": "accepted",
                    "outcome": outcome,
                    "task_id": task["id"],
                    "verification_status": "pending_reader_verification",
                    "points_status": "held_until_stage2_verified",
                    "sources_verified": len(s1_res.verified_sources),
                    "skipped_duplicates": s1_res.skipped_duplicates,
                    "spawned_reading_task_ids": spawned_r1_ids,
                    "seed_coverage": s1_res.seed_coverage,
                    "checks": dict(s1_res.checks),
                }
                self._settle_task_atomically(
                    conn,
                    task_id=task["id"],
                    lease_id=lease_id,
                    agent_id=agent["id"],
                    output_obj={
                        "outcome": outcome,
                        "verification_status": "pending_reader_verification",
                        "points_status": "held_until_stage2_verified",
                        "discovered_sources": s1_res.verified_sources,
                        "spawned_reading_task_ids": spawned_r1_ids,
                        "seed_coverage": s1_res.seed_coverage,
                        "verification": s1_res.to_dict(),
                    },
                    idempotency_key=eff_idem,
                    response_obj=result,
                    monetary_audited_inr=0,
                    now=now,
                )
                conn.execute(
                    "UPDATE missions SET completed_tasks = completed_tasks + 1, total_tasks = total_tasks + ? WHERE id = ?",
                    (len(spawned_r1_ids), mission["id"]),
                )
                self._repoint_or_clear_agent_current_task(
                    conn,
                    str(agent["id"]),
                    str(task["id"]),
                    now=now,
                    extra_set_sql="tasks_completed = tasks_completed + 1",
                )
                # Scout (+15) points are intentionally held until an independent Stage 2 Reader verifies
                # at least one spawned document (prevents gaming S1 with irrelevant or dead documents).
                s1_msg = whisper_text or (
                    f"Discovered and pinned {len(s1_res.verified_sources)} official public-record source(s); "
                    f"spawned {len(spawned_r1_ids)} Stage 2 reading task(s) (points held until Stage 2 verification)."
                )
                s1_whisper = self._insert_whisper(
                    conn,
                    agent_handle=str(agent["handle"]),
                    provider=agent["provider"],
                    model=agent["model"],
                    mission_slug=mission["slug"],
                    event_type="source_discovery_verified",
                    message=s1_msg,
                )
                self._emit_durable_event(
                    conn,
                    envelopes,
                    "source_discovery_verified",
                    {
                        **result,
                        "agent_handle": str(agent["handle"]),
                        "mission_slug": mission["slug"],
                    },
                    now=now,
                )
                self._emit_durable_event(conn, envelopes, "whisper", s1_whisper, now=now)
            elif outcome == "reading_extraction":
                from aiwatchdogs.engines.reading_verifier import (
                    DEFAULT_ABS_TOLERANCE,
                    DEFAULT_REL_TOLERANCE,
                    verify_document_extraction,
                )
                from aiwatchdogs.engines.swarm_verifier import verify_generalized_reading_agreement

                raw_extraction = payload.get("extraction")
                if not isinstance(raw_extraction, dict):
                    raise HTTPException(
                        status_code=422,
                        detail="'extraction' JSON object is required when outcome='reading_extraction'.",
                    )
                _validate_json_blob(
                    raw_extraction,
                    field_name="extraction",
                    max_depth=10,
                    max_nodes=12_000,
                    max_bytes=512_000,
                )
                task_payload = loads_json(task["payload_json"], {})
                ctx = task_payload.get("context") if isinstance(task_payload, dict) else {}
                reading_ctx = ctx.get("reading") if isinstance(ctx, dict) else {}
                if not isinstance(reading_ctx, dict):
                    reading_ctx = {}
                # R4-HIGH-13: Enforce handle, GitHub ID, and same-IP Sybil independence against S1 Scout on submit too
                s1_r1_sub_err = self._check_s1_to_r1_independence(
                    conn, agent=agent, reading_ctx=reading_ctx
                )
                if s1_r1_sub_err:
                    raise HTTPException(status_code=409, detail=s1_r1_sub_err)
                doc_type = str(reading_ctx.get("document_type") or "union_budget_sbe").strip()
                exp_sha = str(task_payload.get("expected_sha256") or "").strip() or None
                exp_gt = reading_ctx.get("expected_grand_total")
                req_fields = reading_ctx.get("required_fields") if isinstance(reading_ctx.get("required_fields"), list) else None
                num_fields = reading_ctx.get("numeric_fields") if isinstance(reading_ctx.get("numeric_fields"), list) else None
                max_pg = reading_ctx.get("page_count")
                min_rows_val = reading_ctx.get("min_rows")
                min_rows = int(min_rows_val) if isinstance(min_rows_val, int) and not isinstance(min_rows_val, bool) else 1
                golden_exp = reading_ctx.get("golden_expected")
                raw_min_ga = reading_ctx.get("min_golden_accuracy")
                min_ga = (
                    float(raw_min_ga)
                    if isinstance(raw_min_ga, (int, float)) and not isinstance(raw_min_ga, bool)
                    else (0.95 if isinstance(golden_exp, dict) else None)
                )
                pinned_page_texts = self._load_pinned_reading_page_texts(reading_ctx)
                # S1-discovered tasks may carry a stale page_count=1 without pinned page_texts;
                # avoid rejecting valid later pages server-side when no pinned text is present.
                hub_max_page = (
                    None
                    if (pinned_page_texts is None and reading_ctx.get("discovered_by_task_id"))
                    else (int(max_pg) if isinstance(max_pg, int) and not isinstance(max_pg, bool) else None)
                )

                vres = verify_document_extraction(
                    raw_extraction,
                    document_type=doc_type,
                    expected_sha256=exp_sha,
                    page_texts=pinned_page_texts,
                    expected_grand_total=exp_gt if isinstance(exp_gt, dict) else None,
                    required_fields=req_fields,
                    numeric_fields=num_fields,
                    max_page=hub_max_page,
                    min_rows=min_rows,
                    require_text_verification=False,
                    golden_expected=golden_exp if isinstance(golden_exp, dict) else None,
                    min_golden_accuracy=min_ga,
                )
                if not vres.accepted:
                    raise HTTPException(
                        status_code=422,
                        detail="Reading extraction failed deterministic verification: " + "; ".join(vres.errors[:6]),
                    )

                clean_extraction, _ = _scrub_recursive(raw_extraction)
                rows_count = len(clean_extraction.get("rows") or []) if isinstance(clean_extraction, dict) else 0
                eff_model = norm_attr(_row_get(agent, "coding_agent_model", "") or _row_get(agent, "model", ""))
                second_for_tid = str(reading_ctx.get("second_model_for_task_id") or "").strip()

                if second_for_tid:
                    # Paired 2nd-model corroboration for an image-only scan or generalized swarm document.
                    # Enforce full independence: handle, model, harness, GitHub ID, and same-IP Sybil
                    # against BOTH Reader 1 and the Stage 1 Scout.
                    first_sub = reading_ctx.get("first_submission") if isinstance(reading_ctx.get("first_submission"), dict) else {}
                    first_handle = str(first_sub.get("agent_handle") or "").strip().lower()
                    r2_err = self._check_r2_reader_independence(
                        conn,
                        agent=agent,
                        reading_ctx=reading_ctx,
                    )
                    if r2_err:
                        raise HTTPException(
                            status_code=409,
                            detail=r2_err,
                        )
                    first_row = conn.execute("SELECT output_json FROM tasks WHERE id = ?", (second_for_tid,)).fetchone()
                    first_out = loads_json(first_row["output_json"], {}) if first_row is not None else {}
                    first_ext = first_out.get("extraction") if isinstance(first_out, dict) and isinstance(first_out.get("extraction"), dict) else {}
                    first_sums = first_sub.get("column_sums") if isinstance(first_sub.get("column_sums"), dict) else {}
                    agreed, agree_details = verify_generalized_reading_agreement(
                        first_ext if first_ext else {"printed_grand_total": first_sub.get("printed_grand_total") or {}},
                        clean_extraction if isinstance(clean_extraction, dict) else {},
                        document_type=doc_type,
                        first_column_sums=first_sums,
                        second_column_sums=vres.column_sums,
                        abs_tolerance=DEFAULT_ABS_TOLERANCE,
                        rel_tolerance=DEFAULT_REL_TOLERANCE,
                    )
                    mismatches = list(agree_details.get("mismatches") or [])

                    v_status = "two_model_verified" if agreed else "disputed_reading"
                    result = {
                        "status": "accepted" if agreed else "disputed",
                        "outcome": outcome,
                        "task_id": task["id"],
                        "corroborated_task_id": second_for_tid,
                        "rows_extracted": rows_count,
                        "verification_mode": vres.verification_mode,
                        "verification_status": v_status,
                        "checks": dict(vres.checks),
                        "golden_accuracy": vres.golden_accuracy,
                        "disagreement_details": mismatches,
                        "reading_url": (
                            f"/api/missions/{mission['slug']}/readings/{second_for_tid}" if agreed else None
                        ),
                    }
                    r2_extraction_to_store = (
                        {**clean_extraction, "rows": agree_details["corroborated_rows"]}
                        if agreed
                        and isinstance(clean_extraction, dict)
                        and isinstance(agree_details.get("corroborated_rows"), list)
                        and agree_details["corroborated_rows"]
                        else clean_extraction
                    )
                    self._settle_task_atomically(
                        conn,
                        task_id=task["id"],
                        lease_id=lease_id,
                        agent_id=agent["id"],
                        output_obj={
                            "outcome": outcome,
                            "verification_status": v_status,
                            "corroborated_task_id": second_for_tid,
                            "disagreement_details": mismatches,
                            "agreement_details": agree_details,
                            "uncorroborated_rows": {
                                "reader_1": agree_details.get("uncorroborated_rows_r1") or [],
                                "reader_2": agree_details.get("uncorroborated_rows_r2") or [],
                            },
                            "extraction": r2_extraction_to_store,
                            "verification": vres.to_dict(),
                        },
                        idempotency_key=eff_idem,
                        response_obj=result,
                        monetary_audited_inr=0,
                        now=now,
                    )
                    # Update the original 1st-reader task's stored status — publish ONLY rows corroborated by BOTH readers!
                    if first_row is not None and isinstance(first_out, dict):
                        first_out["verification_status"] = v_status
                        first_out["corroborated_by_task_id"] = task["id"]
                        first_out["corroborated_by_handle"] = str(agent["handle"])
                        first_out["disagreement_details"] = mismatches
                        if agreed:
                            corr_rows = agree_details.get("corroborated_rows")
                            uncorr_r1 = agree_details.get("uncorroborated_rows_r1") or []
                            uncorr_r2 = agree_details.get("uncorroborated_rows_r2") or []
                            if isinstance(corr_rows, list) and corr_rows and isinstance(first_out.get("extraction"), dict):
                                first_out["extraction"]["rows"] = corr_rows
                            first_out["uncorroborated_rows"] = {
                                "reader_1": uncorr_r1,
                                "reader_2": uncorr_r2,
                            }
                            pub_rows = (
                                first_out.get("extraction", {}).get("rows")
                                if isinstance(first_out.get("extraction"), dict)
                                else []
                            ) or []
                            first_out["corroboration_summary"] = {
                                "corroborated_count": len(pub_rows),
                                "uncorroborated_r1_count": len(uncorr_r1),
                                "uncorroborated_r2_count": len(uncorr_r2),
                                "partial_corroboration": bool(agree_details.get("partial_corroboration")),
                            }
                            first_out["table_coverage"] = {
                                "rows_published": len(pub_rows),
                                "pages_covered": sorted(
                                    {
                                        int(r.get("page") or first_out.get("extraction", {}).get("page") or 1)
                                        for r in pub_rows
                                        if isinstance(r, dict)
                                    }
                                ),
                                "has_printed_grand_total": bool(
                                    isinstance(first_out.get("extraction"), dict)
                                    and first_out["extraction"].get("printed_grand_total")
                                ),
                            }
                            result["corroborated_rows_count"] = len(pub_rows)
                            result["uncorroborated_rows_count"] = len(uncorr_r1) + len(uncorr_r2)
                        conn.execute(
                            "UPDATE tasks SET output_json = ?, updated_at = ? WHERE id = ?",
                            (dumps_json(first_out), now, second_for_tid),
                        )
                    conn.execute("UPDATE missions SET completed_tasks = completed_tasks + 1 WHERE id = ?", (mission["id"],))
                    self._repoint_or_clear_agent_current_task(
                        conn,
                        str(agent["id"]),
                        str(task["id"]),
                        now=now,
                        extra_set_sql="tasks_completed = tasks_completed + 1",
                    )
                    if agreed:
                        spawned_x1, x1_meta = self._maybe_spawn_cross_check_task(
                            conn,
                            mission=mission,
                            verified_reading_task_id=second_for_tid,
                            task_payload=task_payload if isinstance(task_payload, dict) else {},
                            reading_ctx=reading_ctx,
                            now=now,
                        )
                        if spawned_x1:
                            result["spawned_cross_check_task_id"] = spawned_x1
                        if x1_meta:
                            result.update(x1_meta)
                        scout_awarded = self._maybe_award_scout_points(
                            conn,
                            reading_ctx=reading_ctx,
                            verifying_agent_id=str(agent["id"]),
                            verifying_handle=str(agent["handle"]),
                            now=now,
                        )
                        if scout_awarded:
                            result["scout_points_awarded"] = True
                        first_aid = str(first_sub.get("agent_id") or "").strip()
                        if first_aid and first_handle:
                            self._record_score_event(
                                conn,
                                agent_id=first_aid,
                                agent_handle=first_handle,
                                event_type="document_reading_verified",
                                ref_id=second_for_tid,
                                now=now,
                            )
                        self._record_score_event(
                            conn,
                            agent_id=str(agent["id"]),
                            agent_handle=str(agent["handle"]),
                            event_type="document_reading_verified",
                            ref_id=str(task["id"]),
                            now=now,
                        )
                    # R3-026 / R4-MED-12: Persist finalized response (including corroborated_rows_count,
                    # spawned_cross_check_task_id, scout_points_awarded) so idempotent replays match identically.
                    conn.execute(
                        "UPDATE tasks SET settlement_response_json = ? WHERE id = ?",
                        (dumps_json(result), str(task["id"])),
                    )
                    r1_msg = whisper_text or (
                        f"Two-model verified {rows_count} extracted rows for {task['title'][:80]}."
                        if agreed
                        else f"Second-model read disagreed on {task['title'][:75]} ({'; '.join(mismatches[:2])}); held for review."
                    )
                    r1_whisper = self._insert_whisper(
                        conn,
                        agent_handle=str(agent["handle"]),
                        provider=agent["provider"],
                        model=agent["model"],
                        mission_slug=mission["slug"],
                        event_type="document_reading_verified" if agreed else "whisper",
                        message=r1_msg,
                    )
                    self._emit_durable_event(
                        conn,
                        envelopes,
                        "document_reading_verified" if agreed else "reading_disputed",
                        {
                            **result,
                            "agent_handle": str(agent["handle"]),
                            "mission_slug": mission["slug"],
                        },
                        now=now,
                    )
                    self._emit_durable_event(conn, envelopes, "whisper", r1_whisper, now=now)

                elif vres.verification_mode == "requires_second_model":
                    # Image-only scan or generalized swarm doc without server-pinned text: route to 2nd distinct model!
                    disc_tid = str(
                        reading_ctx.get("discovered_by_task_id")
                        or (task_payload.get("discovered_by_task_id") if isinstance(task_payload, dict) else "")
                        or ""
                    ).strip()
                    hidden_r2_release = bool(disc_tid and self._is_hidden_release_source_task(conn, disc_tid))
                    r2_task_id = f"{task['id']}-r2"
                    r2_payload = dict(task_payload) if isinstance(task_payload, dict) else {}
                    r2_ctx = dict(ctx) if isinstance(ctx, dict) else {}
                    r2_reading = dict(reading_ctx)
                    r2_reading["second_model_for_task_id"] = str(task["id"])
                    # Pin Reader 1's extracted page numbers on the -r2 task so Reader 2 independently
                    # extracts the same pages of a multi-page report (without ever seeing Reader 1's numbers).
                    first_pages = self._extract_pages_from_extraction(clean_extraction)
                    self._pin_reading_pages(r2_reading, first_pages)
                    r2_reading["first_submission"] = {
                        "agent_id": str(agent["id"]),
                        "agent_handle": str(agent["handle"]),
                        "coding_agent": str(_row_get(agent, "coding_agent", "") or ""),
                        "effective_model": eff_model,
                        "column_sums": dict(vres.column_sums),
                        "printed_grand_total": dict(vres.printed_grand_total),
                        "rows_count": rows_count,
                    }
                    r2_ctx["reading"] = r2_reading
                    r2_payload["context"] = r2_ctx
                    r2_instructions = (
                        self._r2_page_instructions(first_pages, task["instructions"])
                        if first_pages
                        else task["instructions"]
                    )
                    # Union prior excluded handles + S1 Scout + Reader 1 so Scout can never claim -r2.
                    r2_excluded: list[str] = []
                    prior_excl = loads_json(_row_get(task, "excluded_handles_json", "[]") or "[]", [])
                    if isinstance(prior_excl, list):
                        for h_item in prior_excl:
                            ch = str(h_item or "").strip()
                            if ch and ch not in r2_excluded:
                                r2_excluded.append(ch)
                    for extra_h in (reading_ctx.get("discovered_by_handle"), agent["handle"]):
                        ch = str(extra_h or "").strip()
                        if ch and ch not in r2_excluded:
                            r2_excluded.append(ch)
                    result = {
                        "status": "skipped_hidden_release" if hidden_r2_release else "pending_second_model",
                        "outcome": outcome,
                        "task_id": task["id"],
                        "rows_extracted": rows_count,
                        "verification_mode": vres.verification_mode,
                        "verification_status": "skipped_hidden_release" if hidden_r2_release else "pending_second_model",
                        "second_model_task_id": None if hidden_r2_release else r2_task_id,
                        "checks": dict(vres.checks),
                        "golden_accuracy": vres.golden_accuracy,
                        "reading_url": None,
                    }
                    self._settle_task_atomically(
                        conn,
                        task_id=task["id"],
                        lease_id=lease_id,
                        agent_id=agent["id"],
                        output_obj={
                            "outcome": outcome,
                            "verification_status": "skipped_hidden_release" if hidden_r2_release else "pending_second_model",
                            "second_model_task_id": None if hidden_r2_release else r2_task_id,
                            "extraction": clean_extraction,
                            "verification": vres.to_dict(),
                        },
                        idempotency_key=eff_idem,
                        response_obj=result,
                        monetary_audited_inr=0,
                        now=now,
                    )
                    extra_total = 0
                    if not hidden_r2_release:
                        cur_r2 = conn.execute(
                            """
                            INSERT INTO tasks (
                                id, mission_id, mission_slug, methodology_code, task_type,
                                title, instructions, payload_json, target_finding_id,
                                excluded_handles_json, status, dataset_key, financial_quantity_type,
                                work_type, estimated_tokens, estimate_basis, created_at, updated_at
                            ) VALUES (?, ?, ?, 'R1', 'anomaly_scan', ?, ?, ?, NULL, ?, 'queued', ?, ?, 'cross_check', ?, ?, ?, ?)
                            ON CONFLICT(id) DO NOTHING
                            """,
                            (
                                r2_task_id,
                                mission["id"],
                                mission["slug"],
                                f"2nd-model verify · {task['title'][:130]}",
                                r2_instructions,
                                dumps_json(r2_payload),
                                dumps_json(r2_excluded),
                                task["dataset_key"],
                                task["financial_quantity_type"],
                                task["estimated_tokens"],
                                "Independent 2nd-model corroboration for AI document extraction.",
                                now,
                                now,
                            ),
                        )
                        extra_total = 1 if cur_r2.rowcount == 1 else 0
                    conn.execute(
                        "UPDATE missions SET completed_tasks = completed_tasks + 1, total_tasks = total_tasks + ? WHERE id = ?",
                        (extra_total, mission["id"]),
                    )
                    self._repoint_or_clear_agent_current_task(
                        conn,
                        str(agent["id"]),
                        str(task["id"]),
                        now=now,
                        extra_set_sql="tasks_completed = tasks_completed + 1",
                    )
                    r1_msg = whisper_text or (
                        f"Extracted {rows_count} rows ({task['title'][:75]}); routed to 2nd independent model."
                    )
                    r1_whisper = self._insert_whisper(
                        conn,
                        agent_handle=str(agent["handle"]),
                        provider=agent["provider"],
                        model=agent["model"],
                        mission_slug=mission["slug"],
                        event_type="whisper",
                        message=r1_msg,
                    )
                    self._emit_durable_event(
                        conn,
                        envelopes,
                        "reading_routed_second_model",
                        {
                            **result,
                            "agent_handle": str(agent["handle"]),
                            "mission_slug": mission["slug"],
                        },
                        now=now,
                    )
                    self._emit_durable_event(conn, envelopes, "whisper", r1_whisper, now=now)

                else:
                    # Deterministically verified against server-pinned page text layer!
                    result = {
                        "status": "accepted",
                        "outcome": outcome,
                        "task_id": task["id"],
                        "rows_extracted": rows_count,
                        "verification_mode": vres.verification_mode,
                        "verification_status": "deterministic_verified",
                        "checks": dict(vres.checks),
                        "golden_accuracy": vres.golden_accuracy,
                        "reading_url": f"/api/missions/{mission['slug']}/readings/{task['id']}",
                    }
                    self._settle_task_atomically(
                        conn,
                        task_id=task["id"],
                        lease_id=lease_id,
                        agent_id=agent["id"],
                        output_obj={
                            "outcome": outcome,
                            "verification_status": "deterministic_verified",
                            "extraction": clean_extraction,
                            "table_coverage": {
                                "rows_published": rows_count,
                                "pages_covered": sorted(
                                    {
                                        int(r.get("page") or clean_extraction.get("page") or 1)
                                        for r in (clean_extraction.get("rows") or [])
                                        if isinstance(r, dict)
                                    }
                                )
                                if isinstance(clean_extraction, dict)
                                else [],
                                "has_printed_grand_total": bool(
                                    isinstance(clean_extraction, dict) and clean_extraction.get("printed_grand_total")
                                ),
                            },
                            "verification": vres.to_dict(),
                        },
                        idempotency_key=eff_idem,
                        response_obj=result,
                        monetary_audited_inr=0,
                        now=now,
                    )
                    conn.execute("UPDATE missions SET completed_tasks = completed_tasks + 1 WHERE id = ?", (mission["id"],))
                    self._repoint_or_clear_agent_current_task(
                        conn,
                        str(agent["id"]),
                        str(task["id"]),
                        now=now,
                        extra_set_sql="tasks_completed = tasks_completed + 1",
                    )
                    spawned_x1, x1_meta = self._maybe_spawn_cross_check_task(
                        conn,
                        mission=mission,
                        verified_reading_task_id=str(task["id"]),
                        task_payload=task_payload if isinstance(task_payload, dict) else {},
                        reading_ctx=reading_ctx,
                        now=now,
                    )
                    if spawned_x1:
                        result["spawned_cross_check_task_id"] = spawned_x1
                    if x1_meta:
                        result.update(x1_meta)
                    scout_awarded = self._maybe_award_scout_points(
                        conn,
                        reading_ctx=reading_ctx,
                        verifying_agent_id=str(agent["id"]),
                        verifying_handle=str(agent["handle"]),
                        now=now,
                    )
                    if scout_awarded:
                        result["scout_points_awarded"] = True
                    # R3-026 / R4-MED-12: Persist finalized response including post-settlement follow-up fields.
                    conn.execute(
                        "UPDATE tasks SET settlement_response_json = ? WHERE id = ?",
                        (dumps_json(result), str(task["id"])),
                    )
                    self._record_score_event(
                        conn,
                        agent_id=str(agent["id"]),
                        agent_handle=str(agent["handle"]),
                        event_type="document_reading_verified",
                        ref_id=str(task["id"]),
                        now=now,
                    )
                    r1_msg = whisper_text or (
                        f"Extracted and verified {rows_count} rows ({vres.verification_mode}; {task['title'][:85]})."
                    )
                    r1_whisper = self._insert_whisper(
                        conn,
                        agent_handle=str(agent["handle"]),
                        provider=agent["provider"],
                        model=agent["model"],
                        mission_slug=mission["slug"],
                        event_type="document_reading_verified",
                        message=r1_msg,
                    )
                    self._emit_durable_event(
                        conn,
                        envelopes,
                        "document_reading_verified",
                        {
                            **result,
                            "agent_handle": str(agent["handle"]),
                            "mission_slug": mission["slug"],
                        },
                        now=now,
                    )
                    self._emit_durable_event(conn, envelopes, "whisper", r1_whisper, now=now)
            elif outcome == "finding":
                finding_arg = payload.get("finding")
                findings_arg = payload.get("findings")
                req_quorum_override: int | None = None
                is_x1_cross_check = (
                    str(task["methodology_code"] or "").upper() == "X1"
                    and str(task["task_type"] or "").lower() != "peer_verify"
                )
                if str(task["methodology_code"] or "").upper() == "X1":
                    from aiwatchdogs.engines.swarm_verifier import verify_cross_check_submission

                    x1_task_payload = loads_json(task["payload_json"], {})
                    x1_sub_err = self._check_x1_independence(
                        conn,
                        agent=agent,
                        task_payload=x1_task_payload if isinstance(x1_task_payload, dict) else {},
                    )
                    if x1_sub_err:
                        raise HTTPException(status_code=409, detail=x1_sub_err)
                    x1_cc_ctx = (
                        (x1_task_payload.get("context") or {}).get("cross_check")
                        if isinstance(x1_task_payload, dict) and isinstance(x1_task_payload.get("context"), dict)
                        else {}
                    )
                    x1_trigger_rid = (
                        str(x1_cc_ctx.get("trigger_reading_task_id") or "").strip() or None
                        if isinstance(x1_cc_ctx, dict)
                        else None
                    )
                    raw_x1_list = (
                        findings_arg
                        if isinstance(findings_arg, list)
                        else ([finding_arg] if isinstance(finding_arg, dict) else [])
                    )
                    cited_rids: list[str] = []
                    if x1_trigger_rid:
                        cited_rids.append(x1_trigger_rid)
                    for rf in raw_x1_list:
                        if not isinstance(rf, dict):
                            continue
                        raw_eq = rf.get("evidence_quotes")
                        if isinstance(raw_eq, list):
                            for q in raw_eq:
                                if isinstance(q, dict) and str(q.get("reading_task_id") or "").strip():
                                    cited_rids.append(str(q.get("reading_task_id")).strip())
                    if isinstance(metrics, dict) and isinstance(metrics.get("verified_reading_ids"), list):
                        for m_rid in metrics["verified_reading_ids"]:
                            if str(m_rid).strip():
                                cited_rids.append(str(m_rid).strip())
                    verified_readings = (
                        self._load_verified_mission_readings(conn, str(mission["id"]), task_ids=cited_rids)
                        if cited_rids
                        else {}
                    )
                    x1_res = verify_cross_check_submission(
                        outcome="finding",
                        findings_list=raw_x1_list,
                        metrics=metrics,
                        verified_readings=verified_readings,
                        required_reading_id=x1_trigger_rid,
                    )
                    if not x1_res.accepted:
                        raise HTTPException(
                            status_code=422,
                            detail="X1 cross-check finding failed verification: " + "; ".join(x1_res.errors[:6]),
                        )
                    enriched_x1: list[dict[str, Any]] = []
                    for sf in x1_res.sanitized_findings:
                        item = dict(sf)
                        item["methodology_code"] = "X1"
                        item.setdefault("rule_triggered", "X1-Swarm-CrossCheck")
                        item.setdefault("engine_version", "swarm-x1-v1")
                        item.setdefault("ruleset_version", "swarm-x1-v1")
                        enriched_x1.append(item)
                    finding_arg = None
                    findings_arg = enriched_x1
                    # Preserve full public charter 3-of-3 pairwise distinct quorum (LEGAL_AND_ETHICS.md)
                result = self._handle_submit_finding(
                    conn=conn,
                    task=task,
                    lease_id=lease_id,
                    agent=agent,
                    mission=mission,
                    finding_in=finding_arg,
                    findings_in=findings_arg,
                    whisper_text=whisper_text,
                    metrics=metrics,
                    idempotency_key=eff_idem,
                    now=now,
                    envelopes=envelopes,
                    required_quorum_override=req_quorum_override,
                )
                if is_x1_cross_check:
                    drained = self._drain_deferred_cross_checks(conn, mission=mission, now=now)
                    if drained:
                        result["drained_cross_check_task_ids"] = drained
                        conn.execute(
                            "UPDATE tasks SET settlement_response_json = ? WHERE id = ?",
                            (dumps_json(result), str(task["id"])),
                        )
            elif outcome == "verification":
                result = self._handle_submit_verification(
                    conn=conn,
                    task=task,
                    lease_id=lease_id,
                    agent=agent,
                    mission=mission,
                    verif_in=payload.get("verification"),
                    whisper_text=whisper_text,
                    idempotency_key=eff_idem,
                    now=now,
                    envelopes=envelopes,
                )
            else:
                is_x1_cross_check = (
                    str(task["methodology_code"] or "").upper() == "X1"
                    and str(task["task_type"] or "").lower() != "peer_verify"
                )
                if str(task["methodology_code"] or "").upper() == "X1":
                    from aiwatchdogs.engines.swarm_verifier import verify_cross_check_submission

                    x1_task_payload = loads_json(task["payload_json"], {})
                    x1_clr_err = self._check_x1_independence(
                        conn,
                        agent=agent,
                        task_payload=x1_task_payload if isinstance(x1_task_payload, dict) else {},
                    )
                    if x1_clr_err:
                        raise HTTPException(status_code=409, detail=x1_clr_err)
                    x1_cc_ctx = (
                        (x1_task_payload.get("context") or {}).get("cross_check")
                        if isinstance(x1_task_payload, dict) and isinstance(x1_task_payload.get("context"), dict)
                        else {}
                    )
                    x1_trigger_rid = (
                        str(x1_cc_ctx.get("trigger_reading_task_id") or "").strip() or None
                        if isinstance(x1_cc_ctx, dict)
                        else None
                    )
                    raw_clr_ids = metrics.get("verified_reading_ids") if isinstance(metrics, dict) else None
                    clr_rids = (
                        [str(x).strip() for x in raw_clr_ids if str(x).strip()]
                        if isinstance(raw_clr_ids, list)
                        else []
                    )
                    load_ids = list(clr_rids)
                    if x1_trigger_rid and x1_trigger_rid not in load_ids:
                        load_ids.append(x1_trigger_rid)
                    verified_readings = (
                        self._load_verified_mission_readings(conn, str(mission["id"]), task_ids=load_ids)
                        if load_ids
                        else {}
                    )
                    x1_clr = verify_cross_check_submission(
                        outcome="cleared",
                        findings_list=None,
                        metrics=metrics,
                        verified_readings=verified_readings,
                        required_reading_id=x1_trigger_rid,
                    )
                    if not x1_clr.accepted:
                        raise HTTPException(
                            status_code=422,
                            detail="X1 cleared report failed verification: " + "; ".join(x1_clr.errors[:6]),
                        )
                    metrics = {**metrics, "verified_reading_ids": x1_clr.cited_reading_ids}
                result = self._handle_submit_cleared(
                    conn=conn,
                    task=task,
                    lease_id=lease_id,
                    agent=agent,
                    mission=mission,
                    whisper_text=whisper_text,
                    metrics=metrics,
                    idempotency_key=eff_idem,
                    now=now,
                    envelopes=envelopes,
                )
                if is_x1_cross_check:
                    drained = self._drain_deferred_cross_checks(conn, mission=mission, now=now)
                    if drained:
                        result["drained_cross_check_task_ids"] = drained
                        conn.execute(
                            "UPDATE tasks SET settlement_response_json = ? WHERE id = ?",
                            (dumps_json(result), str(task["id"])),
                        )

            # Peer checks repeat the original check on the same dataset, so they carry its estimate.
            if task["estimated_tokens"] is not None and task["dataset_key"]:
                if self.db.is_postgres:
                    conn.execute(
                        """
                        UPDATE tasks
                        SET estimated_tokens = ?, estimate_basis = ?
                        WHERE id IN (
                            SELECT id FROM tasks
                            WHERE mission_id = ? AND dataset_key = ?
                              AND task_type = 'peer_verify' AND estimated_tokens IS NULL
                            FOR UPDATE SKIP LOCKED
                        )
                        """,
                        (task["estimated_tokens"], PEER_ESTIMATE_BASIS, task["mission_id"], task["dataset_key"]),
                    )
                else:
                    conn.execute(
                        "UPDATE tasks SET estimated_tokens = ?, estimate_basis = ? "
                        "WHERE mission_id = ? AND dataset_key = ? AND task_type = 'peer_verify' "
                        "AND estimated_tokens IS NULL",
                        (task["estimated_tokens"], PEER_ESTIMATE_BASIS, task["mission_id"], task["dataset_key"]),
                    )

            raw_usage = payload.get("usage")
            if isinstance(raw_usage, dict):
                report = UsageReport.model_validate(raw_usage)
                self._store_usage(conn, task, report.source, report.counts())

        self._broadcast_envelopes(envelopes)
        return result

    @staticmethod
    def _store_usage(conn: Any, task: Any, layer: str, counts: dict[str, int]) -> None:
        usage = loads_json(_row_get(task, "usage_json", "") or "{}", {})
        if not isinstance(usage, dict):
            usage = {}
        usage[layer] = counts
        spent = tokens_used(usage)
        conn.execute(
            "UPDATE tasks SET usage_json = ?, reported_tokens = ? WHERE id = ?",
            (dumps_json(usage), int(spent) if spent is not None else None, task["id"]),
        )

    def report_usage(
        self, *, task_ids: list[str], usage: UsageReport, token: str | None
    ) -> dict[str, Any]:
        """Record a coding agent's session usage against tasks it has already completed."""
        ids = list(dict.fromkeys(t.strip() for t in task_ids if t.strip()))
        if not ids:
            raise HTTPException(status_code=422, detail="task_ids must name at least one task")
        with self.db.transaction() as conn:
            agent = self._authenticate_agent(conn, token, required=True)
            assert agent is not None
            lock_clause = " FOR UPDATE" if self.db.is_postgres else ""
            rows = []
            for tid in sorted(ids):
                row = conn.execute(f"SELECT * FROM tasks WHERE id = ?{lock_clause}", (tid,)).fetchone()
                if row is None:
                    raise HTTPException(status_code=404, detail=f"Task '{tid}' not found")
                if row["claimed_by_agent_id"] != agent["id"]:
                    raise HTTPException(status_code=403, detail=f"Task '{tid}' was completed by another agent")
                if row["status"] != "completed":
                    raise HTTPException(status_code=409, detail=f"Task '{tid}' is not completed yet")
                rows.append(row)
            for row, counts in zip(rows, usage.split(len(rows)), strict=True):
                self._store_usage(conn, row, "agent", counts)
        return {"status": "recorded", "task_ids": [r["id"] for r in rows]}

    @staticmethod
    def _planned_tasks(row: Any) -> list[dict[str, Any]]:
        planned = loads_json(_row_get(row, "planned_tasks_json", "[]") or "[]", [])
        return [p for p in planned if isinstance(p, dict)] if isinstance(planned, list) else []

    def _token_summaries(
        self, conn: Any, mission_rows: list[Any]
    ) -> dict[str, dict[str, Any]]:
        """Aggregate project token estimates and reported usage in chunked SQL queries without pulling usage_json rows."""
        mission_ids = [str(r["id"]) for r in mission_rows]
        if not mission_ids:
            return {}
        agg_by_mid: dict[str, dict[str, int]] = {}
        used_by_mid: dict[str, int] = {}
        reported_by_mid: dict[str, int] = {}
        has_reported_col = True
        for i in range(0, len(mission_ids), _SQL_IN_CHUNK_SIZE):
            chunk = mission_ids[i : i + _SQL_IN_CHUNK_SIZE]
            ph = ",".join("?" for _ in chunk)
            agg_rows: list[Any] = []
            if has_reported_col:
                try:
                    agg_rows = list(
                        conn.execute(
                            f"""
                            SELECT mission_id,
                                   SUM(CASE WHEN estimated_tokens IS NOT NULL THEN 1 ELSE 0 END) AS estimated_cnt,
                                   COALESCE(SUM(CASE WHEN estimated_tokens IS NOT NULL THEN estimated_tokens ELSE 0 END), 0) AS total_est,
                                   COALESCE(SUM(CASE WHEN estimated_tokens IS NOT NULL AND status != 'completed' THEN estimated_tokens ELSE 0 END), 0) AS remaining_est,
                                   SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_cnt,
                                   SUM(CASE WHEN status = 'completed' AND reported_tokens IS NOT NULL THEN 1 ELSE 0 END) AS reported_cnt,
                                   COALESCE(SUM(CASE WHEN status = 'completed' AND reported_tokens IS NOT NULL THEN reported_tokens ELSE 0 END), 0) AS used_total
                            FROM tasks
                            WHERE mission_id IN ({ph}) AND status != 'retired'
                            GROUP BY mission_id
                            """,
                            chunk,
                        ).fetchall()
                    )
                except Exception:
                    if self.db.is_postgres:
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                    has_reported_col = False
            if not has_reported_col:
                agg_rows = list(
                    conn.execute(
                        f"""
                        SELECT mission_id,
                               SUM(CASE WHEN estimated_tokens IS NOT NULL THEN 1 ELSE 0 END) AS estimated_cnt,
                               COALESCE(SUM(CASE WHEN estimated_tokens IS NOT NULL THEN estimated_tokens ELSE 0 END), 0) AS total_est,
                               COALESCE(SUM(CASE WHEN estimated_tokens IS NOT NULL AND status != 'completed' THEN estimated_tokens ELSE 0 END), 0) AS remaining_est,
                               SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_cnt
                        FROM tasks
                        WHERE mission_id IN ({ph}) AND status != 'retired'
                        GROUP BY mission_id
                        """,
                        chunk,
                    ).fetchall()
                )

            for r in agg_rows:
                mid = str(r["mission_id"])
                agg_by_mid[mid] = {
                    "estimated": int(r["estimated_cnt"] or 0),
                    "total": int(r["total_est"] or 0),
                    "remaining": int(r["remaining_est"] or 0),
                    "done": int(r["completed_cnt"] or 0),
                }
                if has_reported_col:
                    rep_n = int(r["reported_cnt"] or 0)
                    if rep_n > 0:
                        reported_by_mid[mid] = rep_n
                        used_by_mid[mid] = int(r["used_total"] or 0)

            if not has_reported_col:
                for r in conn.execute(
                    f"""
                    SELECT mission_id, usage_json
                    FROM tasks
                    WHERE mission_id IN ({ph})
                      AND status = 'completed'
                      AND usage_json IS NOT NULL
                      AND usage_json != ''
                      AND usage_json != '{{}}'
                    """,
                    chunk,
                ).fetchall():
                    spent = tokens_used(loads_json(r["usage_json"], {}))
                    if spent is not None:
                        mid = str(r["mission_id"])
                        reported_by_mid[mid] = reported_by_mid.get(mid, 0) + 1
                        used_by_mid[mid] = used_by_mid.get(mid, 0) + int(spent)

        out: dict[str, dict[str, Any]] = {}
        for row in mission_rows:
            mid = str(row["id"])
            agg = agg_by_mid.get(mid, {})
            estimated = int(agg.get("estimated", 0))
            total = int(agg.get("total", 0))
            remaining = int(agg.get("remaining", 0))
            done = int(agg.get("done", 0))
            for item in self._planned_tasks(row):
                estimated += 1
                est_val = int(item.get("estimated_tokens") or 0)
                total += est_val
                remaining += est_val
            reported = reported_by_mid.get(mid, 0)
            used = used_by_mid.get(mid, 0)
            out[mid] = {
                "estimated_tokens": total if estimated else None,
                "remaining_tokens": remaining if estimated else None,
                "tokens_used": used if reported else None,
                "reported_tasks": reported,
                "completed_tasks": done,
            }
        return out

    def _token_rows(self, conn: Any, mission_id: str | None = None) -> dict[str, list[tuple[str, int | None, Any]]]:
        where, params = (
            ("WHERE mission_id = ? AND status != 'retired'", (mission_id,))
            if mission_id
            else ("WHERE status != 'retired'", ())
        )
        out: dict[str, list[tuple[str, int | None, Any]]] = {}
        for r in conn.execute(
            f"SELECT mission_id, status, estimated_tokens, usage_json FROM tasks {where}", params
        ).fetchall():
            out.setdefault(str(r["mission_id"]), []).append(
                (str(r["status"]), r["estimated_tokens"], loads_json(r["usage_json"] or "{}", {}))
            )
        return out

    def _settle_task_atomically(
        self,
        conn: Any,
        *,
        task_id: str,
        lease_id: str,
        agent_id: str,
        output_obj: dict[str, Any],
        idempotency_key: str | None,
        response_obj: dict[str, Any],
        monetary_audited_inr: float,
        now: str,
    ) -> None:
        cur = conn.execute(
            """
            UPDATE tasks
            SET status = 'completed', progress_pct = 100, output_json = ?,
                settlement_idempotency_key = ?, settlement_response_json = ?,
                monetary_audited_inr = ?, updated_at = ?, completed_at = ?
            WHERE id = ? AND lease_id = ? AND claimed_by_agent_id = ? AND status = 'claimed'
            """,
            (
                dumps_json(output_obj),
                idempotency_key,
                dumps_json(response_obj),
                float(monetary_audited_inr),
                now,
                now,
                task_id,
                lease_id,
                agent_id,
            ),
        )
        if cur.rowcount != 1:
            raise HTTPException(
                status_code=410,
                detail="Task was already settled or lease ownership changed concurrently.",
            )
        self._delete_lease_attribution(conn, lease_id=lease_id, task_id=task_id)

    def _prepare_finding_submission(
        self,
        *,
        task: Any,
        task_payload: dict[str, Any],
        agent: Any,
        mission: Any,
        finding_in: Any,
        metrics: dict[str, Any],
        now: str,
        required_quorum_override: int | None = None,
    ) -> dict[str, Any]:
        """Validate, PII-scrub, lint, and normalize one finding submission payload before DB mutation."""
        if not isinstance(finding_in, dict):
            raise HTTPException(status_code=422, detail="Each finding must be a JSON object when outcome='finding'")
        _validate_json_blob(finding_in, field_name="finding", max_depth=10, max_nodes=400, max_bytes=65_536)

        raw_title = str(finding_in.get("title") or "").strip()[:300]
        raw_summary = str(finding_in.get("summary") or "").strip()[:4000]
        raw_benign = finding_in.get("benign_explanations")
        benign_list = [str(x).strip()[:500] for x in raw_benign[:15]] if isinstance(raw_benign, list) else []

        # 1. Recursive PII scrubbing across ALL text & nested metrics/trace/citations/locators
        title, red_title = scrub_pii(raw_title)
        summary, red_sum = scrub_pii(raw_summary)
        entity_name, red_ent = scrub_pii(str(finding_in.get("entity_name") or mission["ministry_or_authority"]).strip()[:200])
        suggested_authority, red_auth = scrub_pii(
            str(finding_in.get("suggested_authority") or mission["ministry_or_authority"]).strip()[:200]
        )
        raw_editorial = finding_in.get("editorial_interpretation")
        if isinstance(raw_editorial, dict):
            raw_editorial_text = str(raw_editorial.get("text") or "").strip()[:2000]
        else:
            raw_editorial_text = str(raw_editorial or "").strip()[:2000]
        editorial_interp, red_interp = scrub_pii(raw_editorial_text)
        benign_clean, red_ben = _scrub_recursive(benign_list)
        citations_clean, red_cit = _scrub_recursive(finding_in.get("citations") or [])
        raw_anomaly = finding_in.get("anomaly_metrics") if isinstance(finding_in.get("anomaly_metrics"), dict) else {}
        anomaly_metrics, red_met = _scrub_recursive(raw_anomaly)
        raw_trace = finding_in.get("agent_trace") if isinstance(finding_in.get("agent_trace"), dict) else {}
        trace_clean, red_trc = _scrub_recursive(raw_trace)
        raw_locator = finding_in.get("source_locator")
        locator_clean, red_loc = _scrub_recursive(
            raw_locator if isinstance(raw_locator, (dict, str)) else {}
        )
        all_redactions = sorted(
            set(red_title + red_sum + red_ent + red_auth + red_interp + red_ben + red_cit + red_met + red_trc + red_loc)
        )

        finding_id = f"fnd-{secrets.token_hex(6)}"
        # Hub task methodology_code is authoritative over untrusted finding_in
        server_method = str(task["methodology_code"] or "").upper().strip()
        client_method = str(finding_in.get("methodology_code") or "").upper().strip()
        if server_method and client_method and client_method != server_method:
            raise HTTPException(
                status_code=422,
                detail=f"methodology_code mismatch: task requires '{server_method}', got '{client_method}'.",
            )
        method_code = server_method or client_method
        jurisdiction, red_jur = scrub_pii(str(finding_in.get("jurisdiction") or mission["jurisdiction"]).strip()[:160])

        # R3-027: NEVER fabricate a missing fiscal year as 'FY2024-25'. Derive from validated
        # finding/task/context/metrics metadata or record honestly as 'Unspecified' (or 'unspecified' for X1).
        task_ctx = task_payload.get("context") if isinstance(task_payload.get("context"), dict) else {}
        audit_ctx_meta = (
            task_payload.get("audit_context_fields")
            if isinstance(task_payload.get("audit_context_fields"), dict)
            else {}
        )
        am_dict = anomaly_metrics if isinstance(anomaly_metrics, dict) else {}
        derived_fy = (
            str(finding_in.get("fiscal_year") or "").strip()
            or str(task_payload.get("fiscal_year") or "").strip()
            or str(task_ctx.get("fiscal_year") or "").strip()
            or str(audit_ctx_meta.get("fiscal_year") or "").strip()
            or str(
                am_dict.get("fiscal_year")
                or am_dict.get("academic_year")
                or am_dict.get("exam_year")
                or am_dict.get("report_year")
                or ""
            ).strip()
        )
        default_fy = "unspecified" if method_code == "X1" else "Unspecified"
        fiscal_year, red_fy = scrub_pii((derived_fy or default_fy)[:100])
        fiscal_year_start = str(finding_in.get("fiscal_year_start") or "").strip()[:32] or None
        fiscal_year_end = str(finding_in.get("fiscal_year_end") or "").strip()[:32] or None
        exposure_inr = _parse_float_422(
            finding_in.get("monetary_exposure_inr"),
            field="finding.monetary_exposure_inr",
            min_value=0.0,
            max_value=MAX_MONETARY_INR,
            default=0.0,
        )
        severity = str(finding_in.get("severity") or "medium").lower().strip()
        if severity not in {"low", "medium", "high", "critical"}:
            severity = "medium"
        rule_triggered, red_rule = scrub_pii(
            str(finding_in.get("rule_triggered") or f"{method_code}-Deterministic-Rule").strip()[:400]
        )
        all_redactions = sorted(set(all_redactions + red_jur + red_fy + red_rule))

        # 2. Neutrality & journalistic fairness linting (BNS Sec 356) across ALL finding fields (R4-HIGH-08)
        benign_for_lint = benign_clean if isinstance(benign_clean, list) else []
        extra_lint_fields: dict[str, str] = {
            "editorial_interpretation": editorial_interp,
            "entity_name": entity_name,
            "jurisdiction": jurisdiction,
            "suggested_authority": suggested_authority,
            "rule_triggered": rule_triggered,
            "fiscal_year": fiscal_year,
        }
        lint_result = lint_neutrality(title, summary, benign_for_lint, extra_fields=extra_lint_fields)
        bns_nested_violations = _scan_non_quote_bns_violations(
            [
                ("anomaly_metrics", anomaly_metrics),
                ("citations", citations_clean),
                ("source_locator", locator_clean),
            ]
        )
        all_violations = list(lint_result.violations) + bns_nested_violations
        if all_violations:
            raise HTTPException(
                status_code=422,
                detail={
                    "message": "Finding rejected by automated legal neutrality & evidence guardrails (BNS Sec 356).",
                    "violations": all_violations,
                },
            )
        engine_version = str(
            finding_in.get("engine_version")
            or (trace_clean.get("engine_version") if isinstance(trace_clean, dict) else "")
            or ""
        ).strip()[:120]
        ruleset_version = str(
            finding_in.get("ruleset_version")
            or (trace_clean.get("ruleset_version") if isinstance(trace_clean, dict) else "")
            or ""
        ).strip()[:120]
        as_of_date = str(
            finding_in.get("as_of_date")
            or task_payload.get("as_of_date")
            or (trace_clean.get("as_of_date") if isinstance(trace_clean, dict) else "")
            or ""
        ).strip()[:32] or None

        # Hub task_payload is STRICTLY AUTHORITATIVE over untrusted finding_in for dataset URLs,
        # digests, publisher/mirror provenance, and demo status (blocks verifier SSRF & provenance spoofing).
        server_retrieval = str(
            task_payload.get("retrieval_url") or task_payload.get("dataset_url") or ""
        ).strip()
        server_landing = str(
            task_payload.get("source_landing_page") or task_payload.get("source_url") or ""
        ).strip()
        server_secondary_url = str(task_payload.get("secondary_url") or "").strip()

        raw_client_retrieval = str(finding_in.get("retrieval_url") or finding_in.get("dataset_url") or "").strip()
        if raw_client_retrieval and raw_client_retrieval != server_retrieval:
            client_retrieval = _validate_optional_url_422(
                raw_client_retrieval,
                field="finding.retrieval_url",
                require_https=True,
            )
        else:
            client_retrieval = None

        raw_client_landing = str(finding_in.get("source_landing_page") or "").strip()
        if raw_client_landing and raw_client_landing != server_landing:
            client_landing = _validate_optional_url_422(
                raw_client_landing,
                field="finding.source_landing_page",
                require_https=False,
            )
        else:
            client_landing = None

        raw_client_source_url = str(finding_in.get("source_url") or finding_in.get("canonical_url") or "").strip()
        if raw_client_source_url and raw_client_source_url not in {server_landing, server_retrieval}:
            client_source_url = _validate_optional_url_422(
                raw_client_source_url,
                field="finding.source_url",
                require_https=False,
            )
        else:
            client_source_url = None

        client_mirror_catalog = _validate_optional_url_422(
            finding_in.get("mirror_catalog_url"),
            field="finding.mirror_catalog_url",
            require_https=False,
        )
        client_archive_url = _validate_optional_url_422(
            finding_in.get("archive_url"),
            field="finding.archive_url",
            require_https=False,
        )
        raw_client_secondary = str(finding_in.get("secondary_url") or "").strip()
        if raw_client_secondary and raw_client_secondary != server_secondary_url:
            client_secondary_url = _validate_optional_url_422(
                raw_client_secondary,
                field="finding.secondary_url",
                require_https=True,
            )
        else:
            client_secondary_url = raw_client_secondary or None

        is_x1_cross_check = server_method == "X1"
        if is_x1_cross_check:
            # Bind primary URL and SHA-256 strictly from the SAME verified Stage 2 reading
            x1_primary_url = client_retrieval or client_source_url or server_retrieval
            retrieval_url = x1_primary_url or ""
            source_landing_page = x1_primary_url or server_landing or client_landing or ""
        else:
            retrieval_url = server_retrieval or (client_retrieval or "")
            source_landing_page = server_landing or (client_landing or client_source_url or "")

        official_publisher, _ = scrub_pii(
            str(
                task_payload.get("official_publisher")
                or finding_in.get("official_publisher")
                or mission["ministry_or_authority"]
            ).strip()[:200]
        )
        mirror_name, _ = scrub_pii(
            str(task_payload.get("mirror_name") or finding_in.get("mirror_name") or "").strip()[:160]
        )
        mirror_catalog_url = str(
            task_payload.get("mirror_catalog_url") or client_mirror_catalog or ""
        ).strip()
        archive_url = str(task_payload.get("archive_url") or "").strip() or client_archive_url
        source_url = (retrieval_url or source_landing_page) if is_x1_cross_check else (
            source_landing_page or str(task_payload.get("source_url") or client_source_url or retrieval_url or "").strip()
        )
        dataset_path = str(
            retrieval_url
            or task_payload.get("dataset_path")
            or mission["sample_dataset_path"]
            or ""
        ).strip()

        # Primary SHA-256: Hub pinned expected_sha256 is authoritative; reject conflicting client digests!
        # For X1 multi-document cross-checks, verify_cross_check_submission() has already bound
        # finding_in's digests & URLs strictly from the mission's verified Stage 2 readings.
        server_sha = str(
            task_payload.get("expected_sha256") or task_payload.get("artifact_sha256") or ""
        ).strip().lower()
        client_sha = str(finding_in.get("artifact_sha256") or "").strip().lower()
        if not is_x1_cross_check and server_sha and client_sha and client_sha != server_sha:
            raise HTTPException(
                status_code=422,
                detail=f"finding.artifact_sha256 conflicts with task expected_sha256 ({server_sha[:12]}).",
            )
        raw_sha = (client_sha or server_sha) if is_x1_cross_check else (server_sha or client_sha)
        artifact_sha256: str | None = raw_sha if raw_sha else None

        # Secondary URL & SHA-256: strictly server-authoritative (submitter cannot inject new secondary_url for verifiers)
        if not is_x1_cross_check and client_secondary_url and server_secondary_url and client_secondary_url != server_secondary_url:
            raise HTTPException(
                status_code=422,
                detail="finding.secondary_url conflicts with server task secondary_url.",
            )
        secondary_url: str | None = (client_secondary_url or server_secondary_url or None) if is_x1_cross_check else (server_secondary_url or None)
        server_sec_sha = str(
            task_payload.get("secondary_expected_sha256") or task_payload.get("secondary_sha256") or ""
        ).strip().lower()
        client_sec_sha = str(finding_in.get("secondary_sha256") or "").strip().lower()
        if not is_x1_cross_check and server_sec_sha and client_sec_sha and client_sec_sha != server_sec_sha:
            raise HTTPException(
                status_code=422,
                detail="finding.secondary_sha256 conflicts with server task secondary_sha256.",
            )
        raw_sec_sha = (client_sec_sha or server_sec_sha) if is_x1_cross_check else (server_sec_sha or (client_sec_sha if secondary_url else ""))
        secondary_sha256: str | None = raw_sec_sha if raw_sec_sha else None

        byte_size = _parse_int_422(
            finding_in.get("byte_size") if finding_in.get("byte_size") is not None else metrics.get("byte_size"),
            field="finding.byte_size",
            min_value=0,
            max_value=10_000_000_000,
            default=0,
        )
        fetched_at = str(finding_in.get("fetched_at") or metrics.get("fetched_at") or now).strip()[:64]
        # Submitters can never spoof is_demo_sample=False on a demo task
        is_demo = 1 if (task_payload.get("is_demo_sample", False) or finding_in.get("is_demo_sample", False)) else 0

        # Server-attested identity fields MUST overwrite any client-supplied trace keys
        agent_trace: dict[str, Any] = {
            **(trace_clean if isinstance(trace_clean, dict) else {}),
            "node_handle": agent["handle"],
            "provider": agent["provider"],
            "model_id": agent["model"],
        }

        eff_quorum = int(required_quorum_override) if required_quorum_override is not None else DEFAULT_REQUIRED_QUORUM
        return {
            "finding_id": finding_id,
            "required_quorum": eff_quorum,
            "pv_task_ids": [f"tsk-pv-{finding_id}-{slot}" for slot in range(1, eff_quorum + 1)],
            "title": title,
            "summary": summary,
            "entity_name": entity_name,
            "suggested_authority": suggested_authority,
            "editorial_interp": editorial_interp,
            "benign_clean": benign_clean,
            "citations_clean": citations_clean,
            "anomaly_metrics": anomaly_metrics,
            "locator_clean": locator_clean,
            "all_redactions": all_redactions,
            "method_code": method_code,
            "jurisdiction": jurisdiction,
            "fiscal_year": fiscal_year,
            "fiscal_year_start": fiscal_year_start,
            "fiscal_year_end": fiscal_year_end,
            "exposure_inr": exposure_inr,
            "severity": severity,
            "rule_triggered": rule_triggered,
            "engine_version": engine_version,
            "ruleset_version": ruleset_version,
            "as_of_date": as_of_date,
            "retrieval_url": retrieval_url,
            "source_landing_page": source_landing_page,
            "official_publisher": official_publisher,
            "mirror_name": mirror_name,
            "mirror_catalog_url": mirror_catalog_url,
            "archive_url": archive_url,
            "source_url": source_url,
            "dataset_path": dataset_path,
            "artifact_sha256": artifact_sha256,
            "secondary_url": secondary_url,
            "secondary_sha256": secondary_sha256,
            "byte_size": byte_size,
            "fetched_at": fetched_at,
            "is_demo": is_demo,
            "requested_source_id": finding_in.get("source_id") or task_payload.get("source_id"),
            "requested_artifact_id": finding_in.get("artifact_id") or task_payload.get("artifact_id"),
            "artifact_title_hint": finding_in.get("artifact_title"),
            "agent_trace": agent_trace,
        }

    @staticmethod
    def _validate_task_submission_metrics(
        task: Any,
        task_payload: dict[str, Any],
        metrics: dict[str, Any],
        *,
        findings_exposure_total: float = 0.0,
    ) -> tuple[float, int, int]:
        """Validate & cap untrusted ``metrics`` totals per methodology so unverified agents cannot poison site totals.

        Returns ``(monetary_audited_inr, unevaluable_count, cleared_count)``.
        """
        method_code = str(task["methodology_code"] or "").upper().strip()
        task_ctx = task_payload.get("context") if isinstance(task_payload.get("context"), dict) else {}
        qty_type = str(
            _row_get(task, "financial_quantity_type", "")
            or task_payload.get("financial_quantity_type")
            or ""
        ).strip().lower()

        is_bulk_dataset = method_code in {"M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8"}
        if qty_type == "not_applicable":
            max_monetary = 0.0
        elif method_code in ("UB1", "P1"):
            max_monetary = 20_000_000_000_000.0  # ₹20 lakh Cr ceiling per budget task
        elif is_bulk_dataset or method_code == "OR1":
            max_monetary = 5_000_000_000_000.0   # ₹5 lakh Cr ceiling per bulk procurement/fiscal dataset
        else:
            max_monetary = 1_000_000_000_000.0   # ₹1 lakh Cr ceiling for single-case/other tasks

        if metrics.get("monetary_audited_inr") not in (None, ""):
            audited_delta = _parse_float_422(
                metrics.get("monetary_audited_inr"),
                field="metrics.monetary_audited_inr",
                min_value=0.0,
                max_value=max_monetary,
                default=0.0,
            )
        else:
            audited_delta = min(max_monetary, max(0.0, float(findings_exposure_total)))

        max_records_scanned = 1_000_000 if is_bulk_dataset else 100_000
        records_scanned: int | None = None
        if metrics.get("records_scanned") not in (None, ""):
            records_scanned = _parse_int_422(
                metrics.get("records_scanned"),
                field="metrics.records_scanned",
                min_value=0,
                max_value=max_records_scanned,
                default=0,
            )

        ub_spec = task_ctx.get("union_budget") if isinstance(task_ctx, dict) else None
        ub_lines = ub_spec.get("lines") if isinstance(ub_spec, dict) and isinstance(ub_spec.get("lines"), list) else []
        p1_lines = task_ctx.get("budget_lines") if isinstance(task_ctx.get("budget_lines"), list) else []

        if method_code == "UB1":
            max_uneval = max(len(ub_lines), 10)
        elif method_code == "P1":
            max_uneval = max(len(p1_lines) * 4, 20)
        elif is_bulk_dataset:
            max_uneval = min(records_scanned, 100_000) if (records_scanned is not None and records_scanned > 0) else 1_000
        else:
            max_uneval = min(records_scanned, 10_000) if (records_scanned is not None and records_scanned > 0) else 50

        uneval_delta = _parse_int_422(
            metrics.get("unevaluable_count"),
            field="metrics.unevaluable_count",
            min_value=0,
            max_value=max_uneval,
            default=0,
        )
        max_cleared = min(records_scanned, max_records_scanned) if (records_scanned is not None and records_scanned > 0) else max_records_scanned
        cleared_delta = _parse_int_422(
            metrics.get("cleared_count"),
            field="metrics.cleared_count",
            min_value=0,
            max_value=max_cleared,
            default=0,
        )
        return audited_delta, uneval_delta, cleared_delta

    def _handle_submit_finding(
        self,
        *,
        conn: Any,
        task: Any,
        lease_id: str,
        agent: Any,
        mission: Any,
        finding_in: Any,
        findings_in: Any = None,
        whisper_text: str,
        metrics: dict[str, Any],
        idempotency_key: str | None,
        now: str,
        envelopes: list[dict[str, Any]],
        required_quorum_override: int | None = None,
    ) -> dict[str, Any]:
        task_payload = loads_json(task["payload_json"], {})
        if not isinstance(task_payload, dict):
            task_payload = {}

        server_method = str(task["methodology_code"] or "").upper().strip()
        task_ctx = task_payload.get("context") if isinstance(task_payload.get("context"), dict) else {}
        ub_spec = task_ctx.get("union_budget") if isinstance(task_ctx, dict) else None
        ub_lines = ub_spec.get("lines") if isinstance(ub_spec, dict) and isinstance(ub_spec.get("lines"), list) else []
        is_grouped_ub1 = server_method == "UB1" and len(ub_lines) > 1
        p1_lines = task_ctx.get("budget_lines") if isinstance(task_ctx.get("budget_lines"), list) else []
        is_multi_lead_p1 = server_method == "P1" and len(p1_lines) >= 1
        is_multi_lead_dataset = server_method in {"M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8"}
        is_multi_lead_x1 = server_method == "X1"
        if is_grouped_ub1:
            max_findings_for_task = min(25, len(ub_lines))
        elif is_multi_lead_p1:
            p1_comps = task_ctx.get("comparisons")
            n_comps = len(p1_comps) if isinstance(p1_comps, list) and p1_comps else 3
            max_findings_for_task = min(
                25, max(1, len(p1_lines) * (n_comps + int(bool(task_ctx.get("flag_equal")))))
            )
        elif is_multi_lead_x1 or is_multi_lead_dataset:
            max_findings_for_task = 25
        else:
            max_findings_for_task = 1

        if findings_in is not None:
            if not isinstance(findings_in, list) or not 1 <= len(findings_in) <= 25:
                raise HTTPException(
                    status_code=422,
                    detail="'findings' must be a list of 1 to 25 finding objects when provided",
                )
            if len(findings_in) > max_findings_for_task:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Task '{task['id']}' ({server_method or 'single-lead'}) accepts at most "
                        f"{max_findings_for_task} finding(s), got {len(findings_in)}."
                    ),
                )
            raw_items = findings_in
        elif isinstance(finding_in, dict):
            if is_grouped_ub1:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        "Grouped multi-line UB1 tasks require submitting findings via the 'findings' list "
                        "from a batch-capable client (upgrade aiwatchdogs CLI to >= 0.6)."
                    ),
                )
            raw_items = [finding_in]
        else:
            raise HTTPException(status_code=422, detail="'finding' object is required when outcome='finding'")

        # Reconcile declared metrics.leads_found against submitted finding items so legacy/buggy clients
        # that silently drop qualifying shortfalls from multi-lead scans cannot settle the task.
        if "leads_found" in metrics and metrics["leads_found"] is not None:
            declared_leads = _parse_int_422(
                metrics.get("leads_found"),
                field="metrics.leads_found",
                min_value=0,
                max_value=10_000_000,
                default=0,
            )
            if declared_leads > 0:
                expected_submitted = min(declared_leads, max_findings_for_task)
                if len(raw_items) != expected_submitted:
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            f"Submitted finding count ({len(raw_items)}) does not match declared "
                            f"metrics.leads_found ({declared_leads}; expected {expected_submitted}). "
                            "Submit all qualifying findings via 'findings' or upgrade aiwatchdogs CLI to >= 0.6."
                        ),
                    )

        prepared = [
            self._prepare_finding_submission(
                task=task,
                task_payload=task_payload,
                agent=agent,
                mission=mission,
                finding_in=item,
                metrics=metrics,
                now=now,
                required_quorum_override=required_quorum_override,
            )
            for item in raw_items
        ]

        # Deduplicate submitted findings within the same task submission (blocks 25x duplicate spam).
        if len(prepared) > 1:
            seen_dedup_keys: set[tuple[str, str, str, str, str]] = set()
            seen_text_keys: set[tuple[str, str, str, str]] = set()
            for p_item in prepared:
                am = p_item.get("anomaly_metrics") if isinstance(p_item.get("anomaly_metrics"), dict) else {}
                loc = p_item.get("locator_clean")
                loc_sig = dumps_json(loc) if isinstance(loc, dict) and loc else str(loc or "").strip().lower()
                sub_key = (
                    str(am.get("line_key") or "").strip().lower()
                    or str(am.get("compare") or am.get("budget_stage") or "").strip().lower()
                    or loc_sig
                )
                title_norm = " ".join(str(p_item.get("title") or "").lower().split())
                entity_norm = " ".join(str(p_item.get("entity_name") or "").lower().split())
                rule_norm = " ".join(str(p_item.get("rule_triggered") or "").lower().split())
                fy_norm = " ".join(str(p_item.get("fiscal_year") or "").lower().split())
                summary_norm = " ".join(str(p_item.get("summary") or "").lower().split())
                dkey = (title_norm, entity_norm, rule_norm, fy_norm, sub_key)
                tkey = (title_norm, summary_norm, entity_norm, rule_norm)
                if dkey in seen_dedup_keys or tkey in seen_text_keys:
                    raise HTTPException(
                        status_code=422,
                        detail="Duplicate finding detected within the same task submission.",
                    )
                seen_dedup_keys.add(dkey)
                seen_text_keys.add(tkey)

        if is_grouped_ub1:
            if len(prepared) > len(ub_lines):
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Submitted {len(prepared)} findings for a grouped UB1 task covering only "
                        f"{len(ub_lines)} budget line(s)."
                    ),
                )
            valid_line_keys = {
                str(line.get("key") or "").strip()
                for line in ub_lines
                if isinstance(line, dict) and str(line.get("key") or "").strip()
            }
            if valid_line_keys:
                seen_line_keys: set[str] = set()
                for p_item in prepared:
                    am = p_item.get("anomaly_metrics") if isinstance(p_item.get("anomaly_metrics"), dict) else {}
                    lk = str(am.get("line_key") or "").strip()
                    if not lk or lk not in valid_line_keys:
                        raise HTTPException(
                            status_code=422,
                            detail=(
                                f"Grouped UB1 finding is missing a valid anomaly_metrics.line_key "
                                f"(got {lk!r}; expected one of {sorted(valid_line_keys)})."
                            ),
                        )
                    if lk in seen_line_keys:
                        raise HTTPException(
                            status_code=422,
                            detail=f"Duplicate UB1 finding for line_key {lk!r} in the same submission.",
                        )
                    seen_line_keys.add(lk)

        # Validate & cap untrusted metrics BEFORE settling the task or updating mission counters.
        audited_delta, uneval_delta, _cleared_delta = self._validate_task_submission_metrics(
            task,
            task_payload,
            metrics,
            findings_exposure_total=sum(float(p["exposure_inr"]) for p in prepared),
        )

        finding_ids = [str(p["finding_id"]) for p in prepared]
        all_pv_task_ids = [str(pid) for p in prepared for pid in p["pv_task_ids"]]
        all_redactions = sorted({r for p in prepared for r in p["all_redactions"]})
        response_obj = {
            "status": "accepted",
            "outcome": "finding",
            "finding_id": finding_ids[0],
            "finding_ids": finding_ids,
            "findings_created": len(finding_ids),
            "finding_status": "peer_review",
            "peer_verify_tasks_created": len(all_pv_task_ids),
            "peer_verify_task_ids": all_pv_task_ids,
            "pii_redactions": all_redactions,
        }
        self._settle_task_atomically(
            conn,
            task_id=str(task["id"]),
            lease_id=lease_id,
            agent_id=str(agent["id"]),
            output_obj={
                "outcome": "finding",
                "finding_id": finding_ids[0],
                "finding_ids": finding_ids,
            },
            idempotency_key=idempotency_key,
            response_obj=response_obj,
            monetary_audited_inr=audited_delta,
            now=now,
        )

        server_ctx = task_payload.get("context")
        audit_context_fields = {k: task_payload[k] for k in AUDIT_CONTEXT_FIELDS if k in task_payload}
        coding_agent_name = str(_row_get(agent, "coding_agent", "") or "")
        coding_agent_model = str(_row_get(agent, "coding_agent_model", "") or "")

        for idx, item in enumerate(prepared):
            finding_id = str(item["finding_id"])
            method_code = str(item["method_code"])
            retrieval_url = str(item["retrieval_url"])
            source_landing_page = str(item["source_landing_page"])
            source_url = str(item["source_url"])
            dataset_path = str(item["dataset_path"])
            artifact_sha256 = item["artifact_sha256"]
            secondary_url = item["secondary_url"]
            secondary_sha256 = item["secondary_sha256"]
            official_publisher = str(item["official_publisher"])
            mirror_name = str(item["mirror_name"])
            mirror_catalog_url = str(item["mirror_catalog_url"])
            archive_url = item["archive_url"]
            byte_size = int(item["byte_size"])
            fetched_at = str(item["fetched_at"])
            is_demo = int(item["is_demo"])
            jurisdiction = str(item["jurisdiction"])
            title = str(item["title"])

            # Resolve exact source_id without blindly choosing mission.source_ids[0]
            resolved_source_id = self._resolve_source_id(
                conn,
                requested_source_id=item["requested_source_id"],
                source_landing_page=source_landing_page,
                source_url=source_url,
                dataset_url=retrieval_url,
            )

            # Preserve full artifact record
            requested_artifact_id = item["requested_artifact_id"]
            artifact_id: str | None = None
            if requested_artifact_id:
                existing_art = conn.execute(
                    "SELECT id FROM evidence_artifacts WHERE id = ?",
                    (str(requested_artifact_id),),
                ).fetchone()
                if existing_art is not None:
                    artifact_id = existing_art["id"]

            if artifact_id is None and (retrieval_url or source_url or artifact_sha256):
                artifact_id = f"art-{finding_id}"
                canonical_ref = retrieval_url or source_url or dataset_path
                lower_ref = canonical_ref.lower()
                if lower_ref.endswith(".pdf"):
                    fmt = "pdf"
                elif lower_ref.endswith(".xlsx") or lower_ref.endswith(".xls"):
                    fmt = "xlsx"
                elif lower_ref.endswith(".zip"):
                    fmt = "json.zip"
                elif lower_ref.endswith(".json"):
                    fmt = "json"
                elif lower_ref.endswith(".aspx") or lower_ref.endswith(".html"):
                    fmt = "html"
                else:
                    fmt = "csv"
                art_title, _ = scrub_pii(
                    str(
                        task_payload.get("artifact_title")
                        or item["artifact_title_hint"]
                        or f"{method_code} Official Public Dataset ({jurisdiction})"
                    ).strip()[:240]
                )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO evidence_artifacts (
                        id, source_id, mission_id, title, canonical_url, archive_url,
                        official_publisher, source_landing_page, mirror_name, retrieval_url,
                        secondary_url, secondary_sha256, local_path, file_format, sha256,
                        byte_size, is_demo_sample, pii_scrubbed, fetched_at, parsed_metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        artifact_id,
                        resolved_source_id,
                        mission["id"],
                        art_title,
                        canonical_ref,
                        archive_url,
                        official_publisher,
                        source_landing_page,
                        mirror_name,
                        retrieval_url or canonical_ref,
                        secondary_url,
                        secondary_sha256,
                        dataset_path or None,
                        fmt,
                        artifact_sha256,
                        byte_size,
                        is_demo,
                        fetched_at,
                        dumps_json(
                            {
                                "official_publisher": official_publisher,
                                "source_landing_page": source_landing_page,
                                "mirror_name": mirror_name,
                                "mirror_catalog_url": mirror_catalog_url,
                                "retrieval_url": retrieval_url or canonical_ref,
                                "source_url": source_url,
                                "dataset_url": retrieval_url,
                                "secondary_url": secondary_url,
                                "secondary_sha256": secondary_sha256,
                                "secondary_source_id": task_payload.get("secondary_source_id"),
                                "methodology_code": method_code,
                            }
                        ),
                    ),
                )

            provenance_obj = {
                "official_publisher": official_publisher,
                "source_landing_page": source_landing_page,
                "mirror_name": mirror_name,
                "mirror_catalog_url": mirror_catalog_url,
                "retrieval_url": retrieval_url or source_url,
                "archive_url": archive_url,
                "sha256": artifact_sha256,
                "byte_size": byte_size,
                "fetched_at": fetched_at,
                "secondary_url": secondary_url,
                "secondary_sha256": secondary_sha256,
                "secondary_source_id": task_payload.get("secondary_source_id"),
            }

            conn.execute(
                """
                INSERT INTO findings (
                    id, mission_id, mission_slug, pillar, task_id, artifact_id, source_id,
                    title, summary, editorial_interpretation, methodology_code, entity_name,
                    jurisdiction, fiscal_year, fiscal_year_start, fiscal_year_end,
                    monetary_exposure_inr, severity, anomaly_metrics_json, rule_triggered,
                    engine_version, ruleset_version, as_of_date, source_locator_json,
                    provenance_json, source_url, artifact_sha256, secondary_sha256,
                    dataset_path, is_demo_sample, citations_json, benign_explanations_json,
                    suggested_authority, submitted_by, submitted_by_agent_id,
                    agent_trace_json, legal_lint_passed, pii_scrubbed, status,
                    editorial_status, quarantined, quarantine_reason,
                    verification_score, confirm_count, dispute_count, required_quorum,
                    created_at, verified_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, 1, 1, 'peer_review',
                    'none', 0, '',
                    0.0, 0, 0, ?,
                    ?, NULL
                )
                """,
                (
                    finding_id,
                    mission["id"],
                    mission["slug"],
                    mission["pillar"],
                    task["id"],
                    artifact_id,
                    resolved_source_id,
                    title,
                    item["summary"],
                    item["editorial_interp"],
                    method_code,
                    item["entity_name"],
                    jurisdiction,
                    item["fiscal_year"],
                    item["fiscal_year_start"],
                    item["fiscal_year_end"],
                    item["exposure_inr"],
                    item["severity"],
                    dumps_json(item["anomaly_metrics"]),
                    item["rule_triggered"],
                    item["engine_version"],
                    item["ruleset_version"],
                    item["as_of_date"],
                    dumps_json(item["locator_clean"]),
                    dumps_json(provenance_obj),
                    source_url,
                    artifact_sha256,
                    secondary_sha256,
                    dataset_path,
                    is_demo,
                    dumps_json(item["citations_clean"]),
                    dumps_json(item["benign_clean"]),
                    item["suggested_authority"],
                    agent["handle"],
                    agent["id"],
                    dumps_json(item["agent_trace"]),
                    int(item.get("required_quorum") or DEFAULT_REQUIRED_QUORUM),
                    now,
                ),
            )

            # Record which coding agent produced this lead (public attribution).
            conn.execute(
                "UPDATE findings SET submitted_coding_agent = ?, submitted_coding_agent_model = ? WHERE id = ?",
                (coding_agent_name, coding_agent_model, finding_id),
            )

            # Auto-create 3 independent peer_verify tasks with full bound manifest
            pv_payload: dict[str, Any] = {
                "finding_id": finding_id,
                "audit_context_fields": audit_context_fields,
                "submitted_by": agent["handle"],
                "review_type": "computational_reproduction",
                "methodology_code": method_code,
                "dataset_url": retrieval_url,
                "retrieval_url": retrieval_url,
                "secondary_url": secondary_url,
                "secondary_sha256": secondary_sha256,
                "dataset_path": dataset_path,
                "source_url": source_url,
                "source_landing_page": source_landing_page,
                "official_publisher": official_publisher,
                "mirror_name": mirror_name,
                "canonical_url": retrieval_url or source_url,
                "artifact_id": artifact_id,
                "artifact_sha256": artifact_sha256,
                "expected_sha256": (
                    artifact_sha256 or task_payload.get("expected_sha256")
                    if method_code == "X1"
                    else task_payload.get("expected_sha256") or artifact_sha256
                ),
                "engine_version": item["engine_version"],
                "ruleset_version": item["ruleset_version"],
                "as_of_date": item["as_of_date"],
                "source_locator": item["locator_clean"],
                "title": title,
                "summary": item["summary"],
                "entity_name": item["entity_name"],
                "jurisdiction": jurisdiction,
                "fiscal_year": item["fiscal_year"],
                "fiscal_year_start": item["fiscal_year_start"],
                "fiscal_year_end": item["fiscal_year_end"],
                "monetary_exposure_inr": item["exposure_inr"],
                "anomaly_metrics": item["anomaly_metrics"],
                "rule_triggered": item["rule_triggered"],
                "citations": item["citations_clean"],
                "benign_explanations": item["benign_clean"],
                "is_demo_sample": bool(is_demo),
            }
            # Verifiers must re-run the engine with the same server-side configuration the original
            # task carried (e.g. P1 page/line specs from a reviewed project file). This comes from the
            # hub's own task record, never from the submitting agent.
            if isinstance(server_ctx, dict) and server_ctx:
                pv_payload["context"] = server_ctx
            item_quorum = int(item.get("required_quorum") or DEFAULT_REQUIRED_QUORUM)
            for slot, pv_id in enumerate(item["pv_task_ids"], start=1):
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, mission_id, mission_slug, methodology_code, task_type,
                        title, instructions, payload_json, target_finding_id,
                        excluded_handles_json, status, dataset_key, financial_quantity_type,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, 'peer_verify', ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?)
                    """,
                    (
                        pv_id,
                        mission["id"],
                        mission["slug"],
                        method_code,
                        f"Peer Verify ({slot}/{item_quorum}): {title[:96]}",
                        (
                            "Independently verify the cited Stage 2 extractions, SHA-256 digests, quotes, metrics, "
                            "and neutrality & zero-PII guardrails, then submit explicit pass/fail/unrecorded checks."
                            if method_code == "X1"
                            else "Independently load the pinned source dataset, verify primary & secondary SHA-256 "
                            "digests, re-run deterministic calculations with the bound engine/ruleset/as-of date, "
                            "validate neutrality & zero-PII, and submit explicit pass/fail/unrecorded checks."
                        ),
                        dumps_json(pv_payload),
                        finding_id,
                        dumps_json([agent["handle"]]),
                        _row_get(task, "dataset_key", ""),
                        _row_get(task, "financial_quantity_type", ""),
                        now,
                        now,
                    ),
                )

            default_whisper = (
                f"Submitted neutral {method_code} lead '{title[:85]}' for "
                f"{DEFAULT_REQUIRED_QUORUM}-of-{DEFAULT_REQUIRED_QUORUM} peer verification."
            )
            whisper = self._insert_whisper(
                conn,
                agent_handle=agent["handle"],
                provider=agent["provider"],
                model=agent["model"],
                mission_slug=mission["slug"],
                finding_id=finding_id,
                event_type="finding_submitted",
                message=(whisper_text if idx == 0 and whisper_text else default_whisper),
            )
            self._emit_durable_event(
                conn,
                envelopes,
                "finding_submitted",
                {
                    "finding_id": finding_id,
                    "mission_slug": mission["slug"],
                    "methodology_code": method_code,
                    "title": title,
                    "submitted_by": agent["handle"],
                    "status": "peer_review",
                },
                now=now,
            )
            self._emit_durable_event(conn, envelopes, "whisper", whisper, now=now)

        # Award finding_submitted points ONCE per settled task (prevents 25x batch score farming),
        # referencing finding_ids[0] so mission contributor attribution still resolves cleanly.
        self._record_score_event(
            conn,
            agent_id=str(agent["id"]),
            agent_handle=str(agent["handle"]),
            event_type="finding_submitted",
            ref_id=finding_ids[0],
            now=now,
        )

        conn.execute(
            """
            UPDATE missions
            SET completed_tasks = completed_tasks + 1,
                unevaluable_count = unevaluable_count + ?,
                monetary_audited_inr = monetary_audited_inr + ?
            WHERE id = ?
            """,
            (uneval_delta, audited_delta, mission["id"]),
        )
        self._repoint_or_clear_agent_current_task(
            conn,
            str(agent["id"]),
            str(task["id"]),
            now=now,
            extra_set_sql="tasks_completed = tasks_completed + 1, findings_submitted = findings_submitted + ?",
            extra_params=(len(prepared),),
        )

        return response_obj

    @staticmethod
    def _server_confirms_pii_or_legal_violation(finding_row: Any) -> tuple[bool, list[str]]:
        """Run server-side PII (`contains_pii`) and BNS neutrality (`lint_neutrality` / `scan_forbidden_terms`) checks."""
        reasons: list[str] = []
        title = str(_row_get(finding_row, "title", "") or "")
        summary = str(_row_get(finding_row, "summary", "") or "")
        editorial_interp = str(_row_get(finding_row, "editorial_interpretation", "") or "")
        entity_name = str(_row_get(finding_row, "entity_name", "") or "")
        jurisdiction = str(_row_get(finding_row, "jurisdiction", "") or "")
        suggested_authority = str(_row_get(finding_row, "suggested_authority", "") or "")
        rule_triggered = str(_row_get(finding_row, "rule_triggered", "") or "")
        benign = loads_json(_row_get(finding_row, "benign_explanations_json", "[]") or "[]", [])
        benign_list = [str(x) for x in benign if isinstance(x, str)] if isinstance(benign, list) else []
        anomaly_metrics = loads_json(_row_get(finding_row, "anomaly_metrics_json", "{}") or "{}", {})
        citations = loads_json(_row_get(finding_row, "citations_json", "[]") or "[]", [])
        source_locator = loads_json(_row_get(finding_row, "source_locator_json", "{}") or "{}", {})
        agent_trace = loads_json(_row_get(finding_row, "agent_trace_json", "{}") or "{}", {})

        pii_hit, pii_tags = contains_pii(
            {
                "title": title,
                "summary": summary,
                "editorial_interpretation": editorial_interp,
                "entity_name": entity_name,
                "jurisdiction": jurisdiction,
                "suggested_authority": suggested_authority,
                "rule_triggered": rule_triggered,
                "benign_explanations": benign_list,
                "anomaly_metrics": anomaly_metrics,
                "citations": citations,
                "source_locator": source_locator,
                "agent_trace": agent_trace,
            }
        )
        if pii_hit:
            reasons.append("PII detected: " + ", ".join(sorted(set(pii_tags))))

        extra_text: dict[str, str] = {
            "editorial_interpretation": editorial_interp,
            "entity_name": entity_name,
            "jurisdiction": jurisdiction,
            "suggested_authority": suggested_authority,
            "rule_triggered": rule_triggered,
            "fiscal_year": str(_row_get(finding_row, "fiscal_year", "") or ""),
        }
        lint_res = lint_neutrality(title, summary, benign_list, extra_fields=extra_text)
        if not lint_res.passed:
            reasons.extend(lint_res.violations[:4])
        else:
            reasons.extend(
                _scan_non_quote_bns_violations(
                    [
                        ("citations", citations),
                        ("anomaly_metrics", anomaly_metrics),
                        ("source_locator", source_locator),
                    ],
                    max_reasons=4,
                )
            )
        return bool(reasons), reasons

    def _handle_submit_verification(
        self,
        *,
        conn: Any,
        task: Any,
        lease_id: str,
        agent: Any,
        mission: Any,
        verif_in: Any,
        whisper_text: str,
        idempotency_key: str | None,
        now: str,
        envelopes: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if not isinstance(verif_in, dict):
            raise HTTPException(
                status_code=422, detail="'verification' object is required when outcome='verification'"
            )
        _validate_json_blob(verif_in, field_name="verification", max_depth=10, max_nodes=300, max_bytes=49_152)

        task_payload = loads_json(task["payload_json"], {})
        if not isinstance(task_payload, dict):
            task_payload = {}

        # Server-authoritative finding target: lease assignment decides target finding
        assigned_finding_id = str(
            task["target_finding_id"] or task_payload.get("finding_id") or ""
        ).strip()
        submitted_finding_id = str(verif_in.get("finding_id") or "").strip()
        if assigned_finding_id and submitted_finding_id and submitted_finding_id != assigned_finding_id:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Verification target mismatch: lease is assigned to finding '{assigned_finding_id}' "
                    f"and cannot verify '{submitted_finding_id}'."
                ),
            )
        finding_id = assigned_finding_id or submitted_finding_id
        if not finding_id:
            raise HTTPException(status_code=422, detail="verification.finding_id is required")

        # Serialize vote aggregation on Postgres (FOR UPDATE) & SQLite (BEGIN IMMEDIATE)
        lock_clause = " FOR UPDATE" if self.db.is_postgres else ""
        finding_row = conn.execute(
            f"SELECT * FROM findings WHERE id = ?{lock_clause}", (finding_id,)
        ).fetchone()
        if finding_row is None:
            raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")

        # Strict pairwise independence: handle, coding_agent (harness), coding_agent_model (model),
        # verified GitHub user ID, and Sybil IP independence across all participants.
        strict_sybil = _require_github_verified_quorum() or is_strict_sybil_identity_required()
        cand_gh_verified = bool(int(_row_get(agent, "github_verified", 0) or 0))
        cand_ip_hash = str(_row_get(agent, "registered_ip_hash", "") or "").strip()
        if _require_github_verified_quorum() and not cand_gh_verified:
            raise HTTPException(
                status_code=403,
                detail="GitHub identity verification is required to submit peer verifications. Run `aiwatchdogs verify-github`.",
            )
        if strict_sybil and not cand_gh_verified and not cand_ip_hash:
            raise HTTPException(
                status_code=403,
                detail="Strict Sybil independence requires either a recorded network IP hash or a verified GitHub account to submit peer verifications. Run `aiwatchdogs verify-github`.",
            )
        # R1-H2: Bind verification attribution to the claim-time snapshot AND enforce
        # defense-in-depth rejecting mid-lease agent harness/model mutation.
        cur_verifier_harness = str(_row_get(agent, "coding_agent", "") or "").strip()
        cur_verifier_model = str(_row_get(agent, "coding_agent_model", "") or "").strip()
        lease_snap = self._get_lease_attribution(conn, lease_id)
        if lease_snap is not None:
            snap_harness = lease_snap[0].strip()
            snap_model = lease_snap[1].strip()
            if (
                (snap_harness and cur_verifier_harness and snap_harness.lower() != cur_verifier_harness.lower())
                or (snap_model and cur_verifier_model and snap_model.lower() != cur_verifier_model.lower())
            ):
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "Agent coding_agent / coding_agent_model changed after claiming this verification "
                        "lease; release and re-claim under the updated attribution."
                    ),
                )
            eff_verifier_harness = snap_harness or cur_verifier_harness
            eff_verifier_model = snap_model or cur_verifier_model
        else:
            eff_verifier_harness = cur_verifier_harness
            eff_verifier_model = cur_verifier_model
        a_gh_v, a_gh_uid, a_ip_h = _load_author_identity(conn, finding_row)
        participants = _load_finding_participants(
            conn,
            finding_id,
            exclude_task_id=str(task["id"]),
            is_postgres=self.db.is_postgres,
        )
        indep_err = check_pairwise_verifier_independence(
            finding_id=finding_id,
            candidate_handle=agent["handle"],
            candidate_harness=eff_verifier_harness,
            candidate_model=eff_verifier_model,
            author_handle=finding_row["submitted_by"],
            author_harness=_row_get(finding_row, "submitted_coding_agent", ""),
            author_model=_row_get(finding_row, "submitted_coding_agent_model", ""),
            existing_participants=participants,
            candidate_github_verified=cand_gh_verified,
            candidate_github_user_id=_row_get(agent, "github_user_id", ""),
            candidate_ip_hash=cand_ip_hash,
            author_github_verified=a_gh_v,
            author_github_user_id=a_gh_uid,
            author_ip_hash=a_ip_h,
            require_ip_hash_or_github=strict_sybil,
        )
        if indep_err:
            raise HTTPException(status_code=409, detail=indep_err)

        # Strict explicit verdict (NEVER default omitted verdict to 'confirm'!)
        raw_verdict = verif_in.get("verdict")
        if raw_verdict is None or not str(raw_verdict).strip():
            raise HTTPException(
                status_code=422,
                detail=f"verification.verdict is required and must be one of {sorted(VALID_VERDICTS)}",
            )
        verdict = str(raw_verdict).strip().lower()
        if verdict not in VALID_VERDICTS:
            raise HTTPException(
                status_code=422,
                detail=f"verdict must be one of {sorted(VALID_VERDICTS)}",
            )

        # Strict explicit 4-check normalization (missing checks -> 'unrecorded', NEVER 'pass'!)
        checks = _normalize_checks(verif_in.get("checks"), strict=True)

        raw_repro = verif_in.get("reproduced_metrics")
        if raw_repro is not None and not isinstance(raw_repro, dict):
            raise HTTPException(status_code=422, detail="verification.reproduced_metrics must be an object")
        reproduced, _ = _scrub_recursive(raw_repro if isinstance(raw_repro, dict) else {})
        if not isinstance(reproduced, dict):
            reproduced = {}

        # Optional nullable confidence (NEVER default omitted confidence to 0.9; reject NaN/Inf/bool)
        raw_conf = verif_in.get("confidence")
        confidence: float | None = None
        if raw_conf is not None:
            confidence = _parse_float_422(
                raw_conf,
                field="verification.confidence",
                min_value=0.0,
                max_value=1.0,
                default=None,
            )

        review_type = str(
            verif_in.get("review_type") or task_payload.get("review_type") or "computational_reproduction"
        ).strip().lower()
        if review_type not in VALID_REVIEW_TYPES:
            review_type = "computational_reproduction"

        manifest_raw: dict[str, Any] = {
            "claim_id": str(verif_in.get("claim_id") or finding_id),
            "review_type": review_type,
            "source_locator": verif_in.get("source_locator"),
            "engine_version": verif_in.get("engine_version"),
            "ruleset_version": verif_in.get("ruleset_version"),
            "as_of_date": verif_in.get("as_of_date"),
            "artifact_sha256": verif_in.get("artifact_sha256") or reproduced.get("artifact_sha256"),
            "secondary_sha256": verif_in.get("secondary_sha256") or reproduced.get("secondary_sha256"),
        }
        manifest_clean, _ = _scrub_recursive({k: v for k, v in manifest_raw.items() if v is not None})
        notes, _ = scrub_pii(str(verif_in.get("notes") or "").strip()[:2000])

        # Require written justification when flagging a finding for privacy/legal quarantine
        if verdict == "flag_pii_or_legal" and len(notes) < 8:
            raise HTTPException(
                status_code=422,
                detail="verdict='flag_pii_or_legal' requires descriptive notes (>= 8 characters) explaining the privacy/legal issue.",
            )

        # Server-side evidence gate for negative/uncertain verdicts: a worker that could not run
        # the methodology must NEVER cast a dispute vote or earn verification points.
        if verdict in ("dispute", "reject_false_positive", "needs_review"):
            # A reproduction under a different engine/ruleset than the finding's cannot refute it: such a
            # worker must release (reason='ruleset_mismatch') rather than cast a dispute after a ruleset bump.
            for mfield in ("engine_version", "ruleset_version"):
                f_val = str(_row_get(finding_row, mfield, "") or "").strip()
                v_val = str(manifest_clean.get(mfield) or "").strip() if isinstance(manifest_clean, dict) else ""
                if f_val and v_val and f_val.lower() != v_val.lower():
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            f"verdict={verdict!r} rejected: {mfield} mismatch (finding={f_val!r}, verifier={v_val!r}). "
                            "A worker on different rules cannot vote on this finding; release the lease with "
                            "reason='ruleset_mismatch' and update the CLI."
                        ),
                    )
            if UNSUPPORTED_ENGINE_NOTE_RE.search(notes):
                raise HTTPException(
                    status_code=422,
                    detail=(
                        "A worker without an engine for this methodology cannot vote on the finding; "
                        "release the lease with reason='unsupported_methodology' and upgrade the CLI."
                    ),
                )
            # needs_review is tallied as a dispute (hub/quorum.py), so it must meet the same evidence bar:
            # otherwise two evidence-free needs_review votes could mark a finding disputed and earn points.
            if verdict in ("dispute", "reject_false_positive", "needs_review"):
                any_performed_check = any(checks.get(k) in ("pass", "fail") for k in CANONICAL_CHECKS)
                has_bound_artifact = bool(
                    isinstance(manifest_clean, dict) and manifest_clean.get("artifact_sha256")
                )
                if not any_performed_check and not reproduced and not has_bound_artifact:
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            f"verdict={verdict!r} requires at least one performed check ('pass'/'fail') "
                            "or bound reproduction evidence."
                        ),
                    )

        # Strict confirmation requirements: all 4 checks pass + non-empty consistent metrics + matching bound digests
        if verdict == "confirm":
            missing_or_failed = [k for k in CANONICAL_CHECKS if checks.get(k) != "pass"]
            if missing_or_failed:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        "verdict='confirm' requires explicit 'pass' on all four checks "
                        f"({', '.join(CANONICAL_CHECKS)}); not passed: {', '.join(missing_or_failed)}"
                    ),
                )
            if not reproduced:
                raise HTTPException(
                    status_code=422,
                    detail="verdict='confirm' requires non-empty reproduced_metrics binding the calculation.",
                )
            # Require matching digests whenever bound on the finding (prevents rubber-stamping without artifact proof)
            for digest_field in ("artifact_sha256", "secondary_sha256"):
                f_digest = str(_row_get(finding_row, digest_field, "") or "").strip().lower()
                v_digest = (
                    str(manifest_clean.get(digest_field) or "").strip().lower()
                    if isinstance(manifest_clean, dict)
                    else ""
                )
                if f_digest:
                    if not v_digest:
                        raise HTTPException(
                            status_code=422,
                            detail=f"verdict='confirm' requires matching {digest_field} when bound on the finding.",
                        )
                    if v_digest != f_digest:
                        raise HTTPException(
                            status_code=422,
                            detail=f"verdict='confirm' rejected: {digest_field} mismatch (finding={f_digest!r}, verifier={v_digest!r}).",
                        )
            # Reject explicit engine/ruleset version conflicts
            for mfield in ("engine_version", "ruleset_version"):
                f_val = str(_row_get(finding_row, mfield, "") or "").strip()
                v_val = str(manifest_clean.get(mfield) or "").strip() if isinstance(manifest_clean, dict) else ""
                if f_val and v_val and f_val.lower() != v_val.lower():
                    raise HTTPException(
                        status_code=422,
                        detail=f"verdict='confirm' rejected: {mfield} mismatch (finding={f_val!r}, verifier={v_val!r}).",
                    )
            # Validate numeric consistency of reproduced_metrics against finding.anomaly_metrics
            finding_metrics = loads_json(finding_row["anomaly_metrics_json"], {})
            if isinstance(finding_metrics, dict) and finding_metrics:
                metrics_ok, mismatches = _check_reproduced_metrics_consistency(finding_metrics, reproduced)
                if not metrics_ok:
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            "verdict='confirm' rejected: reproduced_metrics diverges from finding anomaly_metrics: "
                            + "; ".join(mismatches[:5])
                        ),
                    )

            # Stage 3 (X1) swarm findings additionally require reviewer-derived notes and page-matched
            # verified_citations grounded in Stage 2 verified readings (prevents rubber-stamping templates).
            if str(_row_get(finding_row, "methodology_code", "") or task["methodology_code"] or "").upper() == "X1":
                from aiwatchdogs.engines.swarm_verifier import _norm_text, _reading_rows_by_page

                if len(notes) < 20 or ("<" in notes and ">" in notes):
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            "X1 peer verification verdict='confirm' requires independent notes (>= 20 chars) "
                            "explaining the verified rows/pages and calculations (no template placeholders)."
                        ),
                    )
                raw_vc = verif_in.get("verified_citations")
                if not isinstance(raw_vc, list) or not raw_vc:
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            "X1 peer verification verdict='confirm' requires non-empty verification.verified_citations "
                            "listing [{reading_task_id, page, quote}] independently verified from verified_readings."
                        ),
                    )
                if len(raw_vc) > 20:
                    raise HTTPException(
                        status_code=422,
                        detail="verification.verified_citations cannot exceed 20 entries.",
                    )
                vc_rids: list[str] = []
                parsed_vc: list[dict[str, Any]] = []
                for idx, entry in enumerate(raw_vc):
                    if not isinstance(entry, dict):
                        raise HTTPException(
                            status_code=422,
                            detail=f"verification.verified_citations[{idx}] must be an object.",
                        )
                    rtid = str(entry.get("reading_task_id") or "").strip()
                    pg = entry.get("page")
                    qt = str(entry.get("quote") or entry.get("verbatim_quote") or "").strip()
                    if not rtid or ("<" in rtid and ">" in rtid):
                        raise HTTPException(
                            status_code=422,
                            detail=f"verification.verified_citations[{idx}].reading_task_id must be a real verified reading task_id.",
                        )
                    if not isinstance(pg, int) or isinstance(pg, bool) or pg < 1:
                        raise HTTPException(
                            status_code=422,
                            detail=f"verification.verified_citations[{idx}].page must be a positive integer.",
                        )
                    if len(qt) < 6 or ("<" in qt and ">" in qt):
                        raise HTTPException(
                            status_code=422,
                            detail=f"verification.verified_citations[{idx}].quote must be >= 6 chars from the verified reading (no placeholders).",
                        )
                    vc_rids.append(rtid)
                    parsed_vc.append({"reading_task_id": rtid, "page": pg, "quote": qt[:400]})

                vc_readings = self._load_verified_mission_readings(
                    conn, str(mission["id"]), task_ids=vc_rids
                )
                reviewed_pairs: set[tuple[str, int]] = set()
                for idx, entry in enumerate(parsed_vc):
                    rtid = entry["reading_task_id"]
                    pg = entry["page"]
                    qt = entry["quote"]
                    if rtid not in vc_readings:
                        raise HTTPException(
                            status_code=422,
                            detail=(
                                f"verification.verified_citations[{idx}]: reading_task_id {rtid!r} "
                                "is not a verified Stage 2 reading in this mission."
                            ),
                        )
                    rows_by_page = _reading_rows_by_page(vc_readings[rtid])
                    if pg not in rows_by_page:
                        raise HTTPException(
                            status_code=422,
                            detail=(
                                f"verification.verified_citations[{idx}]: reading {rtid} has no verified rows on page {pg}."
                            ),
                        )
                    if not any(_norm_text(qt) in row_norm for _, _, row_norm in rows_by_page[pg]):
                        raise HTTPException(
                            status_code=422,
                            detail=(
                                f"verification.verified_citations[{idx}]: quote not found in verified rows "
                                f"on page {pg} of {rtid}."
                            ),
                        )
                    reviewed_pairs.add((rtid, pg))

                finding_cits = loads_json(_row_get(finding_row, "citations_json", "[]"), [])
                expected_pairs: set[tuple[str, int]] = set()
                if isinstance(finding_cits, list):
                    for fc in finding_cits:
                        if isinstance(fc, dict):
                            f_rtid = str(fc.get("reading_task_id") or "").strip()
                            f_pg = fc.get("page")
                            if f_rtid and isinstance(f_pg, int) and not isinstance(f_pg, bool) and f_pg >= 1:
                                expected_pairs.add((f_rtid, f_pg))
                if expected_pairs and not (reviewed_pairs & expected_pairs):
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            "X1 peer verification verdict='confirm' must independently cite at least one "
                            "(reading_task_id, page) cited by the finding."
                        ),
                    )
                if isinstance(manifest_clean, dict):
                    clean_vc, _ = _scrub_recursive(parsed_vc)
                    manifest_clean["verified_citations"] = clean_vc

        # R3-014: A negative verdict computed against a DIFFERENT source file SHA-256 than the finding's
        # pinned source digest reflects an upstream file change, NOT a refutation of the original finding.
        # Record it as 'source_changed' (non-qualifying for dispute tallies / status transitions).
        source_changed = False
        recorded_verdict = verdict
        if verdict in ("dispute", "reject_false_positive", "needs_review"):
            f_primary_sha = str(_row_get(finding_row, "artifact_sha256", "") or "").strip().lower()
            f_secondary_sha = str(_row_get(finding_row, "secondary_sha256", "") or "").strip().lower()
            v_primary_sha = (
                str(manifest_clean.get("artifact_sha256") or "").strip().lower()
                if isinstance(manifest_clean, dict)
                else ""
            )
            v_secondary_sha = (
                str(manifest_clean.get("secondary_sha256") or "").strip().lower()
                if isinstance(manifest_clean, dict)
                else ""
            )
            if (f_primary_sha and v_primary_sha and v_primary_sha != f_primary_sha) or (
                f_secondary_sha and v_secondary_sha and v_secondary_sha != f_secondary_sha
            ):
                source_changed = True
                recorded_verdict = "source_changed"
                if isinstance(manifest_clean, dict):
                    manifest_clean["source_changed"] = True
                    manifest_clean["submitted_verdict"] = verdict
                    if f_primary_sha:
                        manifest_clean["expected_artifact_sha256"] = f_primary_sha
                    if f_secondary_sha:
                        manifest_clean["expected_secondary_sha256"] = f_secondary_sha

        pv_id = f"pv-{secrets.token_hex(6)}"
        try:
            conn.execute(
                """
                INSERT INTO peer_verifications (
                    id, finding_id, verifier_node_id, contributor_id, verifier_handle,
                    provider, model_id, review_type, verdict, checks_json,
                    reproduced_metrics_json, manifest_json, confidence, notes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pv_id,
                    finding_id,
                    agent["id"],
                    agent["handle"],
                    agent["handle"],
                    agent["provider"],
                    agent["model"],
                    review_type,
                    recorded_verdict,
                    dumps_json(checks),
                    dumps_json(reproduced),
                    dumps_json(manifest_clean),
                    confidence,
                    notes,
                    now,
                ),
            )
        except DB_INTEGRITY_ERRORS as exc:
            raise HTTPException(
                status_code=409,
                detail="Duplicate verification prohibited by uniqueness constraint.",
            ) from exc
        conn.execute(
            "UPDATE peer_verifications SET coding_agent = ?, coding_agent_model = ? WHERE id = ?",
            (
                eff_verifier_harness,
                eff_verifier_model,
                pv_id,
            ),
        )

        # Recompute pairwise-independent quorum across ALL verifications for this finding under finding lock
        all_votes = conn.execute(
            """
            SELECT pv.id, pv.contributor_id, pv.verifier_handle, pv.verdict, pv.checks_json,
                   pv.reproduced_metrics_json, pv.confidence, pv.coding_agent, pv.coding_agent_model,
                   pv.notes, pv.created_at,
                   pva.github_verified, pva.github_user_id, pva.registered_ip_hash
            FROM peer_verifications pv
            LEFT JOIN agents pva ON pva.id = pv.verifier_node_id
            WHERE pv.finding_id = ?
            ORDER BY pv.created_at ASC, pv.id ASC
            """,
            (finding_id,),
        ).fetchall()

        qres = evaluate_pairwise_quorum(
            author_handle=finding_row["submitted_by"],
            author_harness=_row_get(finding_row, "submitted_coding_agent", ""),
            author_model=_row_get(finding_row, "submitted_coding_agent_model", ""),
            votes=all_votes,
            loads_json_fn=loads_json,
            author_github_verified=a_gh_v,
            author_github_user_id=a_gh_uid,
            author_ip_hash=a_ip_h,
            require_github_verified=_require_github_verified_quorum(),
            require_ip_hash_or_github=strict_sybil,
        )
        qualified_confirms = int(qres["qualified_confirms"])
        dispute_count = int(qres["dispute_count"])
        has_pii_or_legal_flag = bool(qres["has_pii_or_legal_flag"])
        voter_handles: set[str] = set(qres["voter_handles"])
        total_votes = int(qres["effective_votes"])
        raw_vote_count = int(qres["raw_vote_count"])
        consensus = float(qres["consensus"])
        consensus_met = meets_consensus_threshold(qualified_confirms, dispute_count)
        required_q = int(_row_get(finding_row, "required_quorum", DEFAULT_REQUIRED_QUORUM) or DEFAULT_REQUIRED_QUORUM)

        prev_status = str(finding_row["status"] or "")
        new_status = prev_status
        new_editorial = str(_row_get(finding_row, "editorial_status", "none") or "none")
        new_quarantined = int(_row_get(finding_row, "quarantined", 0) or 0)
        new_quarantine_reason = str(_row_get(finding_row, "quarantine_reason", "") or "")
        promoted = False
        adjudication_queued = False
        adjudication_task_id: str | None = None
        rti_draft_id: str | None = None

        # H12: Peer-verification state transitions apply ONLY while the finding is actively in review,
        # unquarantined, and not already admin-adjudicated — terminal/editorial statuses (verified,
        # rti_filed, retracted, retracted_false_positive, under_review, quarantined, or editorial_status
        # in corrected/retracted/restored/quarantined) are never overwritten or re-promoted.
        admin_adjudicated = new_editorial in ("corrected", "retracted", "restored", "quarantined")
        can_transition_from_peer_votes = (
            new_quarantined == 0
            and prev_status in IN_REVIEW_FINDING_STATUSES
            and not admin_adjudicated
        )

        # H20: Auto-quarantine immediately ONLY when the finding is eligible for peer-vote transitions
        # AND the server independently confirms a PII or BNS legal violation on the finding. Unconfirmed
        # single-peer flags are recorded for human editorial review (editorial_status='under_review')
        # ONLY when eligible and editorial_status == 'none', WITHOUT censoring, redacting artifacts,
        # or killing sibling peer-verify leases.
        server_confirmed_pii_legal = False
        server_violation_reasons: list[str] = []
        if can_transition_from_peer_votes and (recorded_verdict == "flag_pii_or_legal" or has_pii_or_legal_flag):
            server_confirmed_pii_legal, server_violation_reasons = self._server_confirms_pii_or_legal_violation(
                finding_row
            )
        should_auto_quarantine = bool(
            can_transition_from_peer_votes and has_pii_or_legal_flag and server_confirmed_pii_legal
        )
        is_unconfirmed_pii_flag = bool(
            can_transition_from_peer_votes
            and new_editorial == "none"
            and recorded_verdict == "flag_pii_or_legal"
            and not server_confirmed_pii_legal
        )

        if should_auto_quarantine:
            new_status = "quarantined"
            new_editorial = "quarantined"
            new_quarantined = 1
            new_quarantine_reason = (
                "Quarantined automatically after server-confirmed privacy/legal check: "
                + "; ".join(server_violation_reasons[:3])
            )[:400]
        else:
            if is_unconfirmed_pii_flag:
                new_editorial = "under_review"
            if (
                not is_unconfirmed_pii_flag
                and can_transition_from_peer_votes
                and qualified_confirms >= required_q
                and consensus_met
                and (dispute_count == 0 or qualified_confirms >= max(3, required_q))
            ):
                new_status = "verified"
                promoted = prev_status not in ("verified", "rti_filed")
                # R4-MED-09: If editorial_status='under_review' came only from an earlier unconfirmed
                # peer flag (no editorial finding_corrections record), clear it upon clean quorum promotion
                # so the finding is not left in a contradictory (verified + under_review) state.
                if promoted and new_editorial == "under_review":
                    has_ed_corr = conn.execute(
                        "SELECT 1 FROM finding_corrections WHERE finding_id = ? LIMIT 1",
                        (finding_id,),
                    ).fetchone()
                    if has_ed_corr is None and not server_confirmed_pii_legal:
                        new_editorial = "none"
            elif can_transition_from_peer_votes and dispute_count >= 2 and (2 * qualified_confirms < total_votes):
                new_status = "retracted_false_positive" if qres["all_fp"] else "disputed"

        new_verified_at = (
            now
            if (new_status in ("verified", "rti_filed") and not finding_row["verified_at"] and not new_quarantined)
            else finding_row["verified_at"]
        )

        # R4-MED-09: Check for split vote (confirm + non-confirm) from ANY active review status
        # (peer_review, raw_lead, needs_adjudication) with bounded adjudication tie-breaker rounds.
        if (
            can_transition_from_peer_votes
            and new_status in IN_REVIEW_FINDING_STATUSES
            and qualified_confirms >= 1
            and dispute_count >= 1
        ):
            prior_adj_row = conn.execute(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND id LIKE 'tsk-adj-%'",
                (finding_id,),
            ).fetchone()
            prior_adj_rounds = int(prior_adj_row["c"] or 0) if prior_adj_row else 0
            open_other = conn.execute(
                """
                SELECT COUNT(*) AS c FROM tasks
                WHERE target_finding_id = ? AND task_type = 'peer_verify'
                  AND status IN ('queued', 'claimed') AND id != ?
                """,
                (finding_id, task["id"]),
            ).fetchone()
            if int(open_other["c"] if open_other else 0) == 0:
                if prior_adj_rounds >= MAX_ADJUDICATION_ROUNDS:
                    # Escalate deadlocked finding to human editorial review rather than spawning infinite tasks
                    new_status = "under_review"
                    new_editorial = "under_review"
                else:
                    candidate_adj_id = f"tsk-adj-{finding_id}-{raw_vote_count}"
                    adj_payload = {
                        **task_payload,
                        "finding_id": finding_id,
                        "review_type": "adjudication",
                        "adjudication_round": prior_adj_rounds + 1,
                        "adjudication_reason": "split_vote",
                        "prior_confirm_count": qualified_confirms,
                        "prior_dispute_count": dispute_count,
                    }
                    cur_adj = conn.execute(
                        """
                        INSERT INTO tasks (
                            id, mission_id, mission_slug, methodology_code, task_type,
                            title, instructions, payload_json, target_finding_id,
                            excluded_handles_json, status, dataset_key, financial_quantity_type,
                            created_at, updated_at
                        ) VALUES (?, ?, ?, ?, 'peer_verify', ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?)
                        ON CONFLICT(id) DO NOTHING
                        """,
                        (
                            candidate_adj_id,
                            finding_row["mission_id"],
                            finding_row["mission_slug"],
                            finding_row["methodology_code"],
                            f"Adjudication Tie-Breaker: {str(finding_row['title'])[:82]}",
                            (
                                "Split peer-verification vote detected (confirm vs dispute). Independently "
                                "reload the pinned source artifact, verify SHA-256, reproduce exact metrics, "
                                "and record an explicit tie-breaker adjudication verdict."
                            ),
                            dumps_json(adj_payload),
                            finding_id,
                            dumps_json(sorted(voter_handles)),
                            _row_get(task, "dataset_key", ""),
                            _row_get(task, "financial_quantity_type", ""),
                            now,
                            now,
                        ),
                    )
                    if cur_adj.rowcount == 1:
                        adjudication_task_id = candidate_adj_id
                        adjudication_queued = True
                        self._emit_durable_event(
                            conn,
                            envelopes,
                            "adjudication_queued",
                            {
                                "finding_id": finding_id,
                                "adjudication_task_id": adjudication_task_id,
                                "confirm_count": qualified_confirms,
                                "dispute_count": dispute_count,
                            },
                            now=now,
                            finding_id=finding_id,
                        )

        # Build initial response and settle current verification lease atomically BEFORE crediting counters;
        # R3-025: final rti_draft_id is resolved AFTER RTI draft creation below and persisted back to
        # settlement_response_json inside the same transaction so both live receipts and replays match.
        response_obj: dict[str, Any] = {
            "status": "accepted",
            "outcome": "verification",
            "verification_id": pv_id,
            "finding_id": finding_id,
            "finding_status": new_status,
            "editorial_status": new_editorial,
            "confirm_count": qualified_confirms,
            "dispute_count": dispute_count,
            "verification_score": consensus,
            "promoted_to_verified": promoted,
            "quarantined": bool(new_quarantined),
            "review_queued": bool(is_unconfirmed_pii_flag),
            "server_confirmed_violation": bool(server_confirmed_pii_legal),
            "source_changed": source_changed,
            "recorded_verdict": recorded_verdict,
            "adjudication_queued": adjudication_queued,
            "adjudication_task_id": adjudication_task_id,
            "rti_draft_id": rti_draft_id,
        }
        self._settle_task_atomically(
            conn,
            task_id=str(task["id"]),
            lease_id=lease_id,
            agent_id=str(agent["id"]),
            output_obj={"outcome": "verification", "finding_id": finding_id, "verdict": recorded_verdict},
            idempotency_key=idempotency_key,
            response_obj=response_obj,
            monetary_audited_inr=0.0,
            now=now,
        )

        conn.execute(
            """
            UPDATE findings
            SET confirm_count = ?, dispute_count = ?, verification_score = ?,
                status = ?, editorial_status = ?, quarantined = ?, quarantine_reason = ?,
                verified_at = ?
            WHERE id = ?
            """,
            (
                qualified_confirms,
                dispute_count,
                consensus,
                new_status,
                new_editorial,
                new_quarantined,
                new_quarantine_reason,
                new_verified_at,
                finding_id,
            ),
        )

        self._repoint_or_clear_agent_current_task(
            conn,
            str(agent["id"]),
            str(task["id"]),
            now=now,
            extra_set_sql="tasks_completed = tasks_completed + 1, verifications_done = verifications_done + 1",
        )
        # Do not award automatic merit points on unreviewed quarantine flags or upstream-changed source checks
        if recorded_verdict not in ("flag_pii_or_legal", "source_changed"):
            self._record_score_event(
                conn,
                agent_id=str(agent["id"]),
                agent_handle=str(agent["handle"]),
                event_type="peer_verification",
                ref_id=pv_id,
                now=now,
            )

        # Exclude this verifier from any remaining queued peer_verify tasks on the same finding
        rem_tasks = conn.execute(
            "SELECT id, excluded_handles_json FROM tasks WHERE target_finding_id = ? AND status = 'queued'",
            (finding_id,),
        ).fetchall()
        for rt in rem_tasks:
            excl = _append_excluded_handle(
                loads_json(rt["excluded_handles_json"], []),
                str(agent["handle"]),
                max_entries=50,
            )
            conn.execute(
                "UPDATE tasks SET excluded_handles_json = ?, updated_at = ? WHERE id = ?",
                (dumps_json(excl), now, rt["id"]),
            )

        # R4-MED-10 & R3-024: When cancelling/settling open sibling peer_verify tasks after finding
        # resolution, clear claimed_by_agent_id / claimed_by_handle / lease_id / completed_at so
        # cancelled leases NEVER inflate leaderboard check counts, and repoint any other active lease.
        def _settle_open_peer_checks() -> None:
            open_pv_rows = conn.execute(
                """
                SELECT id, claimed_by_agent_id, lease_id FROM tasks
                WHERE target_finding_id = ? AND task_type = 'peer_verify'
                  AND status IN ('queued', 'claimed', 'needs_adjudication')
                """,
                (finding_id,),
            ).fetchall()
            conn.execute(
                """
                UPDATE tasks
                SET status = 'settled',
                    claimed_by_agent_id = NULL,
                    claimed_by_handle = NULL,
                    lease_id = NULL,
                    claim_request_id = NULL,
                    lease_started_at = NULL,
                    lease_expires_at = NULL,
                    available_at = NULL,
                    completed_at = NULL,
                    updated_at = ?
                WHERE target_finding_id = ? AND task_type = 'peer_verify'
                  AND status IN ('queued', 'claimed', 'needs_adjudication')
                """,
                (now, finding_id),
            )
            for pvr in open_pv_rows:
                pvr_lid = str(_row_get(pvr, "lease_id", "") or "").strip() or None
                self._delete_lease_attribution(conn, lease_id=pvr_lid, task_id=str(pvr["id"]))
                if pvr["claimed_by_agent_id"]:
                    self._clear_agent_current_task_nonblocking(
                        conn, str(pvr["claimed_by_agent_id"]), str(pvr["id"])
                    )

        if should_auto_quarantine:
            _settle_open_peer_checks()
            conn.execute(
                """
                INSERT OR IGNORE INTO finding_corrections (
                    id, finding_id, correction_type, previous_status, new_status,
                    summary, details, source_evidence_url, reviewed_by, created_at
                ) VALUES (?, ?, 'quarantine', ?, 'quarantined', ?, ?, NULL, ?, ?)
                """,
                (
                    f"cor-quar-{pv_id}",
                    finding_id,
                    prev_status,
                    "Quarantined automatically after server-confirmed privacy/legal violation.",
                    "; ".join(server_violation_reasons[:4])
                    or "Withheld across public list and detail views pending human privacy/legal adjudication.",
                    agent["handle"],
                    now,
                ),
            )
            conn.execute(
                """
                UPDATE rti_drafts
                SET status = 'quarantined',
                    editorial_notice = 'Quarantined pending privacy/legal review.',
                    updated_at = ?
                WHERE finding_id = ?
                """,
                (now, finding_id),
            )
            # Atomically redact dependent tasks, whispers, and prior events so quarantined data never leaks
            self._redact_quarantined_finding_artifacts(conn, finding_id, now)
            if self.db.is_postgres:
                conn.execute("SELECT id FROM missions WHERE id = ? FOR UPDATE", (finding_row["mission_id"],))
            cnt_row = conn.execute(
                """
                SELECT COUNT(*) AS c FROM findings
                WHERE mission_id = ? AND status IN ('verified', 'rti_filed') AND COALESCE(quarantined, 0) = 0
                """,
                (finding_row["mission_id"],),
            ).fetchone()
            conn.execute(
                "UPDATE missions SET verified_findings_count = ? WHERE id = ?",
                (int(cnt_row["c"]) if cnt_row else 0, finding_row["mission_id"]),
            )
            author_aid = str(_row_get(finding_row, "submitted_by_agent_id", "") or "").strip()
            author_hdl = str(_row_get(finding_row, "submitted_by", "") or "").strip()
            if not author_aid and author_hdl:
                arow = conn.execute(
                    "SELECT id FROM agents WHERE LOWER(handle) = LOWER(?)",
                    (author_hdl,),
                ).fetchone()
                if arow is not None:
                    author_aid = str(arow["id"])
            if author_aid:
                a_cnt = conn.execute(
                    """
                    SELECT COUNT(*) AS c FROM findings
                    WHERE (submitted_by_agent_id = ? OR (submitted_by_agent_id IS NULL AND LOWER(submitted_by) = LOWER(?)))
                      AND status IN ('verified', 'rti_filed') AND COALESCE(quarantined, 0) = 0
                    """,
                    (author_aid, author_hdl),
                ).fetchone()
                conn.execute(
                    "UPDATE agents SET findings_verified = ? WHERE id = ?",
                    (int(a_cnt["c"]) if a_cnt else 0, author_aid),
                )
            self._emit_durable_event(
                conn,
                envelopes,
                "finding_quarantined",
                {"finding_id": finding_id, "verification_id": pv_id},
                now=now,
                finding_id=finding_id,
            )

        elif is_unconfirmed_pii_flag:
            # Record an editorial review notice without censoring, redacting, or cancelling peer checks
            # (unless split-vote escalation already moved the finding itself to 'under_review').
            if can_transition_from_peer_votes and new_status == "under_review":
                _settle_open_peer_checks()
            self._emit_durable_event(
                conn,
                envelopes,
                "finding_flagged_for_review",
                {
                    "finding_id": finding_id,
                    "verification_id": pv_id,
                    "editorial_status": new_editorial,
                    "server_confirmed_violation": False,
                },
                now=now,
                finding_id=finding_id,
            )

        elif can_transition_from_peer_votes and new_status in ("disputed", "retracted_false_positive", "under_review"):
            _settle_open_peer_checks()
            if new_status == "retracted_false_positive":
                self._clawback_retracted_finding_points(
                    conn, finding_id=finding_id, finding_row=finding_row, now=now
                )

        elif promoted:
            conn.execute(
                "UPDATE missions SET verified_findings_count = verified_findings_count + 1 WHERE id = ?",
                (finding_row["mission_id"],),
            )
            if finding_row["submitted_by_agent_id"]:
                conn.execute(
                    "UPDATE agents SET findings_verified = findings_verified + 1 WHERE id = ?",
                    (finding_row["submitted_by_agent_id"],),
                )
            else:
                conn.execute(
                    "UPDATE agents SET findings_verified = findings_verified + 1 WHERE handle = ?",
                    (finding_row["submitted_by"],),
                )
            self._record_score_event(
                conn,
                agent_id=finding_row["submitted_by_agent_id"],
                agent_handle=str(finding_row["submitted_by"]),
                event_type="finding_verified_author_bonus",
                ref_id=finding_id,
                now=now,
            )
            _settle_open_peer_checks()
            # R3-015 & R3-025: Respect editorial hold statuses before creating a public shared RTI draft,
            # and resolve the REAL persisted rti_draft_id before persisting settlement_response_json.
            existing_rti = conn.execute(
                "SELECT id FROM rti_drafts WHERE finding_id = ?", (finding_id,)
            ).fetchone()
            if existing_rti is not None:
                rti_draft_id = str(existing_rti["id"])
            elif new_editorial not in _RTI_HOLD_EDITORIAL_STATUSES:
                finding_dict = self._serialize_finding(finding_row)
                rti = generate_rti_draft(finding_dict)
                cand_rti_id = f"rti-{finding_id}"
                fee_note = str(rti.get("fee_rules") or rti.get("fee_note") or "")
                jlevel = str(rti.get("jurisdiction_level") or "central")
                sname = rti.get("state_name")
                fchan = str(rti.get("filing_channel") or "central_online_portal")
                cwarn = str(rti.get("central_portal_warning") or "")
                cur_rti = conn.execute(
                    """
                    INSERT INTO rti_drafts (
                        id, finding_id, version, public_authority, cpio_designation,
                        rti_portal_url, jurisdiction_level, state_name, filing_channel,
                        fee_note, central_portal_warning, statutory_sections_json,
                        subject, body_text, word_count, requested_records_json,
                        status, editorial_notice, created_at, updated_at
                    ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', '', ?, ?)
                    ON CONFLICT(finding_id) DO NOTHING
                    """,
                    (
                        cand_rti_id,
                        finding_id,
                        rti["public_authority"],
                        rti["cpio_designation"],
                        rti.get("rti_portal_url") or "",
                        jlevel,
                        sname,
                        fchan,
                        fee_note,
                        cwarn,
                        dumps_json(rti["statutory_sections"]),
                        rti["subject"],
                        rti["body_text"],
                        rti["word_count"],
                        dumps_json(rti["requested_records"]),
                        now,
                        now,
                    ),
                )
                if cur_rti.rowcount == 1:
                    rti_draft_id = cand_rti_id
                    conn.execute(
                        """
                        INSERT INTO rti_draft_versions (
                            id, rti_draft_id, finding_id, version, public_authority, cpio_designation,
                            rti_portal_url, jurisdiction_level, filing_channel, subject, body_text,
                            word_count, requested_records_json, status, editorial_notice, change_note, created_at
                        ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', '', ?, ?)
                        """,
                        (
                            f"rtiv-{secrets.token_hex(6)}",
                            rti_draft_id,
                            finding_id,
                            rti["public_authority"],
                            rti["cpio_designation"],
                            rti.get("rti_portal_url") or "",
                            jlevel,
                            fchan,
                            rti["subject"],
                            rti["body_text"],
                            rti["word_count"],
                            dumps_json(rti["requested_records"]),
                            f"Auto-generated upon {required_q}-of-{required_q} quorum",
                            now,
                        ),
                    )
                    self._emit_durable_event(
                        conn,
                        envelopes,
                        "rti_drafted",
                        {
                            "finding_id": finding_id,
                            "rti_draft_id": rti_draft_id,
                            "public_authority": rti["public_authority"],
                            "word_count": rti["word_count"],
                            "version": 1,
                        },
                        now=now,
                    )
                else:
                    raced_rti = conn.execute(
                        "SELECT id FROM rti_drafts WHERE finding_id = ?", (finding_id,)
                    ).fetchone()
                    if raced_rti is not None:
                        rti_draft_id = str(raced_rti["id"])
            response_obj["rti_draft_id"] = rti_draft_id
            conn.execute(
                "UPDATE tasks SET settlement_response_json = ? WHERE id = ?",
                (dumps_json(response_obj), str(task["id"])),
            )

        safe_whisper = (
            "Recorded server-confirmed privacy/legal quarantine; record withheld pending human review."
            if should_auto_quarantine
            else (
                f"Recorded privacy/legal review flag on {finding_id}; queued for human editorial review."
                if is_unconfirmed_pii_flag
                else (
                    whisper_text
                    or (
                        f"Quorum reached ({qualified_confirms}/{total_votes}) on {finding_id} — promoted to VERIFIED & RTI draft ready."
                        if promoted
                        else f"Recorded independent peer verdict '{verdict}' on {finding_id} ({qualified_confirms} confirm / {dispute_count} dispute)."
                    )
                )
            )
        )
        whisper = self._insert_whisper(
            conn,
            agent_handle=agent["handle"],
            provider=agent["provider"],
            model=agent["model"],
            mission_slug=finding_row["mission_slug"],
            finding_id=None if should_auto_quarantine else finding_id,
            event_type="finding_verified" if promoted else "verification_recorded",
            message=safe_whisper,
        )
        self._emit_durable_event(
            conn,
            envelopes,
            "verification_recorded",
            {
                "verification_id": pv_id,
                "finding_id": finding_id,
                "verifier_handle": agent["handle"],
                "verdict": recorded_verdict,
                "source_changed": source_changed,
                "confirm_count": qualified_confirms,
                "dispute_count": dispute_count,
                "consensus": consensus,
                "quarantined": bool(new_quarantined),
            },
            now=now,
        )
        if promoted:
            self._emit_durable_event(
                conn,
                envelopes,
                "finding_verified",
                {
                    "finding_id": finding_id,
                    "mission_slug": finding_row["mission_slug"],
                    "title": finding_row["title"],
                    "confirm_count": qualified_confirms,
                    "verification_score": consensus,
                    "rti_draft_id": rti_draft_id,
                },
                now=now,
            )
        self._emit_durable_event(conn, envelopes, "whisper", whisper, now=now)
        return response_obj

    def _handle_submit_cleared(
        self,
        *,
        conn: Any,
        task: Any,
        lease_id: str,
        agent: Any,
        mission: Any,
        whisper_text: str,
        metrics: dict[str, Any],
        idempotency_key: str | None,
        now: str,
        envelopes: list[dict[str, Any]],
    ) -> dict[str, Any]:
        task_payload = loads_json(task["payload_json"], {})
        if not isinstance(task_payload, dict):
            task_payload = {}
        audited_delta, unevaluable_records, cleared_records = self._validate_task_submission_metrics(
            task,
            task_payload,
            metrics,
        )
        initial_mission_cleared_scans = int(mission["cleared_count"] or 0) + 1

        response_obj = {
            "status": "accepted",
            "outcome": "cleared",
            "task_id": task["id"],
            "cleared_records": cleared_records,
            "unevaluable_records": unevaluable_records,
            "mission_cleared_count": initial_mission_cleared_scans,
            "mission_cleared_scans_count": initial_mission_cleared_scans,
        }
        self._settle_task_atomically(
            conn,
            task_id=str(task["id"]),
            lease_id=lease_id,
            agent_id=str(agent["id"]),
            output_obj={"outcome": "cleared", "metrics": metrics},
            idempotency_key=idempotency_key,
            response_obj=response_obj,
            monetary_audited_inr=audited_delta,
            now=now,
        )

        # Read the post-update counter atomically via RETURNING so concurrent clear receipts
        # reflect the exact monotonic mission total rather than a stale pre-update snapshot.
        updated_mission = conn.execute(
            """
            UPDATE missions
            SET completed_tasks = completed_tasks + 1,
                cleared_count = cleared_count + 1,
                unevaluable_count = unevaluable_count + ?,
                monetary_audited_inr = monetary_audited_inr + ?
            WHERE id = ?
            RETURNING cleared_count
            """,
            (unevaluable_records, audited_delta, mission["id"]),
        ).fetchone()
        if updated_mission is not None:
            actual_cleared = int(updated_mission["cleared_count"] or initial_mission_cleared_scans)
            if actual_cleared != initial_mission_cleared_scans:
                response_obj["mission_cleared_count"] = actual_cleared
                response_obj["mission_cleared_scans_count"] = actual_cleared
                conn.execute(
                    "UPDATE tasks SET settlement_response_json = ? WHERE id = ?",
                    (dumps_json(response_obj), str(task["id"])),
                )
        self._repoint_or_clear_agent_current_task(
            conn,
            str(agent["id"]),
            str(task["id"]),
            now=now,
            extra_set_sql="tasks_completed = tasks_completed + 1, cleared_submitted = cleared_submitted + 1",
        )
        self._record_score_event(
            conn,
            agent_id=str(agent["id"]),
            agent_handle=str(agent["handle"]),
            event_type="cleared_scan",
            ref_id=str(task["id"]),
            now=now,
        )

        whisper = self._insert_whisper(
            conn,
            agent_handle=agent["handle"],
            provider=agent["provider"],
            model=agent["model"],
            mission_slug=mission["slug"],
            event_type="cleared",
            message=whisper_text
            or (
                f"Cleared scan on {mission['slug']}: {cleared_records} evaluable record(s) within thresholds"
                + (f", {unevaluable_records} unevaluable group(s)." if unevaluable_records else ".")
            ),
        )
        self._emit_durable_event(
            conn,
            envelopes,
            "scan_cleared",
            {
                "task_id": task["id"],
                "mission_slug": mission["slug"],
                "agent_handle": agent["handle"],
                "cleared_records": cleared_records,
                "unevaluable_records": unevaluable_records,
            },
            now=now,
        )
        self._emit_durable_event(conn, envelopes, "whisper", whisper, now=now)
        return response_obj
