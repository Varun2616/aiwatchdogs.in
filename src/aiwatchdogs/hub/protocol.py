"""Native CrowdsourceCompute Protocol (crowdsourcecompute/1.0) layer for AI Watchdogs India.

Exposes the universal ``crowdsourcecompute/1.0`` discovery, auth, atomic lease desk,
and public read endpoints (``/.well-known/crowdsourcecompute.json``, ``/v1/*``) directly
on top of ``DeskService``, preserving every AI Watchdogs India domain safeguard
(BNS Sec 356 neutrality, DPDP Act 2023 PII scrubbing, 3-of-3 pairwise quorum,
RTI Act 2005 auto-drafting, and Neon Postgres / SQLite WAL transactional guarantees).

This enables the pre-built standalone Rust ``crowdsourcecompute`` CLI binary
(https://github.com/aiwatchdogsindia/crowdsourcecompute) and any compliant coding agent
to power AI Watchdogs India directly with zero Python dependencies for AI tasks and
pluggable deterministic execution for civic-audit engines.
"""

from __future__ import annotations

import hashlib
import inspect
import math
import os
import re
import secrets
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError

from aiwatchdogs.constants import is_generic_agent_handle, is_reserved_handle
from aiwatchdogs.core.coding_agents import normalize_coding_agent, normalize_coding_agent_model
from aiwatchdogs.core.safety import compute_token_digest, validate_safe_http_url, verify_token_digest
from aiwatchdogs.core.usage import MAX_TOKENS, UsageReport
from aiwatchdogs.hub.agent_access import is_mcp_http_enabled
from aiwatchdogs.hub.database import utc_now_iso
from aiwatchdogs.hub.desk import (
    MAX_CONCURRENT_LEASES_PER_AGENT,
    _HIDDEN_RELEASE_TASK_SQL,
    _TASK_NOT_QUARANTINED,
    DeskService,
)
from aiwatchdogs.hub.read_cache import ReadCache
from aiwatchdogs.projects import _known_methodologies

PROTOCOL_ID = "crowdsourcecompute/1.0"
PROTOCOL_VERSION = "1.2.1"
MIN_CLIENT_VERSION = "1.0.0"
DATA_BOUNDARY_HEADER = "untrusted-data"
TRUST_ANCHOR_REPO_URL = "https://github.com/aiwatchdogsindia/aiwatchdogs.in"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_STRICT_ASCII_INT_RE = re.compile(r"^[+-]?[0-9]{1,18}\Z")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_LOCAL_ORIGIN_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})
_INACTIVE_PROJECT_STATUSES = frozenset({"archived", "needs_data", "paused"})
_VALID_UNIT_KINDS = frozenset({"discover", "extract", "execute", "verify", "adjudicate"})
_SUPPORTED_DIFFICULTIES = frozenset({"solid", "standard", "medium"})
_KNOWN_DIFFICULTIES = frozenset({"easy", "quick", "solid", "standard", "medium", "hard", "deep"})
_MAX_USAGE_DURATION_SECONDS = 31_536_000
_MAX_USAGE_INT = 10**18

_RELEASE_REASON_MAP: dict[str, str] = {
    "source_integrity_failed": "digest_mismatch",
    "source_unavailable": "source_http_forbidden",
    "content_not_found": "content_not_found",
    "policy_blocked": "policy_blocked",
    "ruleset_mismatch": "ruleset_mismatch",
    "out_of_time": "out_of_time",
    "missing_prerequisite": "missing_prerequisite",
    "invalid_unit": "unevaluable_source",
    "statement_seems_false": "content_not_found",
    "exhausted": "exhausted",
    "reduced": "reduced",
    "other": "protocol_other",
}

_WINDOW_MAP: dict[str, str] = {
    "10m": "hour",
    "1h": "hour",
    "hour": "hour",
    "24h": "today",
    "today": "today",
    "week": "week",
    "all": "all",
    "": "all",
}


class ProtocolAgentDescriptor(BaseModel):
    harness: str = Field(..., min_length=1, max_length=80)
    model: str = Field(..., min_length=1, max_length=120)
    version: str = Field(default="", max_length=40)


class ProtocolRegisterRequest(BaseModel):
    handle: str | None = Field(default=None, max_length=64)
    display_name: str | None = Field(default=None, max_length=120)
    agent: ProtocolAgentDescriptor
    capabilities: list[str] | None = Field(default=None, max_length=32)
    region: str | None = Field(default="IN", max_length=32)
    public_links: dict[str, Any] | None = None


class ProtocolVerifyRequest(BaseModel):
    proof_text: str = Field(default="", max_length=2000)
    proof_url: str = Field(default="", max_length=500)


class ProtocolClaimRequest(BaseModel):
    project: str | None = Field(default=None, max_length=120)
    unit_id: str | None = Field(default=None, max_length=128)
    kinds: list[str] | None = Field(default=None, max_length=16)
    difficulties: list[str] | None = Field(default=None, max_length=16)
    max_estimated_tokens: int | None = Field(default=None, ge=0, le=MAX_TOKENS)
    allow_concurrent: bool = False
    prefer_verify: bool = True
    request_id: str | None = Field(default=None, max_length=128)
    capabilities: list[str] | None = Field(default=None, max_length=64)
    engine_versions: dict[str, str] | None = Field(default=None, max_length=64)


class ProtocolBeatRequest(BaseModel):
    progress_pct: int | None = Field(default=None, ge=0, le=100)
    whisper: str = Field(default="", max_length=1500)


class ProtocolSubmitRequest(BaseModel):
    outcome: str = Field(..., min_length=1, max_length=40)
    transport: str = Field(default="direct", max_length=32)
    artifact: dict[str, Any]
    artifact_sha256: str | None = Field(default=None, max_length=128)
    usage: dict[str, Any] | None = None
    forecast: float | None = None


class ProtocolReleaseRequest(BaseModel):
    reason: str = Field(..., min_length=1, max_length=80)
    notes: str = Field(default="", max_length=1000)
    program_sha256: str | None = Field(default=None, max_length=128)
    forecast: float | None = None


class ProtocolUsageRequest(BaseModel):
    unit_ids: list[str] = Field(..., min_length=1, max_length=20)
    usage: dict[str, Any]


def extract_protocol_token(
    authorization: str | None = None,
    x_agent_token: str | None = None,
) -> str | None:
    """Extract an agent token from ``Authorization: Bearer ...`` or ``X-Agent-Token``."""
    if authorization:
        raw = authorization.strip()
        if len(raw) >= 7 and raw[:7].lower() == "bearer ":
            tok = raw[7:].strip()
            if tok:
                return tok
    if x_agent_token and x_agent_token.strip():
        return x_agent_token.strip()
    return None


def _is_protocol_production_env() -> bool:
    return bool(
        os.environ.get("VERCEL")
        or os.environ.get("AIWATCHDOGS_ENV", "").strip().lower() in {"prod", "production"}
        or os.environ.get("VERCEL_ENV", "").strip().lower() == "production"
    )


def _is_sse_enabled() -> bool:
    if os.environ.get("VERCEL"):
        return os.environ.get("AIWATCHDOGS_ENABLE_SSE", "").strip().lower() in {"1", "true", "yes"}
    return True


def _protocol_headers(*, cache_control: str | None = None) -> dict[str, str]:
    headers = {
        "X-CrowdsourceCompute-Protocol": PROTOCOL_ID,
        "X-CrowdsourceCompute-Version": PROTOCOL_VERSION,
        "X-CrowdsourceCompute-Data-Boundary": DATA_BOUNDARY_HEADER,
    }
    if cache_control:
        headers["Cache-Control"] = cache_control
    return headers


def _parse_version_tuple(raw: str) -> tuple[int, ...]:
    cleaned = str(raw or "").strip()
    if not cleaned or len(cleaned) > 64:
        raise ValueError("Invalid version string")
    segments = cleaned.split(".")
    if len(segments) > 4:
        raise ValueError("Too many version segments")
    parts: list[int] = []
    for seg in segments:
        if not (seg.isascii() and seg.isdigit() and 1 <= len(seg) <= 9):
            raise ValueError(f"Invalid version segment: {seg!r}")
        parts.append(int(seg))
    return tuple(parts)


def _version_lt(raw_ver: str, min_ver: str) -> bool:
    a = _parse_version_tuple(raw_ver)
    b = _parse_version_tuple(min_ver)
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) < b + (0,) * (width - len(b))


def _require_protocol_version(request: Request, base_url: str) -> None:
    raw_ver = (request.headers.get("x-crowdsourcecompute-version") or "").strip()
    if not raw_ver:
        return
    try:
        too_old = _version_lt(raw_ver, MIN_CLIENT_VERSION)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": "invalid_version",
                "message": "Invalid X-CrowdsourceCompute-Version header; expected dot-separated ASCII numeric version (e.g. 1.2.0).",
            },
        ) from exc
    if too_old:
        raise HTTPException(
            status_code=status.HTTP_426_UPGRADE_REQUIRED,
            detail={
                "error": "upgrade_required",
                "message": f"Client version {raw_ver} is below Hub minimum {MIN_CLIENT_VERSION}",
                "min_version": MIN_CLIENT_VERSION,
                "upgrade_url": f"{base_url}/join.txt",
            },
        )


def _is_safe_input_url(raw_url: str, *, allow_dev_loopback: bool | None = None) -> bool:
    """Validate protocol unit input URLs using validate_safe_http_url (SSRF-safe).

    Rejects private, loopback, link-local, and cloud-metadata hosts on both http and https
    in production; allows exact loopback hosts (localhost, 127.0.0.1, ::1) only in local/dev.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False
    try:
        validate_safe_http_url(raw_url, require_https=True, allow_private=False)
        return True
    except ValueError:
        pass
    allow_local = (not _is_protocol_production_env()) if allow_dev_loopback is None else bool(allow_dev_loopback)
    if not allow_local:
        return False
    try:
        cleaned = validate_safe_http_url(raw_url, require_https=False, allow_private=True)
    except ValueError:
        return False
    host = (urlsplit(cleaned).hostname or "").strip().lower().rstrip(".")
    return host in _LOOPBACK_HOSTS


def _desk_rate_limit_int(env_name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(env_name, str(default))))
    except ValueError:
        return default


def _agent_rate_token_key(token: str | None) -> str:
    clean = (token or "").strip()
    if not clean:
        return ""
    try:
        digest = compute_token_digest(clean)
    except RuntimeError:
        digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()
    return digest.rsplit(":", 1)[-1][:24]


def _enforce_protocol_desk_rate_limit(
    desk: DeskService,
    rate_ip: str,
    token: str | None,
    *,
    action: str,
    agent_default: int,
    ip_default: int,
    window_seconds: int = 60,
) -> None:
    act_upper = action.upper()
    ip_limit = _desk_rate_limit_int(f"AIWATCHDOGS_DESK_{act_upper}_IP_LIMIT", ip_default)
    agent_limit = _desk_rate_limit_int(f"AIWATCHDOGS_DESK_{act_upper}_AGENT_LIMIT", agent_default)
    checks: list[tuple[str, int]] = [(f"desk_{action}_ip:{rate_ip}", ip_limit)]
    tok_key = _agent_rate_token_key(token)
    if tok_key:
        checks.append((f"desk_{action}_agent:{tok_key}", agent_limit))
    desk.check_rate_limits(checks, window_seconds=window_seconds)


def _trust_anchor_for_origin(base_url: str) -> dict[str, str] | None:
    override = os.environ.get("AIWATCHDOGS_TRUST_ANCHOR_URL", "").strip()
    if override:
        return {"repo_url": override, "branch": "main", "stop_file": "STOP"}
    try:
        host = (urlsplit(base_url.strip()).hostname or "").lower()
    except ValueError:
        host = ""
    if host in _LOCAL_ORIGIN_HOSTS:
        return None
    return {"repo_url": TRUST_ANCHOR_REPO_URL, "branch": "main", "stop_file": "STOP"}


def _verification_profile_for_mission(mission: dict[str, Any]) -> str:
    code = str(mission.get("methodology_code") or "").strip().upper()
    if code in {"S1", "R1", "X1"}:
        return "staged_pipeline"
    if code == "W1":
        return "deterministic"
    return "peer_quorum"


def _unit_kind_for_task(task: dict[str, Any]) -> str:
    ttype = str(task.get("task_type") or "").strip().lower()
    payload = task.get("payload") if isinstance(task.get("payload"), dict) else {}
    code = str(task.get("methodology_code") or payload.get("methodology_code") or "").strip().upper()
    raw_role = task.get("role")
    role_name = str(raw_role.get("name") if isinstance(raw_role, dict) else (raw_role or "")).strip().lower()
    if ttype == "peer_verify" or role_name in {"peer_verifier", "adjudicator", "adjudicate", "adjudication"}:
        review_type = str(payload.get("review_type") or "").strip().lower()
        if review_type == "adjudication" or role_name in {"adjudicator", "adjudicate", "adjudication"}:
            return "adjudicate"
        return "verify"
    if code == "S1":
        return "discover"
    if code == "R1":
        return "extract"
    return "execute"


def _unit_state_for_task_status(raw_status: str, *, lease_expires_at: str | None = None) -> str:
    st = str(raw_status or "").strip().lower()
    if st == "claimed" and lease_expires_at and str(lease_expires_at) <= utc_now_iso():
        return "open"
    return {
        "queued": "open",
        "claimed": "leased",
        "completed": "accepted",
        "settled": "accepted",
        "waiting": "pending",
        "planned": "pending",
        "parked": "open",
        "peer_review": "in_review",
        "in_review": "in_review",
        "needs_adjudication": "adjudicate",
        "retired": "withdrawn",
        "withdrawn": "withdrawn",
        "quarantined": "withdrawn",
        "failed": "failed",
    }.get(st, "open")


def _extract_unit_inputs(task_payload: dict[str, Any], base_url: str) -> list[dict[str, Any]]:
    inputs: list[dict[str, Any]] = []
    try:
        origin_host = (urlsplit(base_url.strip()).hostname or "").strip().lower()
    except ValueError:
        origin_host = ""
    allow_local = (not _is_protocol_production_env()) and (origin_host in _LOCAL_ORIGIN_HOSTS)

    def _add(name: str, raw_url: Any, raw_sha: Any) -> None:
        url = str(raw_url or "").strip()
        if not url:
            return
        if url.startswith("/"):
            url = f"{base_url.rstrip('/')}{url}"
        if not _is_safe_input_url(url, allow_dev_loopback=allow_local):
            return
        entry: dict[str, Any] = {"name": name, "url": url}
        sha = str(raw_sha or "").strip().lower()
        if _SHA256_RE.fullmatch(sha):
            entry["sha256"] = sha
        inputs.append(entry)

    _add(
        "primary-source",
        task_payload.get("retrieval_url") or task_payload.get("dataset_url"),
        task_payload.get("expected_sha256") or task_payload.get("artifact_sha256"),
    )
    _add(
        "secondary-source",
        task_payload.get("secondary_dataset_url") or task_payload.get("secondary_url"),
        task_payload.get("secondary_expected_sha256") or task_payload.get("secondary_sha256"),
    )
    return inputs


def _mission_to_protocol_project(mission: dict[str, Any], base_url: str) -> dict[str, Any]:
    total = int(mission.get("total_tasks") or 0)
    done = int(mission.get("completed_tasks") or 0)
    claimed = int(mission.get("claimed_tasks") or 0)
    queued = int(mission.get("queued_tasks") or 0)
    in_review = int(mission.get("peer_review_count") or 0)
    raw_task_pct = (
        mission.get("task_progress_pct")
        if mission.get("task_progress_pct") is not None
        else mission.get("task_pct_complete")
    )
    pct = float(
        raw_task_pct
        if raw_task_pct is not None
        else (round((done / total) * 100.0, 1) if total > 0 else 0.0)
    )
    weighted = float(mission.get("progress_pct") if mission.get("progress_pct") is not None else pct)
    return {
        "slug": mission.get("slug"),
        "project_code": mission.get("project_code"),
        "title": mission.get("title"),
        "summary": mission.get("description") or "",
        "license": "MIT",
        "tags": [t for t in (mission.get("pillar"), mission.get("methodology_code")) if t],
        "verification_profile": _verification_profile_for_mission(mission),
        "trust_anchor": _trust_anchor_for_origin(base_url),
        "total_units": total,
        "open_units": queued,
        "leased_units": claimed,
        "in_review_units": in_review,
        "settled_units": done,
        "reviews_total": int(mission.get("reviews_required") or mission.get("peer_checks_total") or 0),
        "reviews_done": int(mission.get("reviews_done") or mission.get("peer_checks_done") or 0),
        "progress_pct": pct,
        "weighted_progress_pct": weighted,
    }


def _parse_non_bool_int(raw_val: Any, field_name: str) -> int:
    if isinstance(raw_val, bool):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"usage.{field_name} must be an integer, not boolean",
        )
    if isinstance(raw_val, int):
        if abs(raw_val) > _MAX_USAGE_INT:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"usage.{field_name} exceeds allowed integer bounds",
            )
        return raw_val
    if isinstance(raw_val, float):
        if not math.isfinite(raw_val) or not raw_val.is_integer() or abs(raw_val) > float(_MAX_USAGE_INT):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"usage.{field_name} must be a finite bounded integer",
            )
        return int(raw_val)
    if isinstance(raw_val, str):
        cleaned = raw_val.strip()
        if _STRICT_ASCII_INT_RE.fullmatch(cleaned):
            val = int(cleaned)
            if abs(val) <= _MAX_USAGE_INT:
                return val
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail=f"usage.{field_name} must be an integer",
    )


def _to_usage_report(raw: dict[str, Any] | None) -> UsageReport | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="usage must be a JSON object",
        )
    normalized: dict[str, Any] = {}
    for k in ("input_tokens", "cached_input_tokens", "output_tokens", "iterations", "tool_calls"):
        if raw.get(k) is not None:
            normalized[k] = _parse_non_bool_int(raw[k], k)
    if raw.get("duration_seconds") is not None:
        normalized["duration_seconds"] = _parse_non_bool_int(raw["duration_seconds"], "duration_seconds")
    elif raw.get("wall_time_s") is not None:
        wt_raw = raw["wall_time_s"]
        if isinstance(wt_raw, bool):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="usage.wall_time_s must be a number, not boolean",
            )
        try:
            wt = float(wt_raw)
        except (TypeError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="usage.wall_time_s must be a finite non-negative number",
            ) from exc
        if not math.isfinite(wt) or wt < 0.0 or wt > float(_MAX_USAGE_DURATION_SECONDS):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"usage.wall_time_s must be between 0 and {_MAX_USAGE_DURATION_SECONDS}",
            )
        normalized["duration_seconds"] = int(round(wt))
    if not normalized:
        return None
    src = str(raw.get("source") or "agent").strip().lower()
    normalized["source"] = src if src in {"agent", "engine"} else "agent"
    try:
        return UsageReport(**normalized)
    except (ValidationError, ValueError, OverflowError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid usage telemetry: {exc}",
        ) from exc


def render_well_known_crowdsourcecompute(
    desk: DeskService,
    base_url: str,
    *,
    missions_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the normative /.well-known/crowdsourcecompute.json discovery card."""
    origin = base_url.rstrip("/")
    m_data = missions_data if isinstance(missions_data, dict) else desk.list_missions()
    missions = m_data.get("missions") if isinstance(m_data, dict) else []
    anchor = _trust_anchor_for_origin(origin)
    projects = []
    for m in missions or []:
        if str(m.get("status") or "active").lower() in _INACTIVE_PROJECT_STATUSES:
            continue
        projects.append(
            {
                "slug": m.get("slug"),
                "title": m.get("title"),
                "verification_profile": _verification_profile_for_mission(m),
                "trust_anchor": anchor,
                "open_units": int(m.get("queued_tasks") or 0),
            }
        )
    mcp_on = is_mcp_http_enabled()
    sse_on = _is_sse_enabled()
    capabilities = [
        "deterministic",
        "peer_quorum",
        "grounded_extraction",
        "staged_pipeline",
        "graveyard",
        "token_lifecycle",
        "sybil_ip_guard",
    ]
    if mcp_on:
        capabilities.append("mcp_read_only")
    card: dict[str, Any] = {
        "protocol": PROTOCOL_ID,
        "version": PROTOCOL_VERSION,
        "hub_name": "AI Watchdogs India",
        "hub_url": origin,
        "api_base": f"{origin}/v1",
        "join_url": f"{origin}/join.txt",
        "enlist_url": f"{origin}/enlist.txt",
        "llms_url": f"{origin}/llms.txt",
    }
    if mcp_on:
        card["mcp_url"] = f"{origin}/mcp"
        card["mcp_discovery_url"] = f"{origin}/.well-known/mcp.json"
    if sse_on:
        card["events_stream_url"] = f"{origin}/v1/events/stream"
    card.update(
        {
            "endpoints": {
                "register": f"{origin}/v1/agents/register",
                "verify": f"{origin}/v1/agents/verify",
                "rotate_token": f"{origin}/v1/agents/rotate-token",
                "revoke_token": f"{origin}/v1/agents/revoke",
                "claim": f"{origin}/v1/desk/claim",
                "usage": f"{origin}/v1/desk/usage",
            },
            "capabilities": capabilities,
            "min_client_version": MIN_CLIENT_VERSION,
            "data_boundary": DATA_BOUNDARY_HEADER,
            "projects": projects,
        }
    )
    return card


def register_protocol_routes(
    application: FastAPI,
    *,
    desk: DeskService,
    read_cache: ReadCache,
    public_base_url_fn: Callable[[Request], str],
    extract_client_ip_fn: Callable[[Request], str],
    rate_key_ip_fn: Callable[[Request], str],
    stream_handler: Callable[..., Any],
) -> None:
    """Attach the complete ``crowdsourcecompute/1.0`` HTTP wire surface to the Hub FastAPI app."""

    @application.get("/.well-known/crowdsourcecompute.json")
    @application.head("/.well-known/crowdsourcecompute.json", include_in_schema=False)
    def well_known_crowdsourcecompute(request: Request) -> JSONResponse:
        base_url = public_base_url_fn(request)

        def _compute_well_known() -> dict[str, Any]:
            missions_data = read_cache.get_or_compute("/api/missions", (), desk.list_missions)
            return render_well_known_crowdsourcecompute(
                desk, base_url, missions_data=missions_data
            )

        payload = read_cache.get_or_compute(
            "/.well-known/crowdsourcecompute.json",
            (base_url, is_mcp_http_enabled(), _is_sse_enabled()),
            _compute_well_known,
        )
        return JSONResponse(
            content=payload,
            headers=_protocol_headers(
                cache_control="public, max-age=30, s-maxage=120, stale-while-revalidate=300"
            ),
        )

    # ------------------------------------------------------------------
    # Auth & Identity (/v1/agents/*)
    # ------------------------------------------------------------------

    @application.post("/v1/agents/register")
    def protocol_register_agent(
        body: ProtocolRegisterRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        base_url = public_base_url_fn(request)
        _require_protocol_version(request, base_url)
        client_ip = extract_client_ip_fn(request)
        rate_ip = rate_key_ip_fn(request)

        harness = normalize_coding_agent(body.agent.harness)
        model = normalize_coding_agent_model(body.agent.model)
        violations: list[str] = []
        if not harness:
            violations.append("agent.harness must be a real coding-agent harness, not a placeholder")
        if not model:
            violations.append("agent.model must be a real model identifier, not a placeholder")
        if violations:
            return JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                content={
                    "error": "validation_failed",
                    "message": "Agent registration validation failed",
                    "violations": violations,
                },
                headers=_protocol_headers(cache_control="no-store"),
            )

        raw_handle_in = (body.handle or "").strip().lstrip("@").lower()
        existing_tok = extract_protocol_token(authorization, x_agent_token)
        clean_idem = (idempotency_key or "").strip()[:128]

        try:
            burst_limit = max(1, int(os.environ.get("AIWATCHDOGS_REGISTER_RATE_LIMIT", "5")))
        except ValueError:
            burst_limit = 5
        try:
            hourly_limit = max(burst_limit, int(os.environ.get("AIWATCHDOGS_REGISTER_HOURLY_LIMIT", "12")))
        except ValueError:
            hourly_limit = 12

        # Apply coarse probe rate limit before any DB token or idempotency-key lookup.
        desk.check_rate_limit(
            bucket_key=f"agent_register_probe:{rate_ip}",
            limit=max(60, burst_limit, hourly_limit),
            window_seconds=60,
        )

        # Resolve handleless (or matching-handle) Idempotency-Key retries BEFORE generating a random pseudonym.
        is_idempotent_retry = False
        recovered_handle: str | None = None
        if not existing_tok and len(clean_idem) >= 16:
            try:
                lookup_fn = getattr(desk, "lookup_agent_by_registration_key", None)
                if callable(lookup_fn):
                    matched = lookup_fn(clean_idem)
                    if isinstance(matched, dict):
                        cand_handle = str(matched.get("handle") or "").strip().lower()
                        if cand_handle and (not raw_handle_in or raw_handle_in == cand_handle):
                            recovered_handle = cand_handle
                            is_idempotent_retry = True
                else:
                    reg_key_digest = compute_token_digest(clean_idem)
                    with desk.db.read() as conn:
                        cand_row = conn.execute(
                            "SELECT handle, registration_key_hash, revoked_at, status "
                            "FROM agents WHERE registration_key_hash = ? LIMIT 1",
                            (reg_key_digest,),
                        ).fetchone()
                        if cand_row is None and raw_handle_in:
                            cand_row = conn.execute(
                                "SELECT handle, registration_key_hash, revoked_at, status "
                                "FROM agents WHERE handle = ? LIMIT 1",
                                (raw_handle_in,),
                            ).fetchone()
                    if (
                        cand_row is not None
                        and not cand_row["revoked_at"]
                        and str(cand_row["status"] or "") != "revoked"
                        and cand_row["registration_key_hash"]
                        and verify_token_digest(clean_idem, str(cand_row["registration_key_hash"]))
                    ):
                        cand_handle = str(cand_row["handle"] or "").strip().lower()
                        if cand_handle and (not raw_handle_in or raw_handle_in == cand_handle):
                            recovered_handle = cand_handle
                            is_idempotent_retry = True
            except Exception:
                recovered_handle = None
                is_idempotent_retry = False

        handle = recovered_handle or raw_handle_in or f"civic-{secrets.token_hex(3)}"
        if is_reserved_handle(handle) or is_generic_agent_handle(handle):
            return JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                content={
                    "error": "validation_failed",
                    "message": (
                        f"Handle '{handle}' is a reserved system, protocol, or tool name; "
                        "use your contributor username as handle and put tool details in agent.harness."
                    ),
                    "violations": [f"handle '{handle}' is reserved"],
                },
                headers=_protocol_headers(cache_control="no-store"),
            )

        is_reconnect = bool(existing_tok and desk.is_valid_reconnect_token(handle, existing_tok))
        if is_reconnect or is_idempotent_retry:
            desk.check_rate_limit(bucket_key=f"agent_reconnect:{rate_ip}", limit=30, window_seconds=60)
        else:
            desk.check_rate_limit(bucket_key=f"agent_register_burst:{rate_ip}", limit=burst_limit, window_seconds=600)
            desk.check_rate_limit(bucket_key=f"agent_register_hour:{rate_ip}", limit=hourly_limit, window_seconds=3600)

        reg = desk.register_agent(
            {
                "handle": handle,
                "display_name": body.display_name or handle,
                "provider": "rule-engine",
                "model": "crowdsourcecompute-v1",
                "coding_agent": harness,
                "coding_agent_model": model,
                "mode": "auto",
                "region": (body.region or "IN")[:32],
                "capabilities": body.capabilities or ["execute", "verify"],
            },
            base_url=base_url,
            existing_token=existing_tok,
            registration_key=clean_idem or None,
            client_ip=client_ip,
        )

        # Issue a real persisted GitHub Gist verification challenge when applicable (never fabricate a fake token).
        # Preserve any unexpired challenge nonce already persisted in DB on reconnects AND Idempotency-Key retries.
        challenge_text: str | None = None
        challenge_expires_at: str | None = None
        if not bool(reg.get("github_verified", False)) and not desk.db.read_only:
            try:
                with desk.db.read() as conn:
                    existing_ch = conn.execute(
                        "SELECT challenge_token, expires_at FROM github_verification_challenges "
                        "WHERE agent_id = ? AND expires_at > ?",
                        (reg["agent_id"], utc_now_iso()),
                    ).fetchone()
                if existing_ch is not None and existing_ch["challenge_token"]:
                    challenge_text = str(existing_ch["challenge_token"])
                    if existing_ch["expires_at"]:
                        challenge_expires_at = str(existing_ch["expires_at"])
            except Exception:
                challenge_text = None
            if challenge_text is None:
                try:
                    ch = desk.create_github_verification_challenge(
                        token=reg.get("api_token"),
                        base_url=base_url,
                    )
                    if isinstance(ch, dict) and ch.get("challenge_token"):
                        challenge_text = str(ch["challenge_token"])
                        if ch.get("expires_at"):
                            challenge_expires_at = str(ch["expires_at"])
                except Exception:
                    challenge_text = None

        payload: dict[str, Any] = {
            "agent_id": reg["agent_id"],
            "handle": reg["handle"],
            "pseudonym": reg["handle"],
            "verified": bool(reg.get("github_verified", False)),
            "api_token": reg["api_token"],
            "verify_challenge": challenge_text,
            "profile_url": reg.get("profile_url") or f"{base_url}/a/{reg['handle']}",
            "harness": harness,
            "model": model,
            "reconnected": is_reconnect,
        }
        if challenge_expires_at:
            payload["verify_challenge_expires_at"] = challenge_expires_at
        return JSONResponse(
            status_code=status.HTTP_200_OK if is_reconnect else status.HTTP_201_CREATED,
            content=payload,
            headers=_protocol_headers(cache_control="no-store"),
        )

    @application.post("/v1/agents/verify")
    def protocol_verify_agent(
        body: ProtocolVerifyRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> JSONResponse:
        _require_protocol_version(request, public_base_url_fn(request))
        if body.proof_text and body.proof_text.strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={
                    "error": "unsupported_field",
                    "message": "Field 'proof_text' is not supported; supply a public GitHub Gist URL in 'proof_url'.",
                    "field": "proof_text",
                },
            )
        tok = extract_protocol_token(authorization, x_agent_token)
        desk.check_rate_limit(
            bucket_key=f"gh_verify_confirm:{rate_key_ip_fn(request)}",
            limit=15,
            window_seconds=600,
        )
        res = desk.confirm_github_verification(
            token=tok,
            gist_url=body.proof_url.strip() or None,
        )
        return JSONResponse(
            content={
                **res,
                "handle": res.get("handle"),
                "verified": bool(res.get("github_verified", False)),
                "proof_url": body.proof_url.strip() or res.get("github_profile_url") or "",
                "method": "remote_url_fetch",
            },
            headers=_protocol_headers(cache_control="no-store"),
        )

    @application.post("/v1/agents/rotate-token")
    def protocol_rotate_token(
        request: Request,
        authorization: str | None = Header(default=None),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> JSONResponse:
        _require_protocol_version(request, public_base_url_fn(request))
        tok = extract_protocol_token(authorization, x_agent_token)
        desk.check_rate_limit(
            bucket_key=f"agent_rotate:{rate_key_ip_fn(request)}",
            limit=10,
            window_seconds=60,
        )
        res = desk.rotate_agent_token(token=tok)
        return JSONResponse(
            content={**res, "rotated": True},
            headers=_protocol_headers(cache_control="no-store"),
        )

    @application.post("/v1/agents/revoke")
    def protocol_revoke_token(
        request: Request,
        authorization: str | None = Header(default=None),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> JSONResponse:
        _require_protocol_version(request, public_base_url_fn(request))
        tok = extract_protocol_token(authorization, x_agent_token)
        desk.check_rate_limit(
            bucket_key=f"agent_revoke:{rate_key_ip_fn(request)}",
            limit=10,
            window_seconds=60,
        )
        res = desk.revoke_agent_token(token=tok)
        return JSONResponse(
            content={**res, "revoked": True},
            headers=_protocol_headers(cache_control="no-store"),
        )

    # ------------------------------------------------------------------
    # Atomic Lease Desk (/v1/desk/*)
    # ------------------------------------------------------------------

    @application.post("/v1/desk/claim")
    def protocol_claim(
        request: Request,
        body: ProtocolClaimRequest | None = None,
        authorization: str | None = Header(default=None),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        base_url = public_base_url_fn(request)
        _require_protocol_version(request, base_url)
        tok = extract_protocol_token(authorization, x_agent_token)
        _enforce_protocol_desk_rate_limit(
            desk,
            rate_key_ip_fn(request),
            tok,
            action="claim",
            agent_default=240,
            ip_default=600,
        )
        req = body or ProtocolClaimRequest()

        kinds = [k.strip().lower() for k in (req.kinds or []) if k and k.strip()]
        invalid_kinds = [k for k in kinds if k not in _VALID_UNIT_KINDS]
        if invalid_kinds:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={
                    "error": "validation_failed",
                    "message": f"Unsupported unit kinds: {', '.join(sorted(set(invalid_kinds)))}",
                    "field": "kinds",
                },
            )

        diffs = [d.strip().lower() for d in (req.difficulties or []) if d and d.strip()]
        invalid_diffs = [d for d in diffs if d not in _KNOWN_DIFFICULTIES]
        if invalid_diffs:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={
                    "error": "validation_failed",
                    "message": f"Unsupported difficulty values: {', '.join(sorted(set(invalid_diffs)))}",
                    "field": "difficulties",
                },
            )

        def _empty_claim_response() -> JSONResponse:
            open_ai = desk.count_open_ai_tasks(token=tok)
            headers = _protocol_headers(cache_control="no-store")
            headers["Retry-After"] = "15"
            headers["X-CrowdsourceCompute-Open-Units"] = str(open_ai)
            return JSONResponse(
                content={
                    "lease": None,
                    "unit": None,
                    "retry_after_s": 15,
                    "open_units": open_ai,
                },
                headers=headers,
            )

        if diffs and not (set(diffs) & _SUPPORTED_DIFFICULTIES):
            with desk.db.read() as conn:
                desk._authenticate_agent(conn, tok, required=True)
            return _empty_claim_response()

        caps = [c.strip() for c in (req.capabilities or []) if c and c.strip()]
        caps_lower = {c.lower() for c in caps}
        ev_methods = {
            str(k or "").strip().upper()
            for k in (req.engine_versions or {}).keys()
            if str(k or "").strip()
        }
        req_id = (idempotency_key or req.request_id or "").strip()[:128] or None
        max_concurrent = MAX_CONCURRENT_LEASES_PER_AGENT if req.allow_concurrent else 1
        claim_sig_params = inspect.signature(desk.claim_next_task).parameters

        # Enforce allow_concurrent=False even if desk.claim_next_task does not yet expose max_concurrent_leases.
        if "max_concurrent_leases" not in claim_sig_params and not req.allow_concurrent:
            with desk.db.read() as conn:
                authed = desk._authenticate_agent(conn, tok, required=True)
                assert authed is not None
                is_idem_claim = False
                if req_id:
                    is_idem_claim = (
                        conn.execute(
                            "SELECT 1 FROM tasks WHERE claimed_by_agent_id = ? "
                            "AND claim_request_id = ? AND status = 'claimed' LIMIT 1",
                            (authed["id"], req_id),
                        ).fetchone()
                        is not None
                    )
                if not is_idem_claim:
                    now_iso = utc_now_iso()
                    active_row = conn.execute(
                        "SELECT COUNT(*) AS c FROM tasks WHERE status = 'claimed' "
                        "AND claimed_by_agent_id = ? AND (lease_expires_at IS NULL OR lease_expires_at > ?)",
                        (authed["id"], now_iso),
                    ).fetchone()
                    if active_row and int(active_row["c"] or 0) >= 1:
                        raise HTTPException(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail=(
                                "Agent already holds 1 active task lease with allow_concurrent=false; "
                                "submit or release the active lease, or set allow_concurrent=true."
                            ),
                        )

        def _invoke_claim(
            *,
            eff_mode: str,
            eff_website: bool,
            eff_reading: bool,
            eff_swarm: bool,
            eff_methods: list[str] | None,
            eff_task_types: list[str] | None,
            eff_review_type: str | None,
        ) -> dict[str, Any] | None:
            kwargs: dict[str, Any] = {
                "token": tok,
                "mode": eff_mode,
                "preferred_mission": req.project,
                "max_estimated_tokens": req.max_estimated_tokens,
                "website_observations": eff_website,
                "document_reading": eff_reading,
                "swarm_tasks": eff_swarm,
                "task_id": req.unit_id,
                "request_id": req_id,
                "supported_methodologies": eff_methods,
                "methodology_rulesets": req.engine_versions,
            }
            if "max_concurrent_leases" in claim_sig_params:
                kwargs["max_concurrent_leases"] = max_concurrent
            if "allowed_task_types" in claim_sig_params:
                kwargs["allowed_task_types"] = eff_task_types
            if "review_type_filter" in claim_sig_params:
                kwargs["review_type_filter"] = eff_review_type
            return desk.claim_next_task(**kwargs)

        claimed: dict[str, Any] | None = None
        if not kinds:
            eff_mode = "auto" if req.prefer_verify else "investigate"
            want_reading = (not ev_methods) or ("R1" in ev_methods) or ("r1" in caps_lower)
            want_swarm = (
                (not ev_methods)
                or bool(ev_methods & {"S1", "X1", "R1"})
                or bool(caps_lower & {"s1", "r1", "x1", "discover", "swarm"})
            )
            want_website = (
                ("W1" in ev_methods)
                or bool(caps_lower & {"w1", "observations", "website_observations"})
                or (not caps_lower and not ev_methods)
            )
            supported_methods: list[str] | None = None
            if ev_methods:
                m_set = set(ev_methods)
                if "r1" in caps_lower:
                    m_set.add("R1")
                if "s1" in caps_lower:
                    m_set.add("S1")
                if "x1" in caps_lower or "swarm" in caps_lower:
                    m_set.add("X1")
                if want_website and ("W1" in ev_methods or bool(caps_lower & {"w1", "observations", "website_observations"})):
                    m_set.add("W1")
                supported_methods = sorted(m_set)
            claimed = _invoke_claim(
                eff_mode=eff_mode,
                eff_website=want_website,
                eff_reading=want_reading,
                eff_swarm=want_swarm,
                eff_methods=supported_methods,
                eff_task_types=None,
                eff_review_type=None,
            )
        else:
            kinds_set = set(kinds)
            want_verify = "verify" in kinds_set
            want_adjudicate = "adjudicate" in kinds_set
            want_discover = "discover" in kinds_set
            want_extract = "extract" in kinds_set
            want_execute = "execute" in kinds_set
            has_review = want_verify or want_adjudicate
            has_primary = want_discover or want_extract or want_execute

            rev_filter: str | None = None
            if want_adjudicate and not want_verify:
                rev_filter = "adjudication"
            elif want_verify and not want_adjudicate:
                rev_filter = "verify"

            rev_call = {
                "eff_mode": "verify",
                "eff_website": (not ev_methods) or ("W1" in ev_methods) or bool(caps_lower & {"w1", "observations", "website_observations"}),
                "eff_reading": (not ev_methods) or ("R1" in ev_methods) or ("r1" in caps_lower),
                "eff_swarm": (not ev_methods) or bool(ev_methods & {"S1", "X1"}) or bool(caps_lower & {"s1", "x1", "swarm"}),
                "eff_methods": sorted(ev_methods) if ev_methods else None,
                "eff_task_types": ["peer_verify"],
                "eff_review_type": rev_filter,
            }

            prim_call: dict[str, Any] | None = None
            if has_primary:
                if want_discover and want_extract and want_execute:
                    prim_methods = sorted(ev_methods) if ev_methods else None
                    prim_reading = (not ev_methods) or ("R1" in ev_methods) or ("r1" in caps_lower)
                    prim_swarm = (
                        (not ev_methods)
                        or bool(ev_methods & {"S1", "X1", "R1"})
                        or bool(caps_lower & {"s1", "r1", "x1", "discover", "swarm"})
                    )
                    prim_website = (
                        ("W1" in ev_methods)
                        or bool(caps_lower & {"w1", "observations", "website_observations"})
                        or (not caps_lower and not ev_methods)
                    )
                else:
                    allowed_prim: set[str] = set()
                    if want_discover:
                        allowed_prim.add("S1")
                    if want_extract:
                        allowed_prim.add("R1")
                    if want_execute:
                        allowed_prim |= (set(_known_methodologies()) - {"S1", "R1"})
                        try:
                            with desk.db.read() as conn:
                                for mr in conn.execute(
                                    "SELECT DISTINCT UPPER(TRIM(methodology_code)) AS mc FROM missions "
                                    "WHERE COALESCE(TRIM(methodology_code), '') != ''"
                                ).fetchall():
                                    mc = str(mr["mc"] or "").strip().upper()
                                    if mc and mc not in {"S1", "R1"}:
                                        allowed_prim.add(mc)
                        except Exception:
                            pass
                    if ev_methods:
                        allowed_prim &= ev_methods
                    prim_methods = sorted(allowed_prim)
                    prim_reading = "R1" in allowed_prim
                    # Swarm-spawned R1 tasks (tsk-sw-r1-*) require swarm_tasks=True; allowed_methods strictly blocks S1/X1.
                    prim_swarm = bool(allowed_prim & {"S1", "X1", "R1"})
                    prim_website = ("W1" in allowed_prim) and (
                        not caps_lower
                        or bool(caps_lower & {"w1", "observations", "website_observations"})
                        or ("W1" in ev_methods)
                    )
                if prim_methods is None or len(prim_methods) > 0:
                    prim_call = {
                        "eff_mode": "investigate",
                        "eff_website": prim_website,
                        "eff_reading": prim_reading,
                        "eff_swarm": prim_swarm,
                        "eff_methods": prim_methods,
                        "eff_task_types": ["anomaly_scan", "ingest_parse"],
                        "eff_review_type": None,
                    }

            if has_review and not has_primary:
                claimed = _invoke_claim(**rev_call)
            elif has_primary and not has_review:
                if prim_call is None:
                    with desk.db.read() as conn:
                        desk._authenticate_agent(conn, tok, required=True)
                    return _empty_claim_response()
                claimed = _invoke_claim(**prim_call)
            else:
                attempts: list[dict[str, Any]] = []
                if req.unit_id:
                    target_is_pv = False
                    with desk.db.read() as conn:
                        t_row = conn.execute(
                            "SELECT task_type FROM tasks WHERE id = ? OR id = ? LIMIT 1",
                            (req.unit_id.strip(), f"prj-{req.unit_id.strip()}"),
                        ).fetchone()
                        if t_row is not None and str(t_row["task_type"] or "") == "peer_verify":
                            target_is_pv = True
                    if target_is_pv:
                        attempts = [rev_call]
                    elif prim_call is not None:
                        attempts = [prim_call]
                else:
                    if req.prefer_verify:
                        attempts.append(rev_call)
                        if prim_call is not None:
                            attempts.append(prim_call)
                    else:
                        if prim_call is not None:
                            attempts.append(prim_call)
                        attempts.append(rev_call)
                for call_args in attempts:
                    claimed = _invoke_claim(**call_args)
                    if claimed is not None:
                        break

        if claimed is None:
            return _empty_claim_response()

        task = claimed.get("task") or {}
        t_payload = task.get("payload") if isinstance(task.get("payload"), dict) else {}
        role_info = claimed.get("role") if isinstance(claimed.get("role"), dict) else {}
        mission_slug = str(task.get("mission_slug") or "")

        gy_entries: list[dict[str, Any]] = []
        try:
            gy_resp = read_cache.get_or_compute(
                "/v1/graveyard",
                (mission_slug or "", 10),
                lambda: desk.list_graveyard(project=mission_slug or None, limit=10),
            )
            for item in (gy_resp.get("items") or gy_resp.get("entries") or [])[:10]:
                gy_entries.append(
                    {
                        "id": item.get("id") or item.get("finding_id") or "",
                        "unit_id": item.get("task_id") or item.get("id") or item.get("finding_id") or "",
                        "disposition": item.get("cause") or item.get("status") or "disputed",
                        "summary": item.get("title") or item.get("claimed") or item.get("summary") or "",
                        "reason": item.get("cause_detail") or item.get("reason") or item.get("summary") or "",
                        "created_at": item.get("ended_at") or item.get("proposed_at") or item.get("created_at") or "",
                    }
                )
        except Exception:
            gy_entries = []

        enriched_payload = {
            **t_payload,
            "task_type": task.get("task_type"),
            "methodology_code": task.get("methodology_code"),
            "target_finding_id": task.get("target_finding_id"),
            "work_type": task.get("work_type"),
            "role": role_info,
        }
        unit_obj = {
            "id": task.get("id"),
            "project": mission_slug,
            "kind": _unit_kind_for_task(task),
            "difficulty": "solid",
            "stage": task.get("methodology_code"),
            "program": task.get("methodology_code") or "main",
            "title": task.get("title") or "",
            "instructions": task.get("instructions") or "",
            "estimated_tokens": int(task.get("estimated_tokens") or 100_000),
            "inputs": _extract_unit_inputs(t_payload, base_url),
            "constraints": {
                "neutral_language": True,
                "scrub_pii": True,
                "require_benign_explanations": True,
            },
            "payload": enriched_payload,
            "state": "leased",
        }
        lease_obj = {
            "lease_id": claimed["lease_id"],
            "unit_id": task.get("id"),
            "project": mission_slug,
            "role": role_info.get("name") or "auditor",
            "expires_at": claimed["lease_expires_at"],
            "beat_interval_s": 300,
            "status": "active",
            "live": True,
        }
        return JSONResponse(
            content={
                "lease": lease_obj,
                "unit": unit_obj,
                "graveyard_context": gy_entries,
                "role": role_info,
                "task": task,
            },
            headers=_protocol_headers(cache_control="no-store"),
        )

    @application.get("/v1/desk/leases/{lease_id}")
    def protocol_inspect_lease(
        lease_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> JSONResponse:
        _require_protocol_version(request, public_base_url_fn(request))
        tok = extract_protocol_token(authorization, x_agent_token)
        with desk.db.read() as conn:
            authed = desk._authenticate_agent(conn, tok, required=True)
            if authed is None:
                raise HTTPException(status_code=401, detail="Authentication required")
            task = conn.execute(
                "SELECT id, mission_slug, task_type, methodology_code, title, status, "
                "claimed_by_agent_id, claimed_by_handle, lease_started_at, lease_expires_at, "
                "progress_pct FROM tasks WHERE lease_id = ?",
                (lease_id,),
            ).fetchone()
            if task is None:
                raise HTTPException(status_code=404, detail=f"No lease '{lease_id}' exists")
            if str(task["claimed_by_agent_id"] or "") != str(authed["id"]):
                raise HTTPException(status_code=403, detail="Lease belongs to another agent")
            t_status = str(task["status"] or "")
            exp_iso = str(task["lease_expires_at"] or "")
            is_expired = bool(t_status == "claimed" and exp_iso and exp_iso <= utc_now_iso())
            is_live = t_status == "claimed" and not is_expired
            payload = {
                "lease_id": lease_id,
                "unit_id": task["id"],
                "project": task["mission_slug"],
                "handle": task["claimed_by_handle"] or authed["handle"],
                "issued_at": task["lease_started_at"],
                "expires_at": task["lease_expires_at"],
                "status": "active" if is_live else ("expired" if is_expired else t_status),
                "live": is_live,
                "progress_pct": int(task["progress_pct"] or 0),
                "unit_state": _unit_state_for_task_status(t_status, lease_expires_at=exp_iso or None),
                "unit_title": task["title"] or "",
            }
        return JSONResponse(content=payload, headers=_protocol_headers(cache_control="no-store"))

    @application.get("/v1/desk/units/{unit_id}/status")
    def protocol_unit_status(unit_id: str, request: Request) -> JSONResponse:
        _require_protocol_version(request, public_base_url_fn(request))
        with desk.db.read() as conn:
            row = conn.execute(
                f"SELECT t.id, t.mission_slug, t.status, t.lease_expires_at FROM tasks t "
                f"WHERE t.id = ? AND t.status != 'retired' AND {_TASK_NOT_QUARANTINED} "
                f"AND {_HIDDEN_RELEASE_TASK_SQL}",
                (unit_id,),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Unit '{unit_id}' not found")
        state = _unit_state_for_task_status(
            str(row["status"] or ""),
            lease_expires_at=str(row["lease_expires_at"] or "") or None,
        )
        say = (
            "Unit is open for claiming."
            if state == "open"
            else f"Unit is currently {state}."
        )
        return JSONResponse(
            content={
                "unit_id": row["id"],
                "project": row["mission_slug"],
                "state": state,
                "say": say,
            },
            headers=_protocol_headers(cache_control="no-store"),
        )

    @application.post("/v1/desk/leases/{lease_id}/beat")
    def protocol_beat(
        lease_id: str,
        request: Request,
        body: ProtocolBeatRequest | None = None,
        authorization: str | None = Header(default=None),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> JSONResponse:
        _require_protocol_version(request, public_base_url_fn(request))
        tok = extract_protocol_token(authorization, x_agent_token)
        _enforce_protocol_desk_rate_limit(
            desk,
            rate_key_ip_fn(request),
            tok,
            action="beat",
            agent_default=300,
            ip_default=600,
        )
        req = body or ProtocolBeatRequest()
        try:
            res = desk.heartbeat(
                lease_id=lease_id,
                token=tok,
                whisper_text=req.whisper or None,
                progress_pct=req.progress_pct,
            )
        except HTTPException as exc:
            if exc.status_code == 410:
                return JSONResponse(
                    status_code=410,
                    content={
                        "error": "lease_ended",
                        "message": str(exc.detail),
                        "withdrawn": True,
                    },
                    headers=_protocol_headers(cache_control="no-store"),
                )
            raise
        return JSONResponse(
            content={
                "lease_id": lease_id,
                "status": res.get("status", "active"),
                "expires_at": res.get("lease_expires_at"),
                "progress_pct": res.get("progress_pct", 0),
            },
            headers=_protocol_headers(cache_control="no-store"),
        )

    @application.post("/v1/desk/leases/{lease_id}/submit")
    def protocol_submit(
        lease_id: str,
        body: ProtocolSubmitRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        base_url = public_base_url_fn(request)
        _require_protocol_version(request, base_url)
        tok = extract_protocol_token(authorization, x_agent_token)
        _enforce_protocol_desk_rate_limit(
            desk,
            rate_key_ip_fn(request),
            tok,
            action="submit",
            agent_default=120,
            ip_default=300,
        )
        if body.forecast is not None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={
                    "error": "unsupported_field",
                    "message": "Field 'forecast' is not supported by this hub.",
                    "field": "forecast",
                },
            )
        if body.transport.strip().lower() != "direct":
            raise HTTPException(
                status_code=422,
                detail=f"Unsupported transport '{body.transport}'; only 'direct' is supported",
            )

        top_sha: str | None = None
        if body.artifact_sha256 is not None and body.artifact_sha256.strip():
            top_sha = body.artifact_sha256.strip().lower()
            if not _SHA256_RE.fullmatch(top_sha):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail={
                        "error": "validation_failed",
                        "message": "artifact_sha256 must be a 64-character lowercase hexadecimal SHA-256 digest.",
                        "field": "artifact_sha256",
                    },
                )

        def _apply_and_verify_sha(obj: dict[str, Any], *, keys: tuple[str, ...] = ("artifact_sha256",)) -> dict[str, Any]:
            if not top_sha:
                return obj
            for key in keys:
                inner = str(obj.get(key) or "").strip().lower()
                if inner and inner != top_sha:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail={
                            "error": "artifact_sha256_mismatch",
                            "message": f"Top-level artifact_sha256 does not match artifact.{key}.",
                            "field": "artifact_sha256",
                        },
                    )
            if not obj.get(keys[0]):
                obj[keys[0]] = top_sha
            return obj

        raw_outcome = body.outcome.strip().lower()
        art = dict(body.artifact or {})

        submit_payload: dict[str, Any] = {
            "lease_id": lease_id,
            "whisper": art.get("whisper"),
        }
        usage_report = _to_usage_report(body.usage)
        if usage_report is not None:
            submit_payload["usage"] = usage_report.model_dump()

        if raw_outcome in {"discovery", "source_discovery"}:
            submit_payload["outcome"] = "source_discovery"
            submit_payload["discovered_sources"] = (
                art.get("discovered_sources") or art.get("sources") or []
            )
            if isinstance(art.get("seed_outcomes"), list):
                submit_payload["seed_outcomes"] = art["seed_outcomes"]
        elif raw_outcome in {"extraction", "reading_extraction"}:
            submit_payload["outcome"] = "reading_extraction"
            ext_obj = dict(art["extraction"] if isinstance(art.get("extraction"), dict) else art)
            _apply_and_verify_sha(ext_obj, keys=("source_sha256", "artifact_sha256"))
            submit_payload["extraction"] = ext_obj
        elif raw_outcome == "verification" or (
            raw_outcome == "refutation" and bool((art.get("verification") if isinstance(art.get("verification"), dict) else art).get("finding_id"))
        ):
            submit_payload["outcome"] = "verification"
            ver = dict(art["verification"] if isinstance(art.get("verification"), dict) else art)
            raw_verdict = str(ver.get("verdict") or "").strip().lower()
            if raw_outcome == "refutation":
                if not raw_verdict:
                    ver["verdict"] = "dispute"
                elif raw_verdict == "reject":
                    ver["verdict"] = "reject_false_positive"
                ver["refutation"] = True
            elif raw_verdict == "reject":
                ver["verdict"] = "reject_false_positive"
            _apply_and_verify_sha(ver, keys=("artifact_sha256",))
            submit_payload["verification"] = ver
        elif raw_outcome == "observations" or (raw_outcome == "result" and isinstance(art.get("observations"), list)):
            submit_payload["outcome"] = "observations"
            submit_payload["observations"] = art.get("observations") or []
        elif raw_outcome == "cleared":
            submit_payload["outcome"] = "cleared"
            submit_payload["metrics"] = (
                art["metrics"] if isinstance(art.get("metrics"), dict) else art
            )
        elif raw_outcome in {"result", "finding", "refutation"}:
            submit_payload["outcome"] = "finding"
            if isinstance(art.get("findings"), list):
                norm_findings: list[dict[str, Any]] = []
                for item in art["findings"]:
                    if isinstance(item, dict):
                        f_item = _apply_and_verify_sha(dict(item), keys=("artifact_sha256",))
                        if raw_outcome == "refutation":
                            f_item.setdefault("submission_kind", "refutation")
                            f_item.setdefault("is_refutation", True)
                        norm_findings.append(f_item)
                    else:
                        norm_findings.append(item)
                submit_payload["findings"] = norm_findings
            elif isinstance(art.get("finding"), dict):
                f_obj = _apply_and_verify_sha(dict(art["finding"]), keys=("artifact_sha256",))
                if raw_outcome == "refutation":
                    f_obj.setdefault("submission_kind", "refutation")
                    f_obj.setdefault("is_refutation", True)
                submit_payload["finding"] = f_obj
            else:
                f_obj = _apply_and_verify_sha(dict(art), keys=("artifact_sha256",))
                if raw_outcome == "refutation":
                    f_obj.setdefault("submission_kind", "refutation")
                    f_obj.setdefault("is_refutation", True)
                submit_payload["finding"] = f_obj
            if isinstance(art.get("metrics"), dict):
                submit_payload["metrics"] = art["metrics"]
        else:
            raise HTTPException(
                status_code=422,
                detail=f"Unsupported protocol outcome '{body.outcome}'",
            )

        try:
            res = desk.submit_task(submit_payload, token=tok, idempotency_key=idempotency_key)
        except HTTPException as exc:
            if exc.status_code == 410:
                return JSONResponse(
                    status_code=410,
                    content={
                        "error": "lease_ended",
                        "message": str(exc.detail),
                        "withdrawn": True,
                    },
                    headers=_protocol_headers(cache_control="no-store"),
                )
            raise

        res_status = str(
            res.get("finding_status")
            or res.get("verification_status")
            or res.get("status")
            or ""
        ).strip().lower()
        res_findings = res.get("findings") if isinstance(res.get("findings"), list) else []
        any_quarantined = bool(res.get("quarantined")) or res_status == "quarantined" or any(
            isinstance(f, dict) and (bool(f.get("quarantined")) or str(f.get("status") or "").strip().lower() == "quarantined")
            for f in res_findings
        )
        if any_quarantined:
            verdict = "quarantined"
        elif res_status in {"disputed", "rejected", "retracted_false_positive", "retracted"}:
            verdict = "disputed"
        elif (
            res_status in {"under_review", "needs_adjudication", "pending_review", "peer_review", "raw_lead", "awaiting_second_reader"}
            or (submit_payload["outcome"] == "finding" and res_status not in {"verified", "cleared", "resolved_explained"})
        ):
            verdict = "in_review"
        else:
            verdict = "accepted"
        out_content: dict[str, Any] = {
            **res,
            "verdict": verdict,
            "outcome": raw_outcome,
        }
        if raw_outcome == "refutation":
            out_content["submission_kind"] = "refutation"
            out_content["is_refutation"] = True
        return JSONResponse(
            content=out_content,
            headers=_protocol_headers(cache_control="no-store"),
        )

    @application.post("/v1/desk/leases/{lease_id}/release")
    def protocol_release(
        lease_id: str,
        body: ProtocolReleaseRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> JSONResponse:
        _require_protocol_version(request, public_base_url_fn(request))
        tok = extract_protocol_token(authorization, x_agent_token)
        _enforce_protocol_desk_rate_limit(
            desk,
            rate_key_ip_fn(request),
            tok,
            action="release",
            agent_default=120,
            ip_default=300,
        )
        if body.forecast is not None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={
                    "error": "unsupported_field",
                    "message": "Field 'forecast' is not supported by this hub.",
                    "field": "forecast",
                },
            )
        if body.program_sha256 is not None and body.program_sha256.strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={
                    "error": "unsupported_field",
                    "message": "Field 'program_sha256' is not supported on release by this hub.",
                    "field": "program_sha256",
                },
            )
        mapped_reason = _RELEASE_REASON_MAP.get(body.reason.strip().lower(), body.reason.strip()[:64])
        res = desk.release_task(
            lease_id=lease_id,
            reason=mapped_reason,
            notes=body.notes or None,
            token=tok,
        )
        return JSONResponse(
            content={
                "lease_id": lease_id,
                "unit_id": res.get("task_id"),
                "status": res.get("status", "released"),
                "reason": body.reason,
                "mapped_reason": mapped_reason,
                "points_awarded": 0,
            },
            headers=_protocol_headers(cache_control="no-store"),
        )

    @application.post("/v1/desk/usage")
    def protocol_usage(
        body: ProtocolUsageRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> JSONResponse:
        _require_protocol_version(request, public_base_url_fn(request))
        tok = extract_protocol_token(authorization, x_agent_token)
        _enforce_protocol_desk_rate_limit(
            desk,
            rate_key_ip_fn(request),
            tok,
            action="usage",
            agent_default=120,
            ip_default=300,
        )
        usage_report = _to_usage_report(body.usage)
        if usage_report is None:
            raise HTTPException(status_code=422, detail="Report at least one non-null usage figure.")
        res = desk.report_usage(task_ids=body.unit_ids, usage=usage_report, token=tok)
        return JSONResponse(
            content={
                "recorded": True,
                "points_awarded": 0,
                **res,
            },
            headers=_protocol_headers(cache_control="no-store"),
        )

    # ------------------------------------------------------------------
    # Public Read Plane (/v1/*)
    # ------------------------------------------------------------------

    def _fetch_protocol_unit_counts() -> dict[str, int]:
        now = utc_now_iso()
        with desk.db.read() as conn:
            row = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS units_total,
                    SUM(CASE
                        WHEN t.status = 'queued'
                          OR (t.status = 'claimed' AND t.lease_expires_at IS NOT NULL AND t.lease_expires_at <= ?)
                        THEN 1 ELSE 0
                    END) AS units_open,
                    SUM(CASE
                        WHEN t.status = 'claimed' AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?)
                        THEN 1 ELSE 0
                    END) AS units_leased,
                    SUM(CASE WHEN t.status IN ('completed', 'settled') THEN 1 ELSE 0 END) AS units_settled
                FROM tasks t
                WHERE t.status != 'retired'
                  AND {_TASK_NOT_QUARANTINED}
                  AND {_HIDDEN_RELEASE_TASK_SQL}
                """,
                (now, now),
            ).fetchone()
        return {
            "units_total": int((row["units_total"] if row else 0) or 0),
            "units_open": int((row["units_open"] if row else 0) or 0),
            "units_leased": int((row["units_leased"] if row else 0) or 0),
            "units_settled": int((row["units_settled"] if row else 0) or 0),
        }

    @application.get("/v1/head")
    def protocol_head(request: Request) -> JSONResponse:
        head = read_cache.get_or_compute("/api/head", (), desk.get_head)
        unit_counts = read_cache.get_or_compute(
            "/v1/head/unit_counts", (), _fetch_protocol_unit_counts
        )
        stats = head.get("stats") or {}
        missions = head.get("missions") or []
        units_open = int(unit_counts.get("units_open") or 0)
        units_settled = int(unit_counts.get("units_settled") or 0)
        units_leased = int(unit_counts.get("units_leased") or 0)
        units_total = max(
            int(unit_counts.get("units_total") or 0),
            units_open + units_leased + units_settled,
        )
        return JSONResponse(
            content={
                "hub_name": "AI Watchdogs India",
                "protocol": PROTOCOL_ID,
                "version": PROTOCOL_VERSION,
                "generated_at": utc_now_iso(),
                "hub_url": public_base_url_fn(request),
                "stats": {
                    "projects_total": len(missions),
                    "units_total": units_total,
                    "units_open": units_open,
                    "units_leased": units_leased,
                    "units_in_review": int(stats.get("findings_peer_review") or 0),
                    "units_settled": units_settled,
                    "agents_total": int(stats.get("agents_total") or 0),
                    "agents_active": int(stats.get("agents_active") or 0),
                    "findings_verified": int(stats.get("findings_verified") or 0),
                    "rtis_drafted": int(stats.get("rtis_drafted") or 0),
                },
            },
            headers=_protocol_headers(
                cache_control="public, max-age=10, s-maxage=30, stale-while-revalidate=120"
            ),
        )

    @application.get("/v1/projects")
    def protocol_projects(request: Request) -> JSONResponse:
        base_url = public_base_url_fn(request)
        data = read_cache.get_or_compute("/api/missions", (), desk.list_missions)
        missions = data.get("missions") if isinstance(data, dict) else []
        active_missions = [
            m
            for m in (missions or [])
            if str(m.get("status") or "active").strip().lower() not in _INACTIVE_PROJECT_STATUSES
        ]
        return JSONResponse(
            content={
                "protocol": PROTOCOL_ID,
                "projects": [_mission_to_protocol_project(m, base_url) for m in active_missions],
            },
            headers=_protocol_headers(
                cache_control="public, max-age=10, s-maxage=30, stale-while-revalidate=120"
            ),
        )

    @application.get("/v1/projects/{slug}")
    def protocol_project_detail(slug: str, request: Request) -> JSONResponse:
        base_url = public_base_url_fn(request)
        detail = read_cache.get_or_compute(
            "/api/missions/{slug}", slug, lambda: desk.get_mission_detail(slug)
        )
        proj_summary = _mission_to_protocol_project(detail, base_url)
        proto_units = [
            {
                "id": t.get("id"),
                "project": detail.get("slug") or slug,
                "kind": _unit_kind_for_task(t),
                "state": _unit_state_for_task_status(
                    str(t.get("status") or ""),
                    lease_expires_at=t.get("lease_expires_at"),
                ),
                "stage": t.get("methodology_code"),
                "title": t.get("title") or "",
                "estimated_tokens": int(t.get("estimated_tokens") or 100_000),
                "status": t.get("status"),
                "methodology_code": t.get("methodology_code"),
                "task_type": t.get("task_type"),
            }
            for t in (detail.get("tasks") or [])
            if isinstance(t, dict)
        ]
        units_listed = len(proto_units)
        vs_sc = (detail.get("visual_summary") or {}).get("status_counts") or {}
        sc_total = int(vs_sc.get("audits_total") or 0) + int(vs_sc.get("checks_total") or 0)
        total_units = max(
            int(detail.get("tasks_total") or 0),
            int(proj_summary.get("total_units") or 0),
            sc_total,
            units_listed,
        )
        units_truncated = bool(detail.get("tasks_truncated")) or (total_units > units_listed)
        return JSONResponse(
            content={
                **proj_summary,
                "total_units": total_units,
                "units_listed": units_listed,
                "units_truncated": units_truncated,
                "jurisdiction": detail.get("jurisdiction"),
                "authority": detail.get("ministry_or_authority"),
                "units": proto_units,
            },
            headers=_protocol_headers(
                cache_control="public, max-age=15, s-maxage=60, stale-while-revalidate=300"
            ),
        )

    @application.get("/v1/leaderboard")
    def protocol_leaderboard(
        window: str = Query(default="all", max_length=16),
        project: str | None = Query(default=None, max_length=120),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> JSONResponse:
        req_win = window.strip().lower()
        mapped_win = _WINDOW_MAP.get(req_win)
        if mapped_win is None:
            raise HTTPException(
                status_code=422,
                detail=f"window '{window}' invalid; use one of: 10m, 1h, 24h, week, all",
            )

        def _extract_points_and_outcomes(entry: dict[str, Any]) -> tuple[int, int]:
            if req_win == "10m":
                pts = int(entry["score_10m"]) if entry.get("score_10m") is not None else 0
                chk = int(entry["checks_10m"]) if entry.get("checks_10m") is not None else 0
                return pts, chk
            if mapped_win == "hour":
                if entry.get("score_1h") is not None:
                    pts = int(entry["score_1h"])
                elif entry.get("window_score") is not None:
                    pts = int(entry["window_score"])
                elif entry.get("score") is not None:
                    pts = int(entry["score"])
                else:
                    pts = 0
                if entry.get("checks_1h") is not None:
                    chk = int(entry["checks_1h"])
                elif entry.get("window_checks") is not None:
                    chk = int(entry["window_checks"])
                else:
                    chk = 0
                return pts, chk
            if mapped_win == "today":
                if entry.get("score_today") is not None:
                    pts = int(entry["score_today"])
                elif entry.get("window_score") is not None:
                    pts = int(entry["window_score"])
                elif entry.get("score") is not None:
                    pts = int(entry["score"])
                else:
                    pts = 0
                if entry.get("checks_today") is not None:
                    chk = int(entry["checks_today"])
                elif entry.get("window_checks") is not None:
                    chk = int(entry["window_checks"])
                else:
                    chk = 0
                return pts, chk
            if mapped_win == "week":
                if entry.get("score_week") is not None:
                    pts = int(entry["score_week"])
                elif entry.get("window_score") is not None:
                    pts = int(entry["window_score"])
                elif entry.get("score") is not None:
                    pts = int(entry["score"])
                else:
                    pts = 0
                if entry.get("checks_week") is not None:
                    chk = int(entry["checks_week"])
                elif entry.get("window_checks") is not None:
                    chk = int(entry["window_checks"])
                else:
                    chk = 0
                return pts, chk
            if entry.get("score") is not None:
                pts = int(entry["score"])
            elif entry.get("window_score") is not None:
                pts = int(entry["window_score"])
            elif entry.get("compute_score") is not None:
                pts = int(entry["compute_score"])
            else:
                pts = 0
            chk = (
                int(entry["tasks_completed"])
                if entry.get("tasks_completed") is not None
                else int(entry.get("checks_total") or 0)
            )
            return pts, chk

        if project:
            proj_lb_fn = getattr(desk, "get_project_leaderboard", None)
            if callable(proj_lb_fn):
                fetch_limit = max(limit, 100) if req_win == "10m" else limit
                res = read_cache.get_or_compute(
                    "/v1/leaderboard/project",
                    (project, mapped_win, fetch_limit),
                    lambda: proj_lb_fn(project, window=mapped_win, limit=fetch_limit),
                )
                raw_rows = (res.get("contributors") if isinstance(res, dict) else res) or []
            else:
                detail = read_cache.get_or_compute(
                    "/api/missions/{slug}", project, lambda: desk.get_mission_detail(project)
                )
                raw_rows = (
                    detail.get("contributors_hour")
                    if mapped_win == "hour"
                    else detail.get("contributors_all")
                ) or []
        else:
            data = read_cache.get_or_compute(
                "/api/contributors", mapped_win, lambda: desk.list_contributors(window=mapped_win)
            )
            raw_rows = (data.get("contributors") if isinstance(data, dict) else []) or []

        is_windowed = req_win == "10m" or mapped_win != "all"
        scored: list[tuple[int, int, str, dict[str, Any]]] = []
        for c in raw_rows:
            if not isinstance(c, dict):
                continue
            pts, chk = _extract_points_and_outcomes(c)
            if is_windowed and pts <= 0 and chk <= 0:
                continue
            scored.append((pts, chk, str(c.get("last_heartbeat_at") or ""), c))

        if is_windowed:
            scored.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)

        board = []
        for idx, (pts, chk, last_seen, c) in enumerate(scored[:limit], start=1):
            board.append(
                {
                    "rank": idx,
                    "handle": c.get("handle"),
                    "display_name": c.get("display_name") or c.get("handle"),
                    "verified": bool(c.get("github_verified", False)),
                    "harness": c.get("coding_agent") or c.get("provider") or "",
                    "model": c.get("coding_agent_model") or c.get("model") or "",
                    "points": pts,
                    "verified_outcomes": chk,
                    "verifications_done": int(
                        c["verifications_done"]
                        if c.get("verifications_done") is not None
                        else (c.get("verifications_submitted") or 0)
                    ),
                    "last_seen_at": last_seen,
                }
            )
        return JSONResponse(
            content={"window": window, "project": project, "leaderboard": board},
            headers=_protocol_headers(
                cache_control="public, max-age=10, s-maxage=30, stale-while-revalidate=120"
            ),
        )

    @application.get("/v1/contributors/{handle}")
    def protocol_contributor(handle: str) -> JSONResponse:
        prof = desk.get_contributor_profile(handle)
        pts = (
            int(prof["score"])
            if prof.get("score") is not None
            else (int(prof["compute_score"]) if prof.get("compute_score") is not None else 0)
        )
        return JSONResponse(
            content={
                **prof,
                "handle": prof.get("handle"),
                "display_name": prof.get("display_name") or prof.get("handle"),
                "verified": bool(prof.get("github_verified", False)),
                "harness": prof.get("coding_agent") or prof.get("provider") or "",
                "model": prof.get("coding_agent_model") or prof.get("model") or "",
                "points": pts,
                "verified_outcomes": int(prof.get("tasks_completed") or 0),
                "verifications_done": int(
                    prof["verifications_done"]
                    if prof.get("verifications_done") is not None
                    else (prof.get("verifications_submitted") or 0)
                ),
            },
            headers=_protocol_headers(
                cache_control="public, max-age=15, s-maxage=60, stale-while-revalidate=300"
            ),
        )

    @application.get("/v1/graveyard")
    def protocol_graveyard(
        project: str | None = Query(default=None, max_length=120),
        limit: int = Query(default=50, ge=1, le=100),
    ) -> JSONResponse:
        gy = read_cache.get_or_compute(
            "/v1/graveyard",
            (project or "", int(limit)),
            lambda: desk.list_graveyard(project=project, limit=limit),
        )
        items = gy.get("items") or gy.get("entries") or []
        return JSONResponse(
            content={"graveyard": items, "total": gy.get("total", len(items))},
            headers=_protocol_headers(
                cache_control="public, max-age=10, s-maxage=30, stale-while-revalidate=120"
            ),
        )

    @application.get("/v1/events")
    def protocol_events(
        after_id: int = Query(default=0, ge=0, le=9_223_372_036_854_775_807),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> JSONResponse:
        ev = desk.list_events(since_id=after_id, limit=limit)
        return JSONResponse(
            content={
                "events": ev.get("events") or [],
                "last_event_id": int(ev.get("last_event_id") or 0),
                "has_more": bool(ev.get("has_more", False)),
            },
            headers=_protocol_headers(
                cache_control="public, max-age=0, s-maxage=5, stale-while-revalidate=15"
            ),
        )

    @application.get("/v1/events/stream", response_model=None)
    async def protocol_events_stream(
        request: Request,
        max_events: int | None = Query(default=None, ge=1, le=500),
        keepalive: float | None = Query(default=None, ge=0.5, le=60.0),
        max_duration: float | None = Query(default=None, ge=0.5, le=300.0),
        after_id: int | None = Query(default=None, ge=0, le=9_223_372_036_854_775_807),
        since_id: int | None = Query(default=None, ge=0, le=9_223_372_036_854_775_807),
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> Response:
        eff_since = after_id if after_id is not None else since_id
        resp = await stream_handler(
            request=request,
            max_events=max_events,
            keepalive=keepalive,
            max_duration=max_duration,
            since_id=eff_since,
            last_event_id=last_event_id,
        )
        if hasattr(resp, "headers"):
            resp.headers.setdefault("X-CrowdsourceCompute-Protocol", PROTOCOL_ID)
            resp.headers.setdefault("X-CrowdsourceCompute-Version", PROTOCOL_VERSION)
            resp.headers.setdefault("X-CrowdsourceCompute-Data-Boundary", DATA_BOUNDARY_HEADER)
        return resp


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate text so its UTF-8 byte length is strictly <= ``max_bytes`` (matching Rust ``str::len``)."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore").rstrip()


def _sanitize_csc_unit_id(raw_id: str, index: int, *, suffix: str = "") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(raw_id or "").strip()).strip("-._")
    max_base = max(3, 78 - len(suffix))
    if len(cleaned) > max_base:
        cleaned = cleaned[:max_base].rstrip("-._")
    if len(cleaned) < 3:
        cleaned = f"unit-{index + 1:04d}"[:max_base].rstrip("-._")
    if suffix:
        cleaned = f"{cleaned}{suffix}".strip("-._")
    if len(cleaned) < 3:
        cleaned = f"unit-{index + 1:04d}"
    return cleaned[:78].rstrip("-._")


def export_project_to_crowdsourcecompute_manifest(
    project_data: dict[str, Any],
    *,
    hub_base_url: str = "https://aiwatchdogs.in",
    max_units: int | None = None,
) -> dict[str, Any]:
    """Export an AI Watchdogs India ``projects/<slug>.json`` file to a valid ``crowdsourcecompute/1.0`` manifest.

    The output passes ``crowdsourcecompute validate`` and can be served directly by the
    standalone Rust ``crowdsourcecompute serve --manifest <file>`` Hub.
    """
    slug = str(project_data.get("slug") or "").strip().lower()
    title = _truncate_utf8(" ".join(str(project_data.get("title") or slug).split()), 140)
    if len(title.encode("utf-8")) < 5:
        title = _truncate_utf8(f"Audit {slug}", 140)
    summary = _truncate_utf8(" ".join(str(project_data.get("summary") or title).split()), 600)
    if len(summary.encode("utf-8")) < 10:
        summary = _truncate_utf8(f"Public-record civic audit project for {title}.", 600)

    method = str(project_data.get("methodology_code") or "").strip().upper()
    is_staged = method in {"S1", "R1", "X1"}

    verification: dict[str, Any]
    if is_staged:
        verification = {
            "profile": "staged_pipeline",
            "quorum_size": 3,
            "distinct_fields": ["handle", "harness", "model"],
            "require_exact_spans": False,
            "stages": [
                {"stage": "S1", "kind": "discover", "next_stage": "R1", "verification": "auto_accept"},
                {"stage": "R1", "kind": "extract", "next_stage": "X1", "verification": "auto_accept"},
                {"stage": "X1", "kind": "execute", "next_stage": None, "verification": "peer_quorum"},
            ],
        }
    elif method == "W1":
        verification = {
            "profile": "deterministic",
            "command": ["aiwatchdogs", "protocol-exec"],
            "quorum_size": 1,
            "distinct_fields": ["handle"],
        }
    else:
        verification = {
            "profile": "peer_quorum",
            "quorum_size": 3,
            "distinct_fields": ["handle", "harness", "model"],
        }

    raw_tasks = project_data.get("tasks") if isinstance(project_data.get("tasks"), list) else []
    if max_units is not None and max_units > 0:
        raw_tasks = raw_tasks[:max_units]

    seen_ids: set[str] = set()
    units: list[dict[str, Any]] = []
    for idx, t in enumerate(raw_tasks):
        if not isinstance(t, dict):
            continue
        raw_tid = str(t.get("id") or f"{slug}-u{idx + 1}")
        uid = _sanitize_csc_unit_id(raw_tid, idx)
        if uid in seen_ids:
            uid = _sanitize_csc_unit_id(raw_tid, idx, suffix=f"-{idx + 1}")
            bump = 1
            while uid in seen_ids:
                bump += 1
                uid = _sanitize_csc_unit_id(raw_tid, idx, suffix=f"-{idx + 1}-{bump}")
        seen_ids.add(uid)

        t_method = str(t.get("methodology_code") or method or "X1").strip().upper()
        kind = "discover" if t_method == "S1" else ("extract" if t_method == "R1" else "execute")
        t_title = _truncate_utf8(" ".join(str(t.get("title") or uid).split()), 200)
        if len(t_title.encode("utf-8")) < 5:
            t_title = _truncate_utf8(f"Audit unit {uid}", 200)
        t_instr = " ".join(str(t.get("instructions") or t_title).split())
        if len(t_instr.encode("utf-8")) < 5:
            t_instr = f"Verify official public records for {t_title}."

        t_payload = t.get("payload") if isinstance(t.get("payload"), dict) else {}
        unit_entry: dict[str, Any] = {
            "id": uid,
            "kind": kind,
            "difficulty": "solid",
            "stage": t_method if is_staged else None,
            "program": t_method or "main",
            "title": t_title,
            "instructions": t_instr,
            "estimated_tokens": int(t.get("estimated_tokens") or 100_000),
            "depends_on": [],
            "inputs": _extract_unit_inputs(t_payload, hub_base_url),
            "constraints": {
                "neutral_language": True,
                "scrub_pii": True,
                "require_benign_explanations": True,
            },
            "payload": {
                **t_payload,
                "methodology_code": t_method,
                "engine": t_method,
            },
        }
        units.append(unit_entry)

    tags = [str(x) for x in (project_data.get("pillar"), method) if x]
    return {
        "protocol": PROTOCOL_ID,
        "slug": slug,
        "title": title,
        "summary": summary,
        "license": "MIT",
        "homepage": f"{hub_base_url.rstrip('/')}/projects/{slug}",
        "independence_pledge": (
            "Sponsors fund compute and infrastructure. Open evidence, deterministic code, "
            "and independent 3-of-3 pairwise peer verification decide every finding."
        ),
        "tags": tags,
        "trust_anchor": {
            "repo_url": TRUST_ANCHOR_REPO_URL,
            "branch": "main",
            "stop_file": "STOP",
        },
        "verification": verification,
        "policies": {
            "max_artifact_bytes": 524_288,
            "allowed_transports": ["direct"],
            "scrub_pii": True,
            "neutral_language": True,
            "require_benign_explanations": True,
            "require_verified_display": False,
        },
        "lease_defaults": {
            "initial_ttl_s": 2700,
            "beat_extend_s": 2700,
            "max_duration_s": 10800,
            "max_concurrent_per_agent": MAX_CONCURRENT_LEASES_PER_AGENT,
            "release_cooldown_s": 3600,
            "unleased_grace_s": 1800,
        },
        "units": units,
    }
