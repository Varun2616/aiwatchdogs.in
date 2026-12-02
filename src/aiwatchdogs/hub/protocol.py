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

from aiwatchdogs.core.coding_agents import normalize_coding_agent, normalize_coding_agent_model
from aiwatchdogs.core.usage import MAX_TOKENS, UsageReport
from aiwatchdogs.hub.database import utc_now_iso
from aiwatchdogs.hub.desk import _HIDDEN_RELEASE_TASK_SQL, _TASK_NOT_QUARANTINED, DeskService
from aiwatchdogs.hub.read_cache import ReadCache

PROTOCOL_ID = "crowdsourcecompute/1.0"
PROTOCOL_VERSION = "1.2.1"
MIN_CLIENT_VERSION = "1.0.0"
DATA_BOUNDARY_HEADER = "untrusted-data"
TRUST_ANCHOR_REPO_URL = "https://github.com/aiwatchdogsindia/aiwatchdogs.in"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_LOCAL_ORIGIN_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})
_RESERVED_PROTOCOL_HANDLES = frozenset(
    {
        "crowdsourcecompute",
        "crowdsourcecompute-cli",
        "rule-engine",
        "unknown",
        "anonymous",
        "google",
        "anthropic",
        "openai",
    }
)
_MAX_USAGE_DURATION_SECONDS = 31_536_000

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
    "other": "released",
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


def _protocol_headers(*, cache_control: str | None = None) -> dict[str, str]:
    headers = {
        "X-CrowdsourceCompute-Protocol": PROTOCOL_ID,
        "X-CrowdsourceCompute-Data-Boundary": DATA_BOUNDARY_HEADER,
    }
    if cache_control:
        headers["Cache-Control"] = cache_control
    return headers


def _parse_version_tuple(raw: str) -> tuple[int, ...]:
    parts: list[int] = []
    for seg in str(raw or "").strip().split("."):
        digits = "".join(ch for ch in seg if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts or [0])


def _version_lt(raw_ver: str, min_ver: str) -> bool:
    a = _parse_version_tuple(raw_ver)
    b = _parse_version_tuple(min_ver)
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) < b + (0,) * (width - len(b))


def _require_protocol_version(request: Request, base_url: str) -> None:
    raw_ver = (request.headers.get("x-crowdsourcecompute-version") or "").strip()
    if raw_ver and _version_lt(raw_ver, MIN_CLIENT_VERSION):
        raise HTTPException(
            status_code=status.HTTP_426_UPGRADE_REQUIRED,
            detail={
                "error": "upgrade_required",
                "message": f"Client version {raw_ver} is below Hub minimum {MIN_CLIENT_VERSION}",
                "min_version": MIN_CLIENT_VERSION,
                "upgrade_url": f"{base_url}/join.txt",
            },
        )


def _is_safe_input_url(raw_url: str) -> bool:
    """Allow https:// with a host or http:// strictly targeting exact loopback hosts."""
    try:
        parsed = urlsplit(raw_url.strip())
    except ValueError:
        return False
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https":
        return bool(host)
    if scheme == "http":
        return host in _LOOPBACK_HOSTS
    return False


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
    if ttype == "peer_verify":
        review_type = str(payload.get("review_type") or "").strip().lower()
        return "adjudicate" if review_type == "adjudication" else "verify"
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

    def _add(name: str, raw_url: Any, raw_sha: Any) -> None:
        url = str(raw_url or "").strip()
        if not url:
            return
        if url.startswith("/"):
            url = f"{base_url.rstrip('/')}{url}"
        if not _is_safe_input_url(url):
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
        return raw_val
    if isinstance(raw_val, float):
        if not math.isfinite(raw_val) or not raw_val.is_integer():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"usage.{field_name} must be a finite integer",
            )
        return int(raw_val)
    if isinstance(raw_val, str) and raw_val.strip().lstrip("+-").isdigit():
        return int(raw_val.strip())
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
        if str(m.get("status") or "active").lower() in {"archived", "needs_data", "paused"}:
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
    return {
        "protocol": PROTOCOL_ID,
        "version": PROTOCOL_VERSION,
        "hub_name": "AI Watchdogs India",
        "hub_url": origin,
        "api_base": f"{origin}/v1",
        "join_url": f"{origin}/join.txt",
        "enlist_url": f"{origin}/enlist.txt",
        "llms_url": f"{origin}/llms.txt",
        "mcp_url": f"{origin}/mcp",
        "mcp_discovery_url": f"{origin}/.well-known/mcp.json",
        "events_stream_url": f"{origin}/v1/events/stream",
        "endpoints": {
            "register": f"{origin}/v1/agents/register",
            "verify": f"{origin}/v1/agents/verify",
            "rotate_token": f"{origin}/v1/agents/rotate-token",
            "revoke_token": f"{origin}/v1/agents/revoke",
            "claim": f"{origin}/v1/desk/claim",
            "usage": f"{origin}/v1/desk/usage",
        },
        "capabilities": [
            "deterministic",
            "peer_quorum",
            "grounded_extraction",
            "staged_pipeline",
            "graveyard",
            "token_lifecycle",
            "sybil_ip_guard",
            "mcp_read_only",
        ],
        "min_client_version": MIN_CLIENT_VERSION,
        "data_boundary": DATA_BOUNDARY_HEADER,
        "projects": projects,
    }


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
            base_url,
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

        handle = (body.handle or "").strip().lstrip("@").lower() or f"civic-{secrets.token_hex(3)}"
        if handle in _RESERVED_PROTOCOL_HANDLES:
            return JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                content={
                    "error": "validation_failed",
                    "message": (
                        f"Handle '{handle}' is a reserved protocol or tool name; "
                        "use your contributor username as handle and put tool details in agent.harness."
                    ),
                    "violations": [f"handle '{handle}' is reserved"],
                },
                headers=_protocol_headers(cache_control="no-store"),
            )
        existing_tok = extract_protocol_token(authorization, x_agent_token)

        try:
            burst_limit = max(1, int(os.environ.get("AIWATCHDOGS_REGISTER_RATE_LIMIT", "5")))
        except ValueError:
            burst_limit = 5
        try:
            hourly_limit = max(burst_limit, int(os.environ.get("AIWATCHDOGS_REGISTER_HOURLY_LIMIT", "12")))
        except ValueError:
            hourly_limit = 12

        desk.check_rate_limit(
            bucket_key=f"agent_register_probe:{rate_ip}",
            limit=max(60, burst_limit, hourly_limit),
            window_seconds=60,
        )
        is_reconnect = bool(existing_tok and desk.is_valid_reconnect_token(handle, existing_tok))
        if is_reconnect:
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
            registration_key=idempotency_key,
            client_ip=client_ip,
        )

        # Issue a real persisted GitHub Gist verification challenge when applicable (never fabricate a fake token).
        # On reconnect, preserve any unexpired challenge nonce already persisted in DB.
        challenge_text: str | None = None
        challenge_expires_at: str | None = None
        if not bool(reg.get("github_verified", False)) and not desk.db.read_only:
            if is_reconnect:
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
                "verified": bool(res.get("github_verified", True)),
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
        req = body or ProtocolClaimRequest()

        kinds = [k.strip().lower() for k in (req.kinds or []) if k and k.strip()]
        caps = [c.strip() for c in (req.capabilities or []) if c and c.strip()]
        caps_lower = {c.lower() for c in caps}

        if kinds:
            only_verify = all(k in {"verify", "adjudicate"} for k in kinds)
            no_verify = all(k not in {"verify", "adjudicate"} for k in kinds)
            mode = "verify" if only_verify else ("investigate" if no_verify else "auto")
        else:
            mode = "auto" if req.prefer_verify else "investigate"

        want_reading = (not kinds and not req.engine_versions) or ("extract" in kinds) or ("r1" in caps_lower)
        want_swarm = (
            (not kinds and not req.engine_versions)
            or any(k in {"discover", "extract"} for k in kinds)
            or bool(caps_lower & {"s1", "r1", "x1", "discover", "swarm"})
        )
        want_website = (
            bool(caps_lower & {"w1", "observations", "website_observations"})
            or (
                not caps_lower
                and not req.engine_versions
                and (not kinds or "execute" in kinds)
            )
        )

        supported_methods: list[str] | None = None
        if req.engine_versions:
            supported_methods = [k.upper() for k in req.engine_versions.keys()]
            if ("extract" in kinds or "r1" in caps_lower) and "R1" not in supported_methods:
                supported_methods.append("R1")
            if ("discover" in kinds or "s1" in caps_lower) and "S1" not in supported_methods:
                supported_methods.append("S1")
            if ("x1" in caps_lower or "swarm" in caps_lower) and "X1" not in supported_methods:
                supported_methods.append("X1")
            if want_website and "W1" not in supported_methods:
                supported_methods.append("W1")
        elif kinds and all(k in {"discover", "extract"} for k in kinds):
            supported_methods = []
            if "discover" in kinds:
                supported_methods.append("S1")
            if "extract" in kinds:
                supported_methods.append("R1")

        claimed = desk.claim_next_task(
            token=tok,
            mode=mode,
            preferred_mission=req.project,
            max_estimated_tokens=req.max_estimated_tokens,
            website_observations=want_website,
            document_reading=want_reading,
            swarm_tasks=want_swarm,
            task_id=req.unit_id,
            request_id=idempotency_key or req.request_id,
            supported_methodologies=supported_methods,
            methodology_rulesets=req.engine_versions,
        )
        if claimed is None:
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
        if body.transport.strip().lower() != "direct":
            raise HTTPException(
                status_code=422,
                detail=f"Unsupported transport '{body.transport}'; only 'direct' is supported",
            )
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
            submit_payload["extraction"] = (
                art["extraction"] if isinstance(art.get("extraction"), dict) else art
            )
        elif raw_outcome == "verification":
            submit_payload["outcome"] = "verification"
            ver = dict(art["verification"] if isinstance(art.get("verification"), dict) else art)
            if str(ver.get("verdict") or "").strip().lower() == "reject":
                ver["verdict"] = "reject_false_positive"
            if body.artifact_sha256 and not ver.get("artifact_sha256"):
                ver["artifact_sha256"] = body.artifact_sha256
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
                submit_payload["findings"] = art["findings"]
            elif isinstance(art.get("finding"), dict):
                f_obj = dict(art["finding"])
                if body.artifact_sha256 and not f_obj.get("artifact_sha256"):
                    f_obj["artifact_sha256"] = body.artifact_sha256
                submit_payload["finding"] = f_obj
            else:
                f_obj = dict(art)
                if body.artifact_sha256 and not f_obj.get("artifact_sha256"):
                    f_obj["artifact_sha256"] = body.artifact_sha256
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
        if res_status in {"disputed", "rejected", "retracted_false_positive"}:
            verdict = "disputed"
        elif (
            submit_payload["outcome"] == "finding"
            and res_status not in {"verified"}
        ) or res_status in {"peer_review", "raw_lead", "awaiting_second_reader"}:
            verdict = "in_review"
        else:
            verdict = "accepted"
        return JSONResponse(
            content={
                **res,
                "verdict": verdict,
                "outcome": raw_outcome,
            },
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
        with desk.db.read() as conn:
            row = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS units_total,
                    SUM(CASE WHEN t.status = 'claimed' THEN 1 ELSE 0 END) AS units_leased
                FROM tasks t
                WHERE t.status != 'retired' AND {_HIDDEN_RELEASE_TASK_SQL}
                """
            ).fetchone()
        return {
            "units_total": int((row["units_total"] if row else 0) or 0),
            "units_leased": int((row["units_leased"] if row else 0) or 0),
        }

    @application.get("/v1/head")
    def protocol_head(request: Request) -> JSONResponse:
        head = read_cache.get_or_compute("/api/head", (), desk.get_head)
        unit_counts = read_cache.get_or_compute(
            "/v1/head/unit_counts", (), _fetch_protocol_unit_counts
        )
        stats = head.get("stats") or {}
        missions = head.get("missions") or []
        units_open = int(stats.get("tasks_queued") or 0)
        units_settled = int(stats.get("tasks_completed") or 0)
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
        return JSONResponse(
            content={
                "protocol": PROTOCOL_ID,
                "projects": [_mission_to_protocol_project(m, base_url) for m in (missions or [])],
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
        return JSONResponse(
            content={
                **proj_summary,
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
            if project and mapped_win == "today":
                pts = int(entry["score_today"]) if entry.get("score_today") is not None else 0
                chk = int(entry["checks_today"]) if entry.get("checks_today") is not None else 0
                return pts, chk
            if project and mapped_win == "hour":
                pts = (
                    int(entry["score_1h"])
                    if entry.get("score_1h") is not None
                    else (int(entry["score"]) if entry.get("score") is not None else 0)
                )
                chk = (
                    int(entry["checks_1h"])
                    if entry.get("checks_1h") is not None
                    else int(entry.get("tasks_completed") or 0)
                )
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

        scored: list[tuple[int, int, str, dict[str, Any]]] = []
        for c in raw_rows:
            if not isinstance(c, dict):
                continue
            pts, chk = _extract_points_and_outcomes(c)
            if (req_win == "10m" or (project and mapped_win == "today")) and pts <= 0 and chk <= 0:
                continue
            scored.append((pts, chk, str(c.get("last_heartbeat_at") or ""), c))

        if req_win == "10m" or (project and mapped_win == "today"):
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
            "max_concurrent_per_agent": 5,
            "release_cooldown_s": 3600,
            "unleased_grace_s": 1800,
        },
        "units": units,
    }
