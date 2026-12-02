"""FastAPI Coordinator Hub application, REST/SSE routes, SPA serving, and CLI entrypoint."""

from __future__ import annotations

import hashlib
import hmac
import html
import inspect
import ipaddress
import logging
import math
import mimetypes
import os
import re
import threading
import time
from collections.abc import Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote as url_quote
from urllib.parse import urlsplit

import anyio

mimetypes.add_type("font/woff2", ".woff2")

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Match

from aiwatchdogs.core.safety import (
    MIN_CRYPTO_SECRET_LENGTH,
    compute_client_ip_hash,
    compute_token_digest,
    scrub_pii,
    verify_token_digest,
)
from aiwatchdogs.hub import releases as release_watch
from aiwatchdogs.core.usage import MAX_TOKENS, UsageReport
from aiwatchdogs.hub.agent_access import (
    build_link_header,
    estimate_markdown_tokens,
    handle_mcp_post,
    is_mcp_http_enabled,
    markdown_response,
    prefers_markdown,
    render_api_catalog,
    render_back_md,
    render_brief_md,
    render_changelog_md,
    render_contributor_md,
    render_finding_detail_md,
    render_findings_md,
    render_graveyard_md,
    render_how_it_works_md,
    render_index_md,
    render_leaderboard_md,
    render_live_md,
    render_llms_txt,
    render_markdown_for_path,
    render_mcp_discovery,
    render_mcp_markdown,
    render_project_detail_md,
    render_projects_md,
    render_releases_md,
    render_robots_txt,
    render_sitemap_xml,
    resolve_spa_markdown_path,
)
from aiwatchdogs.hub.database import (
    Database,
    is_postgres_required,
    is_read_only_deployment,
    is_transient_db_lock_error,
    redact_database_url,
    resolve_database_url,
    utc_now_iso,
)
from aiwatchdogs.hub.desk import MAX_TASK_PAGE, DeskService
from aiwatchdogs.hub.feed import feed_entries, graveyard_feed_entries, render_atom
from aiwatchdogs.hub.protocol import register_protocol_routes
from aiwatchdogs.hub.seed import seed_database
from aiwatchdogs.hub.sse import SSEBroker, SSESubscriberLimitError
from aiwatchdogs.hub.read_cache import ReadCache
from aiwatchdogs.hub.templates import (
    DEFAULT_PUBLIC_HUB_URL,
    normalize_base_url,
    render_enlist_txt,
    render_join_sh,
    render_join_txt,
)
from aiwatchdogs.projects import (
    AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG,
    INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG,
    ONE_ROAD_TWO_BILLS_PROJECT_SLUG,
    ONE_TEACHER_FIVE_GRADES_PROJECT_SLUG,
    ONLY_ONE_BID_PROJECT_SLUG,
    PARLIAMENTS_TO_DO_LIST_PROJECT_SLUG,
    SOVEREIGN_LIES_PROJECT_SLUG,
    UNION_BUDGET_PROJECT_SLUG,
    project_codes_by_slug,
    slug_aliases,
    sync_projects,
)

logger = logging.getLogger("aiwatchdogs.hub")

# ---------------------------------------------------------------------------
# Security Policy Constants
# ---------------------------------------------------------------------------

MAX_REQUEST_BODY_BYTES = int(os.environ.get("AIWATCHDOGS_MAX_BODY_BYTES", str(256 * 1024)))
READING_VERIFY_MAX_BODY_BYTES = 1024 * 1024  # 1 MiB for 200k-char UTF-8 page_text payloads
PROTOCOL_SUBMIT_MAX_BODY_BYTES = 589_824  # 512 KiB max_artifact_bytes + 64 KiB JSON envelope headroom
_PROTOCOL_SUBMIT_PATH_RE = re.compile(r"^/v1/desk/leases/[^/]+/submit$")

# NOTE (CSP policy rationale):
# - `style-src 'self' 'unsafe-inline'` is retained intentionally because the React frontend
#   uses dynamic inline `style={{...}}` attributes (progress bars, heatmaps, layout spacing)
#   with zero inline `<style>` tags; this value is kept in exact byte-for-byte parity with
#   `vercel.json` (verified by test_csp_img_src_allows_github_avatars_in_app_and_vercel_json).
# - Script execution stays strictly locked (`script-src 'self' https://www.googletagmanager.com`,
#   no `'unsafe-inline'` or `'unsafe-eval'`), alongside `object-src 'none'`, `frame-src 'none'`,
#   `frame-ancestors 'none'`, `base-uri 'self'`, `form-action 'self'`, and `upgrade-insecure-requests`.
SECURITY_CSP = (
    "default-src 'self'; "
    "script-src 'self' https://www.googletagmanager.com; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: https://www.google-analytics.com https://www.googletagmanager.com "
    "https://github.com https://avatars.githubusercontent.com; "
    "font-src 'self'; "
    "connect-src 'self' https://www.google-analytics.com https://*.google-analytics.com "
    "https://*.analytics.google.com https://www.googletagmanager.com; "
    "object-src 'none'; "
    "frame-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "upgrade-insecure-requests"
)

_SAFE_VERCEL_TEAM_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SAFE_HOST_PORT_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?$")
_CANONICAL_HOSTS = frozenset({"aiwatchdogs.in", "www.aiwatchdogs.in"})
# The official CLI names itself in its User-Agent. Builds older than this lack newer engines
# (P9/P10) or capability-aware release semantics and must refresh before claiming/submitting.
_OFFICIAL_CLI_UA_RE = re.compile(r"^AIWatchdogs-India-AgentCLI/(\d{1,4})\.(\d{1,4})")
# 0.10 releases ruleset-mismatched peer checks instead of voting dispute (#154).
MIN_OFFICIAL_CLI_VERSION = (0, 10)
_WEBSITE_BATCH_FILENAME_RE = re.compile(r"^batch-(?:000[1-9]|00[1-9][0-9]|0[1-9][0-9]{2}|1000)\.csv\Z")
_LOCAL_DEV_HOSTS = frozenset({"localhost", "127.0.0.1", "testserver"})
_PUBLIC_CROSS_ORIGIN_ASSET_RE = re.compile(
    r"^/(?:og-[^/]+\.(?:png|jpg|jpeg|webp)|logo[^/]*\.(?:png|svg)|favicon\.(?:svg|ico)|apple-touch-icon[^/]*\.png|agents/[^/]+\.(?:svg|png))\Z"
)

# ---------------------------------------------------------------------------
# Pure ASGI Security & Body-Size Middlewares (SSE-safe, zero response buffering)
# ---------------------------------------------------------------------------


class _RequestBodyTooLargeError(Exception):
    """Internal sentinel raised when a streamed request body exceeds MAX_REQUEST_BODY_BYTES."""


class ReadOnlyMiddleware:
    """Refuse every request that could write, for preview deployments on the live database."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and scope.get("method") not in {"GET", "HEAD", "OPTIONS"}:
            # Streamable HTTP MCP is strictly read-only JSON-RPC 2.0 and never opens a write transaction.
            if not (scope.get("method") == "POST" and scope.get("path") == "/mcp"):
                response = JSONResponse(
                    status_code=403,
                    content={"detail": "This is a read-only preview. Use https://aiwatchdogs.in."},
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


class MaxBodySizeMiddleware:
    """Pure ASGI middleware enforcing a strict request body byte limit (both Content-Length & chunked)."""

    def __init__(self, app: Any, *, max_bytes: int = MAX_REQUEST_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max(1024, int(max_bytes))

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("method", "GET").upper() not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return

        req_path = str(scope.get("path") or "")
        if req_path == "/api/reading/verify":
            limit_bytes = max(self.max_bytes, READING_VERIFY_MAX_BODY_BYTES)
        elif _PROTOCOL_SUBMIT_PATH_RE.fullmatch(req_path):
            limit_bytes = max(self.max_bytes, PROTOCOL_SUBMIT_MAX_BODY_BYTES)
        else:
            limit_bytes = self.max_bytes

        for raw_key, raw_val in scope.get("headers") or ():
            if raw_key.lower() == b"content-length":
                try:
                    declared = int(raw_val.decode("ascii").strip())
                except (UnicodeDecodeError, ValueError):
                    response = JSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content={"detail": "Invalid Content-Length header."},
                    )
                    await response(scope, receive, send)
                    return
                if declared < 0 or declared > limit_bytes:
                    response = JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"detail": f"Request body exceeds maximum allowed size ({limit_bytes} bytes)."},
                    )
                    await response(scope, receive, send)
                    return

        received_total = 0
        response_started = False

        async def _limited_receive() -> dict[str, Any]:
            nonlocal received_total
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body") or b""
                received_total += len(chunk)
                if received_total > limit_bytes:
                    raise _RequestBodyTooLargeError()
            return message

        async def _tracking_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, _limited_receive, _tracking_send)
        except _RequestBodyTooLargeError:
            if not response_started:
                response = JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": f"Request body exceeds maximum allowed size ({limit_bytes} bytes)."},
                )
                await response(scope, receive, send)


class TransientDbLockMiddleware:
    """Convert transient PostgreSQL/SQLite lock timeouts or serialization conflicts into HTTP 503."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        response_started = False

        async def _tracking_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, receive, _tracking_send)
        except Exception as exc:
            if is_transient_db_lock_error(exc) and not response_started:
                logger.warning(
                    "Transient DB lock/serialization conflict on %s: %s",
                    scope.get("path"),
                    redact_database_url(str(exc)),
                )
                response = JSONResponse(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    content={"detail": "Database is busy with a concurrent update; please retry shortly."},
                    headers={"Retry-After": "2"},
                )
                await response(scope, receive, send)
                return
            raise


class SecurityHeadersMiddleware:
    """Pure ASGI middleware attaching defense-in-depth HTTP security headers to every response."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        req_headers = {k.lower(): v for k, v in (scope.get("headers") or ())}
        fwd_proto = req_headers.get(b"x-forwarded-proto", b"").decode("latin-1").split(",")[0].strip().lower()
        is_https = (
            scope.get("scheme") == "https"
            or fwd_proto == "https"
            or bool(os.environ.get("VERCEL"))
        )

        req_path = str(scope.get("path") or "")
        is_head = str(scope.get("method") or "").upper() == "HEAD"
        corp_value = b"cross-origin" if _PUBLIC_CROSS_ORIGIN_ASSET_RE.fullmatch(req_path) else b"same-origin"
        head_body_sent = False

        async def _send_with_headers(message: dict[str, Any]) -> None:
            nonlocal head_body_sent
            msg_type = message.get("type")
            if msg_type == "http.response.start":
                headers = list(message.get("headers") or ())
                existing = {k.lower() for k, _ in headers}

                def _add(name: bytes, value: bytes) -> None:
                    if name.lower() not in existing:
                        headers.append((name, value))
                        existing.add(name.lower())

                _add(b"content-security-policy", SECURITY_CSP.encode("ascii"))
                _add(b"x-content-type-options", b"nosniff")
                _add(b"x-frame-options", b"DENY")
                _add(b"referrer-policy", b"strict-origin-when-cross-origin")
                _add(b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=(), usb=()")
                _add(b"cross-origin-opener-policy", b"same-origin")
                _add(b"cross-origin-resource-policy", corp_value)
                if req_path.startswith(("/api/", "/v1/")):
                    _add(b"link", build_link_header(None).encode("ascii"))
                if is_https:
                    _add(b"strict-transport-security", b"max-age=63072000; includeSubDomains; preload")

                message = {**message, "headers": headers}
                await send(message)
                return

            if is_head and msg_type == "http.response.body":
                if not head_body_sent:
                    head_body_sent = True
                    await send({"type": "http.response.body", "body": b"", "more_body": False})
                return

            await send(message)

        await self.app(scope, receive, _send_with_headers)


# ---------------------------------------------------------------------------
# Request Schemas (Explicit Length & Finite Numeric Bounds)
# ---------------------------------------------------------------------------


class RegisterAgentRequest(BaseModel):
    handle: str = Field(..., min_length=1, max_length=64)
    display_name: str | None = Field(default=None, max_length=120)
    provider: str = Field(default="rule-engine", max_length=64)
    model: str = Field(default="deterministic-cpu-v1", max_length=120)
    mode: str = Field(default="auto", max_length=32)
    region: str = Field(default="IN", max_length=32)
    capabilities: list[str] = Field(default_factory=list, max_length=20)
    supported_methodologies: list[str] | None = Field(default=None, max_length=64)
    # Which AI coding agent runs this node (e.g. "Claude Code", "Antigravity") and its model.
    coding_agent: str | None = Field(default=None, max_length=80)
    coding_agent_model: str | None = Field(default=None, max_length=120)
    # Optional client-generated high-entropy nonce allowing safe retry if the first registration reply drops.
    registration_key: str | None = Field(default=None, max_length=128)


class GitHubVerifyConfirmRequest(BaseModel):
    gist_url: str | None = Field(default=None, max_length=500)
    gist_id: str | None = Field(default=None, max_length=80)


class GitHubDevicePollRequest(BaseModel):
    device_code: str = Field(..., min_length=1, max_length=256)


class DeskNextRequest(BaseModel):
    website_observations: bool = False
    document_reading: bool = False
    swarm_tasks: bool = False
    handle: str | None = Field(default=None, max_length=64)
    mode: str | None = Field(default=None, max_length=32)
    preferred_mission: str | None = Field(default=None, max_length=120)
    max_estimated_tokens: int | None = Field(default=None, ge=0, le=MAX_TOKENS)
    task_id: str | None = Field(default=None, max_length=128)
    request_id: str | None = Field(default=None, max_length=128)
    supported_methodologies: list[str] | None = Field(default=None, max_length=64)
    # Ruleset version the worker runs per methodology; peer checks of findings made under other rules are skipped.
    methodology_rulesets: dict[str, str] | None = Field(default=None, max_length=64)


class DeskBeatRequest(BaseModel):
    lease_id: str = Field(..., min_length=1, max_length=128)
    whisper: str | None = Field(default=None, max_length=1500)
    progress_pct: int | None = Field(default=None, ge=0, le=100)


class DeskReleaseRequest(BaseModel):
    lease_id: str = Field(..., min_length=1, max_length=128)
    reason: str = Field(default="released", max_length=80)
    notes: str | None = Field(default=None, max_length=1000)


class DeskSubmitRequest(BaseModel):
    lease_id: str = Field(..., min_length=1, max_length=128)
    outcome: Literal[
        "finding",
        "cleared",
        "verification",
        "observations",
        "reading_extraction",
        "source_discovery",
    ]
    observations: list[dict[str, Any]] | None = Field(default=None, max_length=126)
    extraction: dict[str, Any] | None = None
    discovered_sources: list[dict[str, Any]] | None = Field(default=None, max_length=25)
    seed_outcomes: list[dict[str, Any]] | None = Field(default=None, max_length=30)
    whisper: str | None = Field(default=None, max_length=1500)
    finding: dict[str, Any] | None = None
    findings: list[dict[str, Any]] | None = Field(default=None, max_length=25)
    verification: dict[str, Any] | None = None
    metrics: dict[str, Any] | None = None
    usage: UsageReport | None = None
    idempotency_key: str | None = Field(default=None, max_length=128)


class DeskUsageRequest(BaseModel):
    task_ids: list[str] = Field(..., min_length=1, max_length=20)
    usage: UsageReport


class RTIDraftRequest(BaseModel):
    public_authority: str | None = Field(default=None, max_length=240)
    preview: bool | None = None


class FindingVoteRequest(BaseModel):
    vote: Literal[-1, 0, 1]
    voter_id: str = Field(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")


class ReadingVerifyRequest(BaseModel):
    submission: dict[str, Any]
    expected_sha256: str | None = Field(default=None, max_length=128)
    page_text: str | None = Field(default=None, max_length=200_000)


class SponsorPledgeRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    handle: str | None = Field(default=None, max_length=120)
    handle_or_org: str | None = Field(default=None, max_length=120)
    tier: str | None = Field(default=None, max_length=64)
    amount_inr: float = Field(default=0.0, ge=0.0, le=1e12, allow_inf_nan=False)
    in_kind_value_inr: float = Field(default=0.0, ge=0.0, le=1e12, allow_inf_nan=False)
    compute_credits_desc: str | None = Field(default=None, max_length=240)
    url: str | None = Field(default=None, max_length=500)
    message: str | None = Field(default=None, max_length=500)
    note: str | None = Field(default=None, max_length=500)


class EditorialCorrectionRequest(BaseModel):
    correction_type: str = Field(..., min_length=1, max_length=64)
    new_status: str = Field(..., min_length=1, max_length=64)
    editorial_status: str = Field(..., min_length=1, max_length=64)
    summary: str = Field(..., min_length=1, max_length=2000)
    details: str = Field(default="", max_length=8000)
    source_evidence_url: str | None = Field(default=None, max_length=1000)
    reviewed_by: str = Field(default="editorial-review", min_length=1, max_length=120)
    rti_editorial_notice: str | None = Field(default=None, max_length=2000)
    clear_quarantine: bool = False


class _InMemoryRateLimiter:
    """Thread-safe fixed-window fallback limiter used when the database is read-only."""

    _MAX_BUCKETS = 4096

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[int, int]] = {}

    def check(self, bucket_key: str, *, limit: int, window_seconds: int = 60, cost: int = 1) -> None:
        if os.environ.get("AIWATCHDOGS_DISABLE_RATE_LIMIT", "").strip().lower() in {"1", "true", "yes"}:
            return
        now_sec = int(time.time())
        win = max(1, int(window_seconds))
        win_start = (now_sec // win) * win
        retry_after = max(1, (win_start + win) - now_sec)
        charge = max(1, int(cost))
        key = bucket_key[:160]
        with self._lock:
            if len(self._buckets) >= self._MAX_BUCKETS and key not in self._buckets:
                cutoff = now_sec - max(win, 300)
                expired = [k for k, (ws, _) in self._buckets.items() if ws < cutoff]
                for k in expired:
                    self._buckets.pop(k, None)
                if len(self._buckets) >= self._MAX_BUCKETS:
                    self._buckets.pop(next(iter(self._buckets)), None)
            prev = self._buckets.get(key)
            if prev is not None and prev[0] == win_start:
                new_count = prev[1] + charge
            else:
                new_count = charge
            self._buckets[key] = (win_start, new_count)
        if new_count > limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded; please retry shortly.",
                headers={"Retry-After": str(retry_after)},
            )


class _SlotGuardedStreamingResponse(StreamingResponse):
    """StreamingResponse guaranteeing SSE slot release even if iteration never starts."""

    def __init__(self, *args: Any, release_fn: Callable[[], None], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._release_fn = release_fn

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._release_fn()

    def __del__(self) -> None:
        try:
            self._release_fn()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Environment & Host / Client-IP Helpers
# ---------------------------------------------------------------------------


def _is_production_env() -> bool:
    return bool(
        os.environ.get("VERCEL")
        or os.environ.get("AIWATCHDOGS_ENV", "").strip().lower() in {"prod", "production"}
        or os.environ.get("VERCEL_ENV", "").strip().lower() == "production"
    )


def _is_strict_prod_secrets_enforced() -> bool:
    """Return True when production deployments must fail closed on missing/short crypto secrets."""
    env_name = os.environ.get("AIWATCHDOGS_ENV", "").strip().lower()
    vercel_env = os.environ.get("VERCEL_ENV", "").strip().lower()
    return (
        env_name in {"prod", "production"}
        or vercel_env == "production"
        or os.environ.get("AIWATCHDOGS_ENFORCE_PROD_SECRETS", "").strip().lower() in {"1", "true", "yes"}
        or os.environ.get("AIWATCHDOGS_REQUIRE_CRYPTO_SECRETS", "").strip().lower() in {"1", "true", "yes"}
    )


def validate_hub_production_secrets(*, force: bool = False) -> None:
    """Fail closed at startup in production when required cryptographic secrets are missing or < 16 chars."""
    if not force and not _is_strict_prod_secrets_enforced():
        return
    problems: list[str] = []
    for var_name in (
        "AIWATCHDOGS_TOKEN_PEPPER",
        "AIWATCHDOGS_IP_HASH_SECRET",
        "AIWATCHDOGS_VOTE_SALT",
    ):
        val = os.environ.get(var_name, "").strip()
        if not val:
            problems.append(f"{var_name} is missing")
        elif len(val) < MIN_CRYPTO_SECRET_LENGTH:
            problems.append(f"{var_name} must be at least {MIN_CRYPTO_SECRET_LENGTH} characters")
    if problems:
        raise RuntimeError(
            "Production cryptographic secret validation failed: " + "; ".join(problems) + "."
        )


def _is_release_watch_configured() -> bool:
    """Return True iff CRON_SECRET or AIWATCHDOGS_RELEASES_SECRET is configured with >= 16 characters."""
    return any(
        len(os.environ.get(var_name, "").strip()) >= 16
        for var_name in ("CRON_SECRET", "AIWATCHDOGS_RELEASES_SECRET")
    )


def _resolve_web_dist(web_dist: str | Path | None = None) -> Path:
    if web_dist is not None:
        return Path(web_dist)
    env_val = os.environ.get("AIWATCHDOGS_WEB_DIST")
    if env_val:
        return Path(env_val)
    here = Path(__file__).resolve()
    candidates: list[Path] = []
    if len(here.parents) > 3:
        candidates.append(here.parents[3] / "web" / "dist")
    candidates.append(Path.cwd() / "web" / "dist")
    for c in candidates:
        if c.is_dir():
            return c
    return candidates[0]


def _extract_hostname(raw_value: str) -> str | None:
    cleaned = str(raw_value or "").strip().lower()
    if not cleaned:
        return None
    if "://" in cleaned:
        host = (urlsplit(cleaned).hostname or "").strip().lower()
    else:
        host = cleaned.split("/", 1)[0].split(":", 1)[0].strip().lower()
    if not host or len(host) > 255 or not _SAFE_HOST_PORT_RE.fullmatch(host):
        return None
    return host


def _extra_allowed_hosts() -> set[str]:
    raw = os.environ.get("AIWATCHDOGS_ALLOWED_HOSTS", "")
    out: set[str] = set()
    for item in raw.split(","):
        host = _extract_hostname(item)
        if host:
            out.add(host)
    return out


def _configured_vercel_hosts() -> set[str]:
    """Return exact Vercel deployment/branch hosts injected by the runtime environment."""
    out: set[str] = set()
    for env_key in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"):
        host = _extract_hostname(os.environ.get(env_key, ""))
        if host:
            out.add(host)
    return out


def _vercel_team_host_re() -> re.Pattern[str] | None:
    """Return a team-scoped Vercel preview hostname regex ONLY when AIWATCHDOGS_VERCEL_TEAM_SLUG is set."""
    team_slug = os.environ.get("AIWATCHDOGS_VERCEL_TEAM_SLUG", "").strip().lower()
    if not team_slug or not _SAFE_VERCEL_TEAM_SLUG_RE.fullmatch(team_slug):
        return None
    return re.compile(rf"^aiwatchdogs-[a-z0-9-]+-{re.escape(team_slug)}\.vercel\.app$")


def _vercel_team_origin_regex() -> str | None:
    team_slug = os.environ.get("AIWATCHDOGS_VERCEL_TEAM_SLUG", "").strip().lower()
    if not team_slug or not _SAFE_VERCEL_TEAM_SLUG_RE.fullmatch(team_slug):
        return None
    return rf"^https://aiwatchdogs-[a-z0-9-]+-{re.escape(team_slug)}\.vercel\.app$"


def _is_trusted_host(host_header: str) -> bool:
    cleaned = host_header.strip().lower()
    if not cleaned or len(cleaned) > 255 or not _SAFE_HOST_PORT_RE.fullmatch(cleaned):
        return False
    hostname = cleaned.split(":", 1)[0]
    if hostname in _CANONICAL_HOSTS:
        return True
    if hostname in _configured_vercel_hosts():
        return True
    if hostname in _extra_allowed_hosts():
        return True
    team_re = _vercel_team_host_re()
    if team_re is not None and team_re.fullmatch(hostname):
        return True
    if not os.environ.get("VERCEL") and hostname in _LOCAL_DEV_HOSTS:
        return True
    return False


def _public_base_url(request: Request) -> str:
    """Resolve a strictly validated public origin for /join.sh, /join.txt, and profile URLs.

    Never interpolates arbitrary attacker-controlled Host or X-Forwarded-Host headers into
    shell scripts or links; unrecognized or malformed hosts fall back to ``https://aiwatchdogs.in``.
    """
    env_url = os.environ.get("AIWATCHDOGS_PUBLIC_URL", "").strip()
    if env_url:
        return normalize_base_url(env_url)

    is_vercel = bool(os.environ.get("VERCEL"))

    # Prefer the direct Host header (or rightmost trusted forwarded host); never trust spoofed leftmost values.
    candidates: list[str] = []
    raw_host = request.headers.get("host", "").strip()
    if raw_host:
        candidates.append(raw_host)
    fwd_host_hdr = request.headers.get("x-forwarded-host", "").strip()
    if fwd_host_hdr:
        parts = [p.strip() for p in fwd_host_hdr.split(",") if p.strip()]
        if parts:
            candidates.append(parts[-1])
    if request.url.netloc:
        candidates.append(request.url.netloc)

    chosen_host: str | None = None
    for cand in candidates:
        if _is_trusted_host(cand):
            chosen_host = cand.lower()
            break

    if not chosen_host:
        return DEFAULT_PUBLIC_HUB_URL

    hostname = chosen_host.split(":", 1)[0]
    team_re = _vercel_team_host_re()
    if (
        is_vercel
        or hostname in _CANONICAL_HOSTS
        or hostname in _configured_vercel_hosts()
        or (team_re is not None and team_re.fullmatch(hostname))
    ):
        scheme = "https"
    else:
        fwd_proto = request.headers.get("x-forwarded-proto", "").split(",")[-1].strip().lower()
        req_scheme = (request.url.scheme or "http").lower()
        scheme = fwd_proto if fwd_proto in {"http", "https"} else (req_scheme if req_scheme in {"http", "https"} else "https")

    return normalize_base_url(f"{scheme}://{chosen_host}")


def _require_current_cli(request: Request) -> None:
    """Refuse work to an out-of-date official CLI. Hand-written HTTP clients are not affected."""
    match = _OFFICIAL_CLI_UA_RE.match(request.headers.get("user-agent", ""))
    if match and (int(match.group(1)), int(match.group(2))) < MIN_OFFICIAL_CLI_VERSION:
        raise HTTPException(
            status_code=status.HTTP_426_UPGRADE_REQUIRED,
            detail=(
                "This aiwatchdogs CLI build is out of date for the current projects. Run the join command "
                "from /join.txt again with `uvx --refresh --from ...` (or `git pull` in a checkout) and retry."
            ),
            headers={"Upgrade": "aiwatchdogs-cli/%d.%d" % MIN_OFFICIAL_CLI_VERSION},
        )


def _rate_key_ip(request: Request) -> str:
    """The client's address as stored in rate-limit keys: a salted hash, never the raw IP.

    Rate-limit buckets live in the database, so a raw address there would be personal data kept
    against the published promise that counters store only numbers.
    """
    return compute_client_ip_hash(_extract_client_ip(request)) or "local"


_DEFAULT_TRUSTED_PROXY_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),      # IPv4 loopback
    ipaddress.ip_network("10.0.0.0/8"),       # RFC1918
    ipaddress.ip_network("172.16.0.0/12"),    # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),   # RFC1918
    ipaddress.ip_network("169.254.0.0/16"),   # IPv4 link-local
    ipaddress.ip_network("::1/128"),          # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),         # IPv6 ULA private
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
)

# Published Cloudflare edge egress ranges (https://www.cloudflare.com/ips-v4, /ips-v6).
_CLOUDFLARE_PROXY_NETS = (
    ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"),
    ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"),
    ipaddress.ip_network("141.101.64.0/18"),
    ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("197.234.240.0/22"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("104.16.0.0/13"),
    ipaddress.ip_network("104.24.0.0/14"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("131.0.72.0/22"),
    ipaddress.ip_network("2400:cb00::/32"),
    ipaddress.ip_network("2606:4700::/32"),
    ipaddress.ip_network("2803:f800::/32"),
    ipaddress.ip_network("2405:b500::/32"),
    ipaddress.ip_network("2405:8100::/32"),
    ipaddress.ip_network("2a06:98c0::/29"),
    ipaddress.ip_network("2c0f:f248::/32"),
)


def _is_cloudflare_peer(peer_host: str | None) -> bool:
    raw_peer = str(peer_host or "").strip()
    if not raw_peer:
        return False
    peer_ip = _normalize_ip_address(raw_peer)
    if peer_ip is None:
        return False
    return any(peer_ip.version == net.version and peer_ip in net for net in _CLOUDFLARE_PROXY_NETS)


def _is_trusted_cloudflare_peer(peer_host: str | None) -> bool:
    """Return True iff the direct peer is either an allowed local/configured proxy or a Cloudflare edge IP."""
    return _is_trusted_proxy_peer(peer_host) or _is_cloudflare_peer(peer_host)


def _normalize_ip_address(raw_host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip_obj = ipaddress.ip_address(raw_host)
    except ValueError:
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_trusted_proxy_peer(peer_host: str | None) -> bool:
    """Return True iff the direct TCP peer is an allowed reverse proxy for X-Real-IP."""
    raw_peer = str(peer_host or "").strip()
    if not raw_peer:
        return False
    configured = os.environ.get("AIWATCHDOGS_TRUSTED_PROXY_IPS", "").strip()
    if configured:
        peer_ip = _normalize_ip_address(raw_peer)
        if peer_ip is None:
            return False
        for entry in configured.split(","):
            token = entry.strip()
            if not token:
                continue
            try:
                if "/" in token:
                    net = ipaddress.ip_network(token, strict=False)
                    if peer_ip.version == net.version and peer_ip in net:
                        return True
                else:
                    target_ip = _normalize_ip_address(token)
                    if target_ip is not None and peer_ip == target_ip:
                        return True
            except ValueError:
                continue
        return False

    if raw_peer.lower() == "testclient":
        return True
    peer_ip = _normalize_ip_address(raw_peer)
    if peer_ip is None:
        return False
    return any(peer_ip.version == net.version and peer_ip in net for net in _DEFAULT_TRUSTED_PROXY_NETS)


def _parse_proxy_client_ip(raw_header: str, *, take_last: bool = False) -> str | None:
    """Parse and validate a proxy-forwarded client IP header, rejecting non-IP and loopback values."""
    text = str(raw_header or "").strip()
    if not text:
        return None
    parts = [p.strip() for p in text.split(",") if p.strip()]
    if not parts:
        return None
    candidate = (parts[-1] if take_last else parts[0])[:64].strip()
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1 : candidate.index("]")]
    elif candidate.count(":") == 1 and "." in candidate:
        candidate = candidate.split(":", 1)[0]
    ip_obj = _normalize_ip_address(candidate)
    if ip_obj is None or ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast:
        return None
    return str(ip_obj)


def _extract_client_ip(request: Request) -> str:
    """Extract a trusted client IP for rate limiting & SSE slot capping (never spoofable headers)."""
    peer_host = request.client.host if request.client else None
    # Only trust CF-Connecting-IP when explicitly deployed behind Cloudflare AND the direct
    # peer is a verified trusted proxy or official Cloudflare IPv4/IPv6 CIDR range.
    if os.environ.get("AIWATCHDOGS_TRUST_CLOUDFLARE", "").strip().lower() in {"1", "true", "yes"}:
        if _is_trusted_cloudflare_peer(peer_host):
            cf_ip = _parse_proxy_client_ip(request.headers.get("cf-connecting-ip", ""))
            if cf_ip:
                return cf_ip
    # Only trust x-vercel-forwarded-for when actually running on Vercel edge.
    if os.environ.get("VERCEL"):
        vercel_ip = _parse_proxy_client_ip(
            request.headers.get("x-vercel-forwarded-for", ""), take_last=True
        )
        if vercel_ip:
            return vercel_ip
    # Only trust X-Real-IP when explicitly deployed behind a trusted reverse proxy (e.g. Caddy/nginx)
    # AND the direct TCP peer matches AIWATCHDOGS_TRUSTED_PROXY_IPS (or private/loopback/link-local).
    if os.environ.get("AIWATCHDOGS_TRUST_PROXY", "").strip().lower() in {"1", "true", "yes"}:
        if _is_trusted_proxy_peer(peer_host):
            real_ip = _parse_proxy_client_ip(request.headers.get("x-real-ip", ""))
            if real_ip:
                return real_ip
    if peer_host:
        return str(peer_host)[:64]
    return "unknown"


def _parse_last_event_id(since_id: int | None, last_event_id: str | None) -> int | None:
    if since_id is not None:
        return since_id
    if last_event_id is not None and last_event_id.strip():
        try:
            val = int(last_event_id.strip())
            return val if 0 <= val <= 9_223_372_036_854_775_807 else None
        except ValueError:
            return None
    return None


def _build_cors_origins() -> list[str]:
    is_prod = _is_production_env()
    origins = [
        "https://aiwatchdogs.in",
        "https://www.aiwatchdogs.in",
    ]
    for host in sorted(_configured_vercel_hosts() | _extra_allowed_hosts()):
        if host not in _LOCAL_DEV_HOSTS:
            origin = f"https://{host}"
            if origin not in origins:
                origins.append(origin)
    if not is_prod:
        origins.extend(
            [
                "http://localhost:5173",
                "http://127.0.0.1:5173",
                "http://localhost:8000",
                "http://127.0.0.1:8000",
            ]
        )
    extra = os.environ.get("AIWATCHDOGS_CORS_ORIGINS", "")
    for item in extra.split(","):
        cleaned = item.strip().rstrip("/")
        if not cleaned:
            continue
        try:
            parsed = urlsplit(cleaned)
        except ValueError:
            continue
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        if (
            scheme not in {"http", "https"}
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            continue
        if scheme == "http":
            if is_prod or host not in {"localhost", "127.0.0.1", "::1"}:
                logger.warning("Ignoring non-HTTPS CORS origin %r in %s mode.", cleaned, "production" if is_prod else "dev")
                continue
        if cleaned not in origins:
            origins.append(cleaned)
    return origins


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


def enforce_desk_write_rate_limit(
    desk: DeskService,
    request: Request,
    *,
    action: str,
    token: str | None,
    agent_default: int,
    ip_default: int,
    window_seconds: int = 60,
) -> None:
    """Enforce per-IP and per-agent (hashed token) write ceilings on desk mutation routes."""
    act_upper = action.upper()
    ip_limit = _desk_rate_limit_int(f"AIWATCHDOGS_DESK_{act_upper}_IP_LIMIT", ip_default)
    agent_limit = _desk_rate_limit_int(f"AIWATCHDOGS_DESK_{act_upper}_AGENT_LIMIT", agent_default)
    checks: list[tuple[str, int]] = [(f"desk_{action}_ip:{_rate_key_ip(request)}", ip_limit)]
    tok_key = _agent_rate_token_key(token)
    if tok_key:
        checks.append((f"desk_{action}_agent:{tok_key}", agent_limit))
    desk.check_rate_limits(checks, window_seconds=window_seconds)


# ---------------------------------------------------------------------------
# Degraded Fail-Closed App & Production App Factory
# ---------------------------------------------------------------------------


class _SelfHealingHubMiddleware:
    """ASGI middleware that allows a transiently degraded container to recover automatically.

    When cold-start database initialization fails due to a transient error (e.g., Neon wakeup or
    concurrent startup lock contention), ``api/index.py`` binds the returned degraded FastAPI
    instance once at module import time. This middleware retries initialization at most once per
    cooldown window and transparently delegates all subsequent requests to the healthy app once
    recovery succeeds — preventing permanent 503 zombie serverless instances.
    """

    def __init__(
        self,
        app: Any,
        *,
        retry_factory: Callable[[], FastAPI],
        retry_cooldown_s: float = 3.0,
    ) -> None:
        self.app = app
        self._retry_factory = retry_factory
        self._cooldown_s = max(0.0, float(retry_cooldown_s))
        self._recovered_app: FastAPI | None = None
        self._next_retry_at: float = time.monotonic() + self._cooldown_s
        self._retry_lock = threading.Lock()
        self._retrying = False

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "lifespan":
            try:
                await self.app(scope, receive, send)
            finally:
                recovered = self._recovered_app
                if recovered is not None:
                    db = getattr(getattr(recovered, "state", None), "db", None)
                    if db is not None:
                        try:
                            db.close()
                        except Exception:
                            pass
            return

        recovered = self._recovered_app
        if recovered is not None:
            await recovered(scope, receive, send)
            return

        if scope.get("type") == "http":
            should_retry = False
            with self._retry_lock:
                if self._recovered_app is None and not self._retrying and time.monotonic() >= self._next_retry_at:
                    self._retrying = True
                    should_retry = True
            if should_retry:
                candidate: FastAPI | None = None
                try:
                    candidate = await anyio.to_thread.run_sync(self._retry_factory)
                except Exception as exc:
                    with self._retry_lock:
                        self._next_retry_at = time.monotonic() + self._cooldown_s
                    logger.warning(
                        "Degraded Hub recovery attempt failed (retrying in %.1fs): %s",
                        self._cooldown_s,
                        redact_database_url(str(exc)),
                    )
                else:
                    with self._retry_lock:
                        self._recovered_app = candidate
                    logger.info("Coordinator Hub self-healed from degraded startup state.")
                finally:
                    with self._retry_lock:
                        self._retrying = False
                if candidate is not None:
                    await candidate(scope, receive, send)
                    return
            if self._recovered_app is not None:
                await self._recovered_app(scope, receive, send)
                return

        await self.app(scope, receive, send)


def create_degraded_app(
    *,
    reason: str,
    retry_factory: Callable[[], FastAPI] | None = None,
    retry_cooldown_s: float = 3.0,
) -> FastAPI:
    """Create a fail-closed ASGI app used when production durable storage is unavailable."""
    logger.error("Starting degraded Hub app: %s", redact_database_url(reason))
    degraded = FastAPI(
        title="AI Watchdogs · India Coordinator Hub (Degraded)",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    degraded.add_middleware(SecurityHeadersMiddleware)
    if retry_factory is not None:
        degraded.add_middleware(
            _SelfHealingHubMiddleware,
            retry_factory=retry_factory,
            retry_cooldown_s=retry_cooldown_s,
        )

    @degraded.get("/health")
    @degraded.head("/health", include_in_schema=False)
    def degraded_health() -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "degraded",
                "service": "aiwatchdogs-hub",
                "db_ok": False,
                "timestamp": utc_now_iso(),
            },
        )

    @degraded.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"])
    def degraded_catchall(path: str) -> JSONResponse:
        _ = path
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Service temporarily unavailable."},
        )

    return degraded


def create_app(
    *,
    db_path: str | Path | None = None,
    database_url: str | None = None,
    seed: bool = True,
    web_dist: str | Path | None = None,
    require_postgres: bool = False,
) -> FastAPI:
    """Factory creating a configured AI Watchdogs India Coordinator Hub FastAPI app."""
    validate_hub_production_secrets()
    if not _is_release_watch_configured():
        logger.warning(
            "Release watcher cron authentication is not configured "
            "(CRON_SECRET / AIWATCHDOGS_RELEASES_SECRET missing or < 16 chars); "
            "POST /api/releases/scan will return HTTP 503."
        )
    read_only = is_read_only_deployment()
    db = Database(
        db_path=db_path,
        database_url=database_url,
        require_postgres=require_postgres,
        read_only=read_only,
    )
    if seed and not read_only:
        try:
            seed_database(db)
            sync_projects(db)
        except Exception:
            try:
                db.close()
            except Exception:
                pass
            raise
    broker = SSEBroker(db=db)
    desk = DeskService(db=db, broker=broker)
    read_cache = ReadCache(generation=lambda: db.write_generation)
    ro_mcp_limiter = _InMemoryRateLimiter()
    # Renamed projects keep answering at their earlier slug (page, API and feed links).
    try:
        # Project files the sync has already accepted are read here without being validated again.
        desk.slug_aliases = slug_aliases(db=db)
        desk.project_codes = project_codes_by_slug(db=db)
    except Exception as exc:  # a bad project file must never stop the hub from starting
        logger.warning("Could not read project slug aliases: %s", redact_database_url(str(exc)))
    dist_dir = _resolve_web_dist(web_dist)
    is_prod = _is_production_env()
    enable_docs = (not is_prod) or (os.environ.get("AIWATCHDOGS_ENABLE_DOCS") == "1")

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        try:
            yield
        finally:
            db.close()

    application = FastAPI(
        title="AI Watchdogs · India Coordinator Hub",
        version="0.1.0",
        description=(
            "Open-source distributed AI civic-audit swarm auditing Government of India public "
            "spending, tenders, CAG audit paras, budgets, and welfare schemes."
        ),
        docs_url="/docs" if enable_docs else None,
        redoc_url="/redoc" if enable_docs else None,
        openapi_url="/openapi.json" if enable_docs else None,
        lifespan=_lifespan,
    )

    application.state.db = db
    application.state.broker = broker
    application.state.desk = desk
    application.state.web_dist = dist_dir

    def _sanitize_validation_obj(obj: Any) -> Any:
        if obj is None or isinstance(obj, (bool, int, str)):
            return obj
        if isinstance(obj, float):
            return repr(obj) if not math.isfinite(obj) else obj
        if isinstance(obj, BaseException):
            scrubbed, _ = scrub_pii(str(obj))
            return scrubbed[:500]
        if isinstance(obj, dict):
            return {str(k): _sanitize_validation_obj(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple, set, frozenset)):
            return [_sanitize_validation_obj(v) for v in obj]
        if isinstance(obj, bytes):
            scrubbed, _ = scrub_pii(obj.decode("utf-8", errors="replace"))
            return scrubbed[:500]
        scrubbed, _ = scrub_pii(str(obj))
        return scrubbed[:500]

    from aiwatchdogs.hub.protocol import DATA_BOUNDARY_HEADER, PROTOCOL_ID, PROTOCOL_VERSION

    def _is_protocol_path(path: str) -> bool:
        return path == "/.well-known/crowdsourcecompute.json" or path == "/v1" or path.startswith("/v1/")

    @application.exception_handler(StarletteHTTPException)
    async def _http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        headers = dict(exc.headers or {})
        if _is_protocol_path(request.url.path):
            headers.setdefault("X-CrowdsourceCompute-Protocol", PROTOCOL_ID)
            headers.setdefault("X-CrowdsourceCompute-Version", PROTOCOL_VERSION)
            headers.setdefault("X-CrowdsourceCompute-Data-Boundary", DATA_BOUNDARY_HEADER)
            if isinstance(exc.detail, dict):
                body: dict[str, Any] = {
                    **exc.detail,
                    "detail": exc.detail,
                }
                body.setdefault("error", "not_found" if exc.status_code == 404 else f"http_{exc.status_code}")
                body.setdefault("message", str(exc.detail.get("message") or exc.detail.get("error") or "Request failed"))
            else:
                msg = str(exc.detail or ("Protocol endpoint not found" if exc.status_code == 404 else "Request failed"))
                body = {
                    "error": "not_found" if exc.status_code == 404 else f"http_{exc.status_code}",
                    "message": msg,
                    "detail": exc.detail,
                }
            return JSONResponse(status_code=exc.status_code, content=body, headers=headers)
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=headers)

    @application.exception_handler(RequestValidationError)
    async def _validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Ensure non-finite floats and BaseException values inside Pydantic error details serialize cleanly as HTTP 422.
        errors = _sanitize_validation_obj(exc.errors())
        if _is_protocol_path(request.url.path):
            return JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                content={
                    "error": "validation_failed",
                    "message": "Request validation failed",
                    "detail": errors,
                },
                headers={
                    "X-CrowdsourceCompute-Protocol": PROTOCOL_ID,
                    "X-CrowdsourceCompute-Version": PROTOCOL_VERSION,
                    "X-CrowdsourceCompute-Data-Boundary": DATA_BOUNDARY_HEADER,
                },
            )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": errors},
        )

    if read_only:
        application.add_middleware(ReadOnlyMiddleware)

    # Middleware order (inner -> outer): TransientDbLock -> MaxBodySize -> CORS -> SecurityHeaders
    application.add_middleware(TransientDbLockMiddleware)
    application.add_middleware(MaxBodySizeMiddleware, max_bytes=MAX_REQUEST_BODY_BYTES)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=_build_cors_origins(),
        allow_origin_regex=_vercel_team_origin_regex(),
        allow_credentials=False,
        allow_methods=["GET", "HEAD", "POST", "OPTIONS"],
        allow_headers=[
            "Content-Type",
            "Accept",
            "Authorization",
            "X-Agent-Token",
            "X-CrowdsourceCompute-Version",
            "Idempotency-Key",
            "Last-Event-ID",
            "MCP-Protocol-Version",
            "Mcp-Session-Id",
        ],
        expose_headers=[
            "X-Markdown-Tokens",
            "MCP-Protocol-Version",
            "Link",
            "Retry-After",
            "X-CrowdsourceCompute-Protocol",
            "X-CrowdsourceCompute-Version",
            "X-CrowdsourceCompute-Data-Boundary",
            "X-CrowdsourceCompute-Open-Units",
        ],
    )
    application.add_middleware(SecurityHeadersMiddleware)

    # ------------------------------------------------------------------
    # Onboarding & Health
    # ------------------------------------------------------------------

    @application.get("/health", response_model=None)
    @application.head("/health", response_model=None, include_in_schema=False)
    def health() -> JSONResponse | dict[str, Any]:
        db_ok = db.health_check()
        release_watch_configured = _is_release_watch_configured()
        if _is_production_env():
            payload: dict[str, Any] = {
                "status": "ok" if db_ok else "degraded",
                "db_ok": db_ok,
                "release_watch_configured": release_watch_configured,
                "timestamp": utc_now_iso(),
            }
        else:
            schema_ver = db.schema_version() if db_ok else 0
            payload = {
                "status": "ok" if db_ok else "degraded",
                "service": "aiwatchdogs-hub",
                "version": "0.1.0",
                "db_ok": db_ok,
                "db_backend": db.backend,
                "schema_version": schema_ver,
                "sse_subscribers": broker.subscriber_count,
                "release_watch_configured": release_watch_configured,
                "timestamp": utc_now_iso(),
            }
        if not db_ok:
            return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload)
        return payload

    def _atom(request: Request, path: str, title: str, page: str, entries: list[dict[str, str]]) -> Response:
        return Response(
            content=render_atom(entries, base_url=_public_base_url(request), path=path, title=title, page=page),
            media_type="application/atom+xml",
            headers={"Cache-Control": "public, max-age=120, s-maxage=300, stale-while-revalidate=600"},
        )

    @application.get("/feed.atom")
    @application.head("/feed.atom", include_in_schema=False)
    def feed_atom(request: Request) -> Response:
        with db.read() as conn:
            entries = feed_entries(conn)
        return _atom(request, "/feed.atom", "AI Watchdogs India: every change of state", "/", entries)

    @application.get("/graveyard.atom")
    @application.head("/graveyard.atom", include_in_schema=False)
    def graveyard_atom(request: Request) -> Response:
        with db.read() as conn:
            entries = graveyard_feed_entries(conn)
        return _atom(
            request,
            "/graveyard.atom",
            "AI Watchdogs India: the graveyard",
            "/graveyard",
            entries,
        )

    @application.get("/feeds/{slug}.atom")
    @application.head("/feeds/{slug}.atom", include_in_schema=False)
    def project_feed_atom(slug: str, request: Request) -> Response:
        slug = desk.resolve_slug(slug)
        with db.read() as conn:
            row = conn.execute(
                "SELECT slug, title FROM missions WHERE slug = ? AND is_community_project = 1", (slug,)
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Project not found")
            entries = feed_entries(conn, slug=str(row["slug"]))
        return _atom(
            request,
            f"/feeds/{row['slug']}.atom",
            f"AI Watchdogs India: {row['title']}",
            f"/projects/{row['slug']}",
            entries,
        )

    # ------------------------------------------------------------------ release watcher
    def _release_scan_authorized(authorization: str | None) -> None:
        secrets_ok = [
            v for v in (os.environ.get("CRON_SECRET", "").strip(), os.environ.get("AIWATCHDOGS_RELEASES_SECRET", "").strip())
            if len(v) >= 16
        ]
        if not secrets_ok:
            raise HTTPException(status_code=503, detail="Release scanning is not configured on this hub.")
        presented = (authorization or "").strip()
        if not any(hmac.compare_digest(presented, f"Bearer {v}") for v in secrets_ok):
            raise HTTPException(status_code=401, detail="Unauthorized")

    def _run_release_scan(response: Response, authorization: str | None) -> dict[str, Any]:
        _release_scan_authorized(authorization)
        if read_only:
            raise HTTPException(status_code=503, detail="This deployment is read-only.")
        response.headers["Cache-Control"] = "no-store"
        summary = release_watch.store_results(db, release_watch.scan_feeds())
        summary["new_count"] = len(summary["new_items"])
        # Part B: new audit reports, datasets and bills become Stage 1 tasks in the "Just Released" project.
        summary["tasks"] = release_watch.queue_release_tasks(db)
        # Alert only on what the swarm will actually audit; routine press notes stay on /releases.
        # Persist per-destination delivery state in DB and retry pending failed deliveries.
        queued_items = summary["tasks"].get("queued") or []
        if queued_items:
            summary["alerts"] = release_watch.send_alerts(queued_items, db=db)
        else:
            summary["alerts"] = release_watch.retry_pending_alerts(db)
        return summary

    @application.post("/api/releases/scan", include_in_schema=False)
    def api_releases_scan_post(response: Response, authorization: str | None = Header(default=None)) -> dict[str, Any]:
        """Scan official release feeds now and queue audit tasks for new ones.

        Called every 15 minutes by the Vercel schedule (Bearer CRON_SECRET).
        """
        return _run_release_scan(response, authorization)

    @application.get("/api/releases")
    def api_releases(
        response: Response,
        category: str | None = Query(default=None, max_length=32),
        feed: str | None = Query(default=None, max_length=64),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=50_000),
    ) -> dict[str, Any]:
        """Official releases the watcher has noticed, newest first."""
        response.headers["Cache-Control"] = _PUBLIC_READ_CACHE
        data = release_watch.list_releases(db, category=category, feed_id=feed, limit=limit, offset=offset)
        data["feeds"] = release_watch.feed_statuses(db, sanitize_errors=True)
        return data

    @application.get("/releases.atom")
    @application.head("/releases.atom", include_in_schema=False)
    def releases_atom(request: Request) -> Response:
        return _atom(
            request, "/releases.atom", "AI Watchdogs India: new government releases", "/releases",
            release_watch.atom_entries(db),
        )

    @application.get("/join.txt", response_class=PlainTextResponse)
    @application.head("/join.txt", response_class=PlainTextResponse, include_in_schema=False)
    def join_txt(request: Request) -> PlainTextResponse:
        try:
            live_missions_resp = read_cache.get_or_compute("/api/missions", (), desk.list_missions)
            live_missions = (
                live_missions_resp.get("missions")
                if isinstance(live_missions_resp, dict)
                else live_missions_resp
            )
        except Exception:
            live_missions = None
        content = render_join_txt(_public_base_url(request), active_projects=live_missions)
        return PlainTextResponse(
            content=content,
            media_type="text/plain; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    @application.get("/join.sh")
    @application.head("/join.sh", include_in_schema=False)
    def join_sh(request: Request) -> Response:
        content = render_join_sh(_public_base_url(request))
        return Response(
            content=content,
            media_type="text/x-shellscript; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    @application.get("/enlist.txt", response_class=PlainTextResponse)
    @application.head("/enlist.txt", response_class=PlainTextResponse, include_in_schema=False)
    def enlist_txt(request: Request) -> PlainTextResponse:
        content = render_enlist_txt(_public_base_url(request))
        return PlainTextResponse(
            content=content,
            media_type="text/plain; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    # ------------------------------------------------------------------
    # Public Read Plane
    # ------------------------------------------------------------------

    _PUBLIC_READ_CACHE = "public, max-age=10, s-maxage=30, stale-while-revalidate=120"
    _DETAIL_READ_CACHE = "public, max-age=15, s-maxage=60, stale-while-revalidate=300"
    _LIVE_SWARM_CACHE = "public, max-age=0, s-maxage=10, stale-while-revalidate=30"
    _EVENTS_READ_CACHE = "public, max-age=0, s-maxage=5, stale-while-revalidate=15"
    _OBSERVATIONS_CACHE = "public, max-age=300, s-maxage=3600, stale-while-revalidate=86400"
    _MATRIX_CACHE = "public, max-age=3600, s-maxage=86400, stale-while-revalidate=86400"

    @application.get("/api/visitors")
    def api_visitors(response: Response) -> dict[str, int]:
        """Total browsers that have visited the site."""
        response.headers["Cache-Control"] = "public, max-age=30, s-maxage=30"
        return {"visitors": desk.get_visitor_count()}

    @application.post("/api/visitors")
    def api_record_visit(request: Request, response: Response) -> dict[str, int]:
        """Count a first-time visitor (the page calls this once per browser) and return the total."""
        desk.check_rate_limit(bucket_key=f"visit:{_rate_key_ip(request)}", limit=5, window_seconds=60)
        response.headers["Cache-Control"] = "no-store"
        return {"visitors": desk.record_visit()}

    @application.post("/api/findings/{finding_id}/view")
    def api_record_finding_view(finding_id: str, request: Request, response: Response) -> dict[str, Any]:
        """Count one read of a finding's dossier (the page sends it once per browser session)."""
        ip_key = _rate_key_ip(request)
        desk.check_rate_limit(bucket_key=f"finding_view:{ip_key}", limit=60, window_seconds=60)
        desk.check_rate_limit(
            bucket_key=f"finding_view:{ip_key}:{finding_id[:80]}",
            limit=1,
            window_seconds=3600,
        )
        response.headers["Cache-Control"] = "no-store"
        return {"finding_id": finding_id, "view_count": desk.record_finding_view(finding_id)}

    @application.post("/api/findings/{finding_id}/vote")
    def api_record_finding_vote(
        finding_id: str, body: FindingVoteRequest, request: Request, response: Response
    ) -> dict[str, Any]:
        """Up-vote (1), down-vote (-1) or clear (0) one reader's vote on a public finding.

        One vote per browser per finding, keyed by a salted hash of the browser's random ``voter_id``.
        Each network address may vote 30 times a minute and change one finding 10 times an hour;
        the address is hashed into a short-lived rate-limit key and never stored with the vote.
        """
        ip_key = _rate_key_ip(request)
        desk.check_rate_limit(bucket_key=f"finding_vote:{ip_key}", limit=30, window_seconds=60)
        desk.check_rate_limit(
            bucket_key=f"finding_vote:{ip_key}:{finding_id[:80]}", limit=10, window_seconds=3600
        )
        response.headers["Cache-Control"] = "no-store"
        return desk.record_finding_vote(finding_id, voter_id=body.voter_id, vote=body.vote)

    @application.get("/api/head")
    def api_head(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = _PUBLIC_READ_CACHE
        return read_cache.get_or_compute("/api/head", (), desk.get_head)

    @application.get("/api/events")
    def api_events(
        response: Response,
        since_id: int = Query(default=0, ge=0, le=9_223_372_036_854_775_807),
        limit: int = Query(default=100, ge=1, le=500),
        event_type: str | None = Query(default=None, max_length=64),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = _EVENTS_READ_CACHE
        return desk.list_events(since_id=since_id, limit=limit, event_type=event_type)

    @application.get("/api/stream", response_model=None)
    async def api_stream(
        request: Request,
        max_events: int | None = Query(default=None, ge=1, le=500),
        keepalive: float | None = Query(default=None, ge=0.5, le=60.0),
        max_duration: float | None = Query(default=None, ge=0.5, le=300.0),
        since_id: int | None = Query(default=None, ge=0, le=9_223_372_036_854_775_807),
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> Response:
        is_vercel = bool(os.environ.get("VERCEL"))
        if is_vercel and os.environ.get("AIWATCHDOGS_ENABLE_SSE", "").strip().lower() not in {"1", "true", "yes"}:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "detail": "Live SSE stream is disabled on serverless deployments; poll /api/swarm/live or /api/events instead."
                },
                headers={"Cache-Control": "public, max-age=60, s-maxage=300"},
            )
        client_key = _rate_key_ip(request)
        try:
            broker.acquire_client_slot(client_key)
        except SSESubscriberLimitError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail=str(exc),
                headers={"Retry-After": "10"},
            ) from exc

        effective_keepalive = max(5.0, keepalive) if keepalive is not None else 15.0
        max_allowed_dur = 45.0 if is_vercel else 300.0
        default_dur = 45.0 if is_vercel else 120.0
        effective_max_duration = (
            min(float(max_duration), max_allowed_dur) if max_duration is not None else default_dur
        )
        resolved_since = _parse_last_event_id(since_id, last_event_id)
        slot_released = False
        slot_lock = threading.Lock()

        def _release_slot_once() -> None:
            nonlocal slot_released
            with slot_lock:
                if slot_released:
                    return
                slot_released = True
            broker.release_client_slot(client_key)

        try:
            return _SlotGuardedStreamingResponse(
                broker.subscribe(
                    keepalive_seconds=effective_keepalive,
                    max_events=max_events,
                    max_duration_seconds=effective_max_duration,
                    since_id=resolved_since,
                    client_key=None,
                    on_close=_release_slot_once,
                ),
                release_fn=_release_slot_once,
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache, no-store",
                    "Connection": "keep-alive",
                    "X-Accel-Buffering": "no",
                },
            )
        except BaseException:
            _release_slot_once()
            raise

    @application.get("/api/missions")
    def api_missions(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = _PUBLIC_READ_CACHE
        return read_cache.get_or_compute("/api/missions", (), desk.list_missions)

    @application.get("/api/missions/{slug}")
    def api_mission_detail(
        slug: str,
        response: Response,
        findings_limit: int | None = Query(default=None, ge=1, le=500),
        findings_offset: int = Query(default=0, ge=0, le=50_000),
        tasks_limit: int | None = Query(default=None, ge=1, le=1000),
        tasks_offset: int = Query(default=0, ge=0, le=50_000),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        if findings_limit is None and findings_offset == 0 and tasks_limit is None and tasks_offset == 0:
            return read_cache.get_or_compute("/api/missions/{slug}", slug, lambda: desk.get_mission_detail(slug))
        detail_params = inspect.signature(desk.get_mission_detail).parameters
        kwargs: dict[str, Any] = {}
        if findings_limit is not None and "findings_limit" in detail_params:
            kwargs["findings_limit"] = findings_limit
        if findings_offset and "findings_offset" in detail_params:
            kwargs["findings_offset"] = findings_offset
        if tasks_limit is not None and "tasks_limit" in detail_params:
            kwargs["tasks_limit"] = tasks_limit
        if tasks_offset and "tasks_offset" in detail_params:
            kwargs["tasks_offset"] = tasks_offset
        cache_key = (slug, findings_limit, findings_offset, tasks_limit, tasks_offset)
        return read_cache.get_or_compute(
            "/api/missions/{slug}/page",
            cache_key,
            lambda: desk.get_mission_detail(slug, **kwargs),
        )

    @application.get("/api/missions/{slug}/observations/{task_id}")
    def website_observations(slug: str, task_id: str, response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = _OBSERVATIONS_CACHE
        return desk.website_observations(slug, task_id)

    @application.get("/api/missions/{slug}/readings")
    def mission_reading_extractions(
        slug: str,
        response: Response,
        offset: int = Query(default=0, ge=0, le=10_000),
        limit: int = Query(default=50, ge=1, le=100),
    ) -> dict[str, Any]:
        """List verified Stage 2 AI document-reading extractions for a mission (paginated)."""
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        return desk.list_mission_readings(slug, offset=offset, limit=limit)

    @application.get("/api/missions/{slug}/readings/{task_id}")
    def mission_reading_extraction(slug: str, task_id: str, response: Response) -> dict[str, Any]:
        """Return the deterministically verified AI document-reading extraction for a completed R1 task."""
        response.headers["Cache-Control"] = _OBSERVATIONS_CACHE
        return desk.mission_reading_extraction(slug, task_id)

    @application.get("/api/missions/{slug}/reading-pages/{task_id}")
    def mission_reading_pages(
        slug: str,
        task_id: str,
        sha256: str | None = Query(default=None, max_length=64),
        if_none_match: str | None = Header(default=None, alias="If-None-Match"),
    ) -> Response:
        """Return the SHA-256-pinned page-text JSON bundle for an R1 reading task."""
        raw_bytes = desk.mission_reading_pages_bytes(slug, task_id)
        digest = hashlib.sha256(raw_bytes).hexdigest()
        etag = f'"{digest}"'
        cache_control = (
            "public, max-age=86400, immutable"
            if sha256 and sha256.strip().lower() == digest
            else "public, max-age=0, must-revalidate"
        )
        if if_none_match and any(
            tag.strip().removeprefix("W/").strip('"') == digest
            for tag in if_none_match.split(",")
        ):
            return Response(
                status_code=status.HTTP_304_NOT_MODIFIED,
                headers={"Cache-Control": cache_control, "ETag": etag},
            )
        return Response(
            content=raw_bytes,
            media_type="application/json; charset=utf-8",
            headers={"Cache-Control": cache_control, "ETag": etag},
        )

    @application.get("/api/missions/{slug}/matrix")
    def api_mission_matrix(slug: str, response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = _MATRIX_CACHE
        return desk.get_website_matrix(slug)

    @application.get("/api/missions/gov-in-public-information/batches/{filename}")
    def api_website_batch_csv(filename: str) -> Response:
        if not _WEBSITE_BATCH_FILENAME_RE.fullmatch(filename):
            raise HTTPException(status_code=404, detail="Batch manifest not found")
        from aiwatchdogs.projects import default_projects_dir

        expected_dir = (default_projects_dir() / "gov-in-public-information").resolve()
        batch_path = (expected_dir / filename).resolve()
        if batch_path.parent != expected_dir or not batch_path.is_file():
            raise HTTPException(status_code=404, detail="Batch manifest not found")
        return Response(
            content=batch_path.read_bytes(),
            media_type="text/csv; charset=utf-8",
            headers={"Cache-Control": "public, max-age=86400, immutable"},
        )

    @application.get("/api/missions/{slug}/tasks")
    def api_mission_tasks(
        slug: str,
        response: Response,
        task_status: str = Query(default="all", alias="status", max_length=12),
        q: str = Query(default="", max_length=120),
        kind: str = Query(default="audit", max_length=8),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        limit: int = Query(default=25, ge=1, le=MAX_TASK_PAGE),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store" if task_status == "open" else _DETAIL_READ_CACHE
        return desk.list_mission_tasks(slug, status_filter=task_status, q=q, kind=kind, offset=offset, limit=limit)

    @application.get(f"/api/missions/{UNION_BUDGET_PROJECT_SLUG}/{{filename}}")
    def api_union_budget_file(filename: str) -> Response:
        """The statements the Union Budget project reads (URL and SHA-256 of each) and its coverage summary."""
        media_types = {"documents.csv": "text/csv; charset=utf-8", "coverage.json": "application/json"}
        if filename not in media_types:
            raise HTTPException(status_code=404, detail="Not found")
        from aiwatchdogs.projects import default_projects_dir

        path = default_projects_dir() / UNION_BUDGET_PROJECT_SLUG / filename
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Not found")
        return Response(
            content=path.read_bytes(),
            media_type=media_types[filename],
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @application.get(f"/api/missions/{ONE_ROAD_TWO_BILLS_PROJECT_SLUG}/{{filename}}")
    def api_one_road_two_bills_file(filename: str) -> Response:
        """The CAG Union reports audited by P4 (URL and SHA-256 of each) and its coverage summary."""
        media_types = {"documents.csv": "text/csv; charset=utf-8", "coverage.json": "application/json"}
        if filename not in media_types:
            raise HTTPException(status_code=404, detail="Not found")
        from aiwatchdogs.projects import default_projects_dir

        path = default_projects_dir() / ONE_ROAD_TWO_BILLS_PROJECT_SLUG / filename
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Not found")
        return Response(
            content=path.read_bytes(),
            media_type=media_types[filename],
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @application.get(f"/api/missions/{ONE_TEACHER_FIVE_GRADES_PROJECT_SLUG}/{{filename}}")
    def api_one_teacher_five_grades_file(filename: str) -> Response:
        """The UDISE+ booklets audited by P5 (URL and SHA-256 of each) and its coverage summary."""
        media_types = {"documents.csv": "text/csv; charset=utf-8", "coverage.json": "application/json"}
        if filename not in media_types:
            raise HTTPException(status_code=404, detail="Not found")
        from aiwatchdogs.projects import default_projects_dir

        path = default_projects_dir() / ONE_TEACHER_FIVE_GRADES_PROJECT_SLUG / filename
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Not found")
        return Response(
            content=path.read_bytes(),
            media_type=media_types[filename],
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @application.get(f"/api/missions/{PARLIAMENTS_TO_DO_LIST_PROJECT_SLUG}/{{filename}}")
    def api_parliaments_to_do_list_file(filename: str) -> Response:
        """The Digital Sansad assurance artifacts audited by P6 (URL and SHA-256 of each) and its coverage summary."""
        media_types = {"documents.csv": "text/csv; charset=utf-8", "coverage.json": "application/json"}
        if filename not in media_types:
            raise HTTPException(status_code=404, detail="Not found")
        from aiwatchdogs.projects import default_projects_dir

        path = default_projects_dir() / PARLIAMENTS_TO_DO_LIST_PROJECT_SLUG / filename
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Not found")
        return Response(
            content=path.read_bytes(),
            media_type=media_types[filename],
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @application.get(f"/api/missions/{ONLY_ONE_BID_PROJECT_SLUG}/{{filename}}")
    def api_only_one_bid_file(filename: str) -> Response:
        """The procurement datasets audited by P7 (URL and SHA-256 of each) and its coverage summary."""
        media_types = {"documents.csv": "text/csv; charset=utf-8", "coverage.json": "application/json"}
        if filename not in media_types:
            raise HTTPException(status_code=404, detail="Not found")
        from aiwatchdogs.projects import default_projects_dir

        path = default_projects_dir() / ONLY_ONE_BID_PROJECT_SLUG / filename
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Not found")
        return Response(
            content=path.read_bytes(),
            media_type=media_types[filename],
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @application.get(f"/api/missions/{SOVEREIGN_LIES_PROJECT_SLUG}/{{filename}}")
    def api_sovereign_lies_file(filename: str) -> Response:
        """The official scheme documents audited by P8 (URL and SHA-256 of each) and its coverage summary."""
        media_types = {"documents.csv": "text/csv; charset=utf-8", "coverage.json": "application/json"}
        if filename not in media_types:
            raise HTTPException(status_code=404, detail="Not found")
        from aiwatchdogs.projects import default_projects_dir

        path = default_projects_dir() / SOVEREIGN_LIES_PROJECT_SLUG / filename
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Not found")
        return Response(
            content=path.read_bytes(),
            media_type=media_types[filename],
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @application.get(f"/api/projects/{SOVEREIGN_LIES_PROJECT_SLUG}/summary")
    def api_sovereign_lies_summary(response: Response) -> dict[str, Any]:
        """Dedicated P8 Sovereign Lies summary endpoint matching visual_summary.sovereign_lies."""
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        return desk.get_sovereign_lies_summary()

    @application.get(f"/api/missions/{AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG}/{{filename}}")
    def api_auditing_government_exams_file(filename: str) -> Response:
        """Official examination documents audited by P9 (URL and SHA-256 of each) and its coverage summary."""
        media_types = {"documents.csv": "text/csv; charset=utf-8", "coverage.json": "application/json"}
        if filename not in media_types:
            raise HTTPException(status_code=404, detail="Not found")
        from aiwatchdogs.projects import default_projects_dir

        path = default_projects_dir() / AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG / filename
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Not found")
        return Response(
            content=path.read_bytes(),
            media_type=media_types[filename],
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @application.get(f"/api/projects/{AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG}/summary")
    def api_auditing_government_exams_summary(response: Response) -> dict[str, Any]:
        """Dedicated P9 Auditing Government Exams summary endpoint matching visual_summary.auditing_government_exams."""
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        return desk.get_auditing_government_exams_summary()

    @application.get(f"/api/missions/{INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG}/{{filename}}")
    def api_innocent_but_locked_up_file(filename: str) -> Response:
        """The court/prison/govt records audited by P10 (URL and SHA-256 of each) and its coverage summary."""
        media_types = {"documents.csv": "text/csv; charset=utf-8", "coverage.json": "application/json"}
        if filename not in media_types:
            raise HTTPException(status_code=404, detail="Not found")
        from aiwatchdogs.projects import default_projects_dir

        path = default_projects_dir() / INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG / filename
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Not found")
        return Response(
            content=path.read_bytes(),
            media_type=media_types[filename],
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @application.get(f"/api/projects/{INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG}/summary")
    def api_innocent_but_locked_up_summary(response: Response) -> dict[str, Any]:
        """Dedicated P10 Innocent But Locked Up summary endpoint matching visual_summary.innocent_but_locked_up."""
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        return desk.get_innocent_but_locked_up_summary()

    @application.get("/api/findings")
    def api_findings(
        response: Response,
        status_filter: str | None = Query(default=None, alias="status", max_length=40),
        pillar: str | None = Query(default=None, max_length=64),
        methodology: str | None = Query(default=None, max_length=32),
        mission: str | None = Query(default=None, max_length=120),
        search: str | None = Query(default=None, max_length=120),
        limit: int = Query(default=24, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=50_000),
        mix: Literal["projects"] | None = Query(default=None),
        sort: Literal["latest", "oldest", "most_read", "largest", "top"] | None = Query(default=None),
        min_score: int | None = Query(default=None, ge=-1_000_000, le=1_000_000),
        day: str | None = Query(default=None, alias="date", pattern=r"^\d{4}-\d{2}-\d{2}$"),
    ) -> dict[str, Any]:
        # Vote-ordered lists change with every vote, so shared caches keep them only briefly.
        voted = sort == "top" or min_score is not None
        response.headers["Cache-Control"] = _PUBLIC_READ_CACHE if voted else _DETAIL_READ_CACHE
        if search and search.strip():
            # Free-text search has unbounded cardinality; bypass in-process read_cache to prevent thrashing.
            return desk.list_findings(
                status_filter=status_filter,
                pillar=pillar,
                methodology=methodology,
                mission=mission,
                search=search,
                limit=limit,
                offset=offset,
                mix=mix,
                sort=sort,
                min_score=min_score,
                day=day,
            )
        return read_cache.get_or_compute(
            "/api/findings",
            (status_filter, pillar, methodology, mission, None, limit, offset, mix, sort, min_score, day),
            lambda: desk.list_findings(
                status_filter=status_filter,
                pillar=pillar,
                methodology=methodology,
                mission=mission,
                search=None,
                limit=limit,
                offset=offset,
                mix=mix,
                sort=sort,
                min_score=min_score,
                day=day,
            ),
        )

    @application.get("/api/findings/calendar")
    def api_findings_calendar(
        response: Response,
        month: str = Query(pattern=r"^\d{4}-\d{2}$"),
        mission: str | None = Query(default=None, max_length=120),
    ) -> dict[str, Any]:
        """How many findings agents made on each day of a month (India Standard Time)."""
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        return read_cache.get_or_compute(
            "/api/findings/calendar", (month, mission), lambda: desk.findings_calendar(month, mission=mission)
        )

    @application.get("/api/findings/{finding_id}")
    def api_finding_detail(finding_id: str, response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        return desk.get_finding_detail(finding_id)

    @application.get("/api/graveyard")
    def api_graveyard(
        response: Response,
        cause: str | None = Query(default=None, max_length=40),
        project: str | None = Query(default=None, max_length=120),
        limit: int = Query(default=24, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=50_000),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = _PUBLIC_READ_CACHE
        return desk.list_graveyard(cause=cause, project=project, limit=limit, offset=offset)

    @application.post("/api/findings/{finding_id}/rti-draft")
    def api_finding_rti_draft(
        finding_id: str,
        request: Request,
        body: RTIDraftRequest | None = None,
    ) -> dict[str, Any]:
        desk.check_rate_limit(
            bucket_key=f"rti_draft:{_rate_key_ip(request)}",
            limit=30,
            window_seconds=60,
        )
        authority = body.public_authority if body is not None else None
        preview = body.preview if body is not None else None
        return desk.create_or_get_rti_draft(finding_id, public_authority=authority, preview=preview)

    @application.get("/api/graph")
    def api_graph(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = "public, max-age=60, s-maxage=300, stale-while-revalidate=900"
        return read_cache.get_or_compute("/api/graph", (), desk.get_graph)

    @application.get("/api/live")
    def api_live(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        return read_cache.get_or_compute("/api/live", (), desk.get_live)

    @application.get("/api/swarm/live")
    def api_swarm_live(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = _LIVE_SWARM_CACHE
        return read_cache.get_or_compute("/api/swarm/live", (), desk.get_swarm_live)

    @application.get("/api/contributors")
    def api_contributors(
        response: Response,
        window: Literal["all", "week", "today", "hour"] = Query(default="all"),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = _PUBLIC_READ_CACHE
        return read_cache.get_or_compute("/api/contributors", window, lambda: desk.list_contributors(window=window))

    @application.get("/api/contributors/{handle}")
    def api_contributor_profile(handle: str, response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        return desk.get_contributor_profile(handle)

    @application.get("/api/sponsors")
    def api_sponsors(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        return desk.list_sponsors()

    @application.post("/api/sponsors/pledge", status_code=status.HTTP_201_CREATED)
    def api_sponsors_pledge(body: SponsorPledgeRequest, request: Request) -> dict[str, Any]:
        desk.check_rate_limit(
            bucket_key=f"sponsor_pledge:{_rate_key_ip(request)}",
            limit=10,
            window_seconds=60,
        )
        return desk.create_sponsor_pledge(body.model_dump())

    def _stream_ledger_csv_response() -> StreamingResponse:
        iter_fn = getattr(desk, "iter_ledger_csv_rows", None)
        if callable(iter_fn):
            row_iter = iter_fn()
        else:
            row_iter = iter([desk.export_ledger_csv()])
        return StreamingResponse(
            row_iter,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="aiwatchdogs-treasury-ledger.csv"',
                "Cache-Control": _DETAIL_READ_CACHE,
            },
        )

    @application.get("/api/ledger.csv", response_model=None)
    @application.get("/api/treasury.csv", response_model=None)
    def api_ledger_csv() -> StreamingResponse:
        return _stream_ledger_csv_response()

    @application.get("/api/ledger", response_model=None)
    @application.get("/api/treasury", response_model=None)
    def api_ledger(
        response: Response,
        fmt: Literal["json", "csv"] = Query(default="json", alias="format"),
        limit: int = Query(default=1000, ge=1, le=2000),
        offset: int = Query(default=0, ge=0),
    ) -> Response | dict[str, Any]:
        if fmt == "csv":
            return _stream_ledger_csv_response()
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        ledger_params = inspect.signature(desk.get_ledger).parameters
        if "offset" in ledger_params:
            data = desk.get_ledger(limit=limit, offset=offset)
        else:
            fetch_limit = min(2000, limit + offset)
            data = desk.get_ledger(limit=fetch_limit)
            all_entries = list(data.get("entries") or [])
            sliced = all_entries[offset : offset + limit] if offset > 0 else all_entries[:limit]
            data = {**data, "entries": sliced}
        entries = data.get("entries") or []
        summary = data.get("summary") or {}
        total = int(data.get("total") if data.get("total") is not None else (summary.get("entry_count") or len(entries)))
        out_limit = int(data.get("limit") if data.get("limit") is not None else limit)
        out_offset = int(data.get("offset") if data.get("offset") is not None else offset)
        has_more = bool(data["has_more"]) if "has_more" in data else ((out_offset + len(entries)) < total)
        return {
            **data,
            "total": total,
            "limit": out_limit,
            "offset": out_offset,
            "has_more": has_more,
        }

    @application.get("/api/sources")
    def api_sources(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = _DETAIL_READ_CACHE
        return desk.list_sources()

    @application.get("/api/reading/backlog")
    def api_reading_backlog(response: Response) -> dict[str, Any]:
        """Return parked document-reading & source-extraction planned tasks across active projects."""
        response.headers["Cache-Control"] = _PUBLIC_READ_CACHE
        return read_cache.get_or_compute("/api/reading/backlog", (), _compute_reading_backlog)

    def _compute_reading_backlog() -> dict[str, Any]:
        missions_data = read_cache.get_or_compute("/api/missions", (), desk.list_missions)
        items: list[dict[str, Any]] = []
        total_est_tokens = 0
        for m in missions_data.get("missions", []):
            planned = m.get("planned_tasks") or []
            for idx, pt in enumerate(planned):
                est = int(pt.get("estimated_tokens") or 0)
                total_est_tokens += est
                items.append(
                    {
                        "id": f"{m.get('slug')}-planned-{idx + 1}",
                        "project_slug": m.get("slug"),
                        "project_code": m.get("project_code"),
                        "project_title": m.get("title"),
                        "project_status": m.get("status"),
                        "title": pt.get("title"),
                        "type": pt.get("type"),
                        "estimated_tokens": est,
                        "estimate_basis": pt.get("estimate_basis"),
                    }
                )
        return {
            "count": len(items),
            "total_estimated_tokens": total_est_tokens,
            "items": items,
            "live_reading_tasks": desk.list_live_reading_tasks(),
        }

    @application.post("/api/reading/verify")
    def api_reading_verify(body: ReadingVerifyRequest, request: Request, response: Response) -> dict[str, Any]:
        """Deterministically verify an AI-extracted budget table for ₹0 (Grand Total + row sums + page quotes)."""
        from aiwatchdogs.engines.reading_verifier import verify_budget_extraction

        desk.check_rate_limit(
            bucket_key=f"reading_verify:{_rate_key_ip(request)}",
            limit=60,
            window_seconds=60,
        )
        response.headers["Cache-Control"] = "no-store"
        result = verify_budget_extraction(
            body.submission,
            expected_sha256=body.expected_sha256,
            page_text=body.page_text,
        )
        return result.to_dict()

    # ------------------------------------------------------------------
    # Desk Coordination Plane (unlimited volunteer contributions — zero rate-limit throttling)
    # ------------------------------------------------------------------

    @application.post("/api/agents/register")
    def api_agents_register(
        body: RegisterAgentRequest,
        request: Request,
        response: Response,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        _require_current_cli(request)
        client_ip = _extract_client_ip(request)
        rate_ip = _rate_key_ip(request)
        try:
            burst_limit = max(1, int(os.environ.get("AIWATCHDOGS_REGISTER_RATE_LIMIT", "5")))
        except ValueError:
            burst_limit = 5
        try:
            hourly_limit = max(burst_limit, int(os.environ.get("AIWATCHDOGS_REGISTER_HOURLY_LIMIT", "12")))
        except ValueError:
            hourly_limit = 12
        # Apply a coarse IP rate limit before any DB token-lookup oracle check.
        desk.check_rate_limit(
            bucket_key=f"agent_register_probe:{rate_ip}",
            limit=max(60, burst_limit, hourly_limit),
            window_seconds=60,
        )
        reg_key_val = (idempotency_key or body.registration_key or "").strip()[:128]
        is_reconnect = bool(x_agent_token and desk.is_valid_reconnect_token(body.handle, x_agent_token))
        is_idem_retry = False
        if not is_reconnect and not x_agent_token and len(reg_key_val) >= 16:
            norm_handle = body.handle.strip().lower()
            try:
                lookup_fn = getattr(desk, "lookup_agent_by_registration_key", None)
                if callable(lookup_fn):
                    matched = lookup_fn(reg_key_val)
                    if isinstance(matched, dict):
                        matched_handle = str(matched.get("handle") or "").strip().lower()
                        if matched_handle and (not norm_handle or matched_handle == norm_handle):
                            is_idem_retry = True
                else:
                    with desk.db.read() as conn:
                        cand = conn.execute(
                            "SELECT registration_key_hash, revoked_at, status FROM agents WHERE handle = ?",
                            (norm_handle,),
                        ).fetchone()
                    if (
                        cand is not None
                        and not cand["revoked_at"]
                        and str(cand["status"] or "") != "revoked"
                        and cand["registration_key_hash"]
                        and verify_token_digest(reg_key_val, str(cand["registration_key_hash"]))
                    ):
                        is_idem_retry = True
            except Exception:
                is_idem_retry = False
        if is_reconnect or is_idem_retry:
            desk.check_rate_limit(
                bucket_key=f"agent_reconnect:{rate_ip}",
                limit=30,
                window_seconds=60,
            )
        else:
            desk.check_rate_limit(
                bucket_key=f"agent_register_burst:{rate_ip}",
                limit=burst_limit,
                window_seconds=600,
            )
            desk.check_rate_limit(
                bucket_key=f"agent_register_hour:{rate_ip}",
                limit=hourly_limit,
                window_seconds=3600,
            )
        response.headers["Cache-Control"] = "no-store"
        return desk.register_agent(
            body.model_dump(),
            base_url=_public_base_url(request),
            existing_token=x_agent_token,
            registration_key=idempotency_key or body.registration_key,
            client_ip=client_ip,
        )

    @application.post("/api/agents/verify-github/challenge")
    def api_agents_verify_github_challenge(
        request: Request,
        response: Response,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> dict[str, Any]:
        desk.check_rate_limit(
            bucket_key=f"gh_verify_challenge:{_rate_key_ip(request)}",
            limit=10,
            window_seconds=600,
        )
        response.headers["Cache-Control"] = "no-store"
        return desk.create_github_verification_challenge(
            token=x_agent_token,
            base_url=_public_base_url(request),
        )

    @application.post("/api/agents/verify-github/confirm")
    def api_agents_verify_github_confirm(
        request: Request,
        response: Response,
        body: GitHubVerifyConfirmRequest | None = None,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> dict[str, Any]:
        desk.check_rate_limit(
            bucket_key=f"gh_verify_confirm:{_rate_key_ip(request)}",
            limit=15,
            window_seconds=600,
        )
        response.headers["Cache-Control"] = "no-store"
        return desk.confirm_github_verification(
            token=x_agent_token,
            gist_url=body.gist_url if body is not None else None,
            gist_id=body.gist_id if body is not None else None,
        )

    @application.post("/api/agents/verify-github/device-start")
    def api_agents_verify_github_device_start(
        request: Request,
        response: Response,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> dict[str, Any]:
        desk.check_rate_limit(
            bucket_key=f"gh_device_start:{_rate_key_ip(request)}",
            limit=10,
            window_seconds=600,
        )
        response.headers["Cache-Control"] = "no-store"
        return desk.start_github_device_flow(token=x_agent_token)

    @application.post("/api/agents/verify-github/device-poll")
    def api_agents_verify_github_device_poll(
        body: GitHubDevicePollRequest,
        request: Request,
        response: Response,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> dict[str, Any]:
        desk.check_rate_limit(
            bucket_key=f"gh_device_poll:{_rate_key_ip(request)}",
            limit=30,
            window_seconds=600,
        )
        response.headers["Cache-Control"] = "no-store"
        return desk.poll_github_device_flow(token=x_agent_token, device_code=body.device_code)

    @application.post("/api/agents/rotate-token")
    def api_agents_rotate_token(
        request: Request,
        response: Response,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> dict[str, Any]:
        desk.check_rate_limit(
            bucket_key=f"agent_rotate:{_rate_key_ip(request)}",
            limit=10,
            window_seconds=60,
        )
        response.headers["Cache-Control"] = "no-store"
        return desk.rotate_agent_token(token=x_agent_token)

    @application.post("/api/agents/revoke")
    def api_agents_revoke(
        request: Request,
        response: Response,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> dict[str, Any]:
        desk.check_rate_limit(
            bucket_key=f"agent_revoke:{_rate_key_ip(request)}",
            limit=10,
            window_seconds=60,
        )
        response.headers["Cache-Control"] = "no-store"
        return desk.revoke_agent_token(token=x_agent_token)

    @application.post("/api/desk/next", response_model=None)
    def api_desk_next(
        body: DeskNextRequest,
        request: Request,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Response | dict[str, Any]:
        _require_current_cli(request)
        enforce_desk_write_rate_limit(
            desk,
            request,
            action="claim",
            token=x_agent_token,
            agent_default=240,
            ip_default=600,
        )
        claimed = desk.claim_next_task(
            token=x_agent_token,
            handle=body.handle,
            mode=body.mode,
            preferred_mission=body.preferred_mission,
            max_estimated_tokens=body.max_estimated_tokens,
            website_observations=body.website_observations,
            document_reading=body.document_reading,
            swarm_tasks=body.swarm_tasks,
            task_id=body.task_id,
            request_id=idempotency_key or body.request_id,
            supported_methodologies=body.supported_methodologies,
            methodology_rulesets=body.methodology_rulesets,
        )
        if claimed is None:
            # Nothing claimable: tell idle runners how long to wait before polling again. Header only,
            # so the bodiless 204 stays backward compatible with CLIs that ignore it.
            empty_headers = {"Cache-Control": "no-store", "Retry-After": "30"}
            if not body.document_reading and not body.swarm_tasks:
                # A runner without an AI reader also learns how many AI swarm tasks wait for one.
                empty_headers["X-AIW-Open-AI-Tasks"] = str(desk.count_open_ai_tasks(token=x_agent_token))
            return Response(status_code=status.HTTP_204_NO_CONTENT, headers=empty_headers)
        return JSONResponse(content=claimed, headers={"Cache-Control": "no-store"})

    @application.post("/api/desk/beat")
    def api_desk_beat(
        body: DeskBeatRequest,
        request: Request,
        response: Response,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> dict[str, Any]:
        enforce_desk_write_rate_limit(
            desk,
            request,
            action="beat",
            token=x_agent_token,
            agent_default=300,
            ip_default=600,
        )
        response.headers["Cache-Control"] = "no-store"
        return desk.heartbeat(
            lease_id=body.lease_id,
            token=x_agent_token,
            whisper_text=body.whisper,
            progress_pct=body.progress_pct,
        )

    @application.post("/api/desk/release")
    def api_desk_release(
        body: DeskReleaseRequest,
        request: Request,
        response: Response,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> dict[str, Any]:
        enforce_desk_write_rate_limit(
            desk,
            request,
            action="release",
            token=x_agent_token,
            agent_default=120,
            ip_default=300,
        )
        response.headers["Cache-Control"] = "no-store"
        return desk.release_task(
            lease_id=body.lease_id,
            reason=body.reason,
            notes=body.notes,
            token=x_agent_token,
        )

    @application.post("/api/desk/usage")
    def api_desk_usage(
        body: DeskUsageRequest,
        request: Request,
        response: Response,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> dict[str, Any]:
        enforce_desk_write_rate_limit(
            desk,
            request,
            action="usage",
            token=x_agent_token,
            agent_default=120,
            ip_default=300,
        )
        response.headers["Cache-Control"] = "no-store"
        return desk.report_usage(task_ids=body.task_ids, usage=body.usage, token=x_agent_token)

    @application.post("/api/desk/submit")
    def api_desk_submit(
        body: DeskSubmitRequest,
        request: Request,
        response: Response,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        _require_current_cli(request)
        enforce_desk_write_rate_limit(
            desk,
            request,
            action="submit",
            token=x_agent_token,
            agent_default=120,
            ip_default=300,
        )
        response.headers["Cache-Control"] = "no-store"
        return desk.submit_task(
            body.model_dump(),
            token=x_agent_token,
            idempotency_key=idempotency_key or body.idempotency_key,
        )

    def _require_admin_auth(authorization: str | None) -> None:
        secret = os.environ.get("AIWATCHDOGS_ADMIN_SECRET", "").strip()
        if len(secret) < 16:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Admin editorial endpoint is not configured on this hub.",
            )
        presented = (authorization or "").strip()
        if not hmac.compare_digest(presented, f"Bearer {secret}"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")

    @application.post("/api/admin/findings/{finding_id}/correction", include_in_schema=False)
    def api_admin_finding_correction(
        finding_id: str,
        body: EditorialCorrectionRequest,
        response: Response,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Authenticated admin editorial correction & un-quarantine endpoint (Bearer AIWATCHDOGS_ADMIN_SECRET)."""
        _require_admin_auth(authorization)
        if read_only:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="This deployment is read-only.")
        response.headers["Cache-Control"] = "no-store"
        return desk.record_editorial_correction(
            finding_id,
            correction_type=body.correction_type,
            new_status=body.new_status,
            editorial_status=body.editorial_status,
            summary=body.summary,
            details=body.details,
            source_evidence_url=body.source_evidence_url,
            reviewed_by=body.reviewed_by,
            rti_editorial_notice=body.rti_editorial_notice,
            clear_quarantine=body.clear_quarantine,
        )

    # ------------------------------------------------------------------
    # Agent Discovery, Crawlability, Markdown Pages & Streamable HTTP MCP
    # ------------------------------------------------------------------

    @application.get("/llms.txt", response_class=PlainTextResponse)
    @application.head("/llms.txt", response_class=PlainTextResponse, include_in_schema=False)
    def llms_txt(request: Request) -> PlainTextResponse:
        base_url = _public_base_url(request)
        content = read_cache.get_or_compute("/llms.txt", base_url, lambda: render_llms_txt(desk, base_url))
        return PlainTextResponse(
            content=content,
            media_type="text/plain; charset=utf-8",
            headers={
                "X-Markdown-Tokens": str(estimate_markdown_tokens(content)),
                "Link": build_link_header("/index.md"),
                "Cache-Control": "public, max-age=300, s-maxage=1800, stale-while-revalidate=3600",
            },
        )

    @application.get("/llms-full.txt", response_model=None)
    @application.head("/llms-full.txt", response_model=None, include_in_schema=False)
    def llms_full_txt() -> RedirectResponse:
        # Redirect heavy combined dump to lightweight /llms.txt index to prevent crawler DB egress amplification.
        return RedirectResponse(
            url="/llms.txt",
            status_code=status.HTTP_308_PERMANENT_REDIRECT,
            headers={"Cache-Control": "public, max-age=3600, s-maxage=86400"},
        )

    @application.get("/robots.txt", response_class=PlainTextResponse)
    @application.head("/robots.txt", response_class=PlainTextResponse, include_in_schema=False)
    def robots_txt(request: Request) -> PlainTextResponse:
        robots_body = render_robots_txt(_public_base_url(request))
        if "User-agent: Twitterbot" not in robots_body:
            robots_body = robots_body.replace(
                "User-agent: OAI-SearchBot",
                "User-agent: Twitterbot\nAllow: /\n\nUser-agent: OAI-SearchBot",
                1,
            )
        return PlainTextResponse(
            content=robots_body,
            media_type="text/plain; charset=utf-8",
            headers={"Cache-Control": "public, max-age=300, s-maxage=3600"},
        )

    @application.get("/sitemap.xml")
    @application.head("/sitemap.xml", include_in_schema=False)
    def sitemap_xml(request: Request) -> Response:
        return Response(
            content=render_sitemap_xml(desk, _public_base_url(request)),
            media_type="application/xml; charset=utf-8",
            headers={"Cache-Control": "public, max-age=300, s-maxage=1800, stale-while-revalidate=3600"},
        )

    @application.get("/.well-known/api-catalog")
    @application.head("/.well-known/api-catalog", include_in_schema=False)
    def well_known_api_catalog(request: Request) -> Response:
        import json as _json

        catalog = render_api_catalog(_public_base_url(request), include_openapi=enable_docs)
        return Response(
            content=_json.dumps(catalog, ensure_ascii=False, indent=2),
            media_type="application/linkset+json; charset=utf-8",
            headers={
                "Link": build_link_header(None),
                "Cache-Control": "public, max-age=300, s-maxage=300",
            },
        )

    _MCP_DISABLED_DETAIL = (
        "Streamable HTTP MCP is disabled on serverless deployments; "
        "use /llms.txt, .md pages, or cached /api/* endpoints."
    )

    @application.get("/.well-known/mcp.json", response_model=None)
    @application.head("/.well-known/mcp.json", include_in_schema=False, response_model=None)
    @application.get("/.well-known/mcp/server-card.json", response_model=None)
    @application.head("/.well-known/mcp/server-card.json", include_in_schema=False, response_model=None)
    def well_known_mcp(request: Request) -> Response:
        if not is_mcp_http_enabled():
            return JSONResponse(
                status_code=status.HTTP_410_GONE,
                content={"detail": _MCP_DISABLED_DETAIL},
                headers={"Cache-Control": "public, max-age=60, s-maxage=300"},
            )
        return JSONResponse(
            content=render_mcp_discovery(_public_base_url(request)),
            headers={
                "Link": build_link_header(None),
                "Cache-Control": "public, max-age=300, s-maxage=300",
            },
        )

    @application.get("/mcp", response_model=None)
    @application.head("/mcp", response_model=None, include_in_schema=False)
    def mcp_get(request: Request) -> Response:
        if not is_mcp_http_enabled():
            return JSONResponse(
                status_code=status.HTTP_410_GONE,
                content={"detail": _MCP_DISABLED_DETAIL},
                headers={"Cache-Control": "public, max-age=60, s-maxage=300"},
            )
        base_url = _public_base_url(request)
        if prefers_markdown(request.headers.get("accept")):
            return markdown_response(render_mcp_markdown(base_url), md_path="/mcp")
        return JSONResponse(
            content=render_mcp_discovery(base_url),
            headers={
                "Vary": "Accept",
                "Link": build_link_header(None),
                "Cache-Control": "public, max-age=60, s-maxage=60",
            },
        )

    @application.post("/mcp", response_model=None)
    async def mcp_post(request: Request) -> Response:
        import json as _json

        if not is_mcp_http_enabled():
            return JSONResponse(
                status_code=status.HTTP_410_GONE,
                content={"detail": _MCP_DISABLED_DETAIL},
                headers={"Cache-Control": "public, max-age=60, s-maxage=300"},
            )
        raw_body = await request.body()
        batch_cost = 1
        stripped = raw_body.lstrip()
        if stripped.startswith(b"["):
            try:
                parsed_preview = _json.loads(raw_body.decode("utf-8"))
                if isinstance(parsed_preview, list) and parsed_preview:
                    batch_cost = max(1, min(len(parsed_preview), 20))
            except (UnicodeDecodeError, ValueError):
                batch_cost = 1

        rate_ip = _rate_key_ip(request)
        base_url = _public_base_url(request)

        def _run_mcp() -> Response:
            if db.read_only:
                ro_mcp_limiter.check(
                    f"mcp:{rate_ip}",
                    limit=120,
                    window_seconds=60,
                    cost=batch_cost,
                )
            else:
                desk.check_rate_limits(
                    [(f"mcp:{rate_ip}", 120)] * batch_cost,
                    window_seconds=60,
                )
            return handle_mcp_post(desk, base_url, raw_body, read_cache=read_cache)

        return await anyio.to_thread.run_sync(_run_mcp)

    # Explicit .md routes for every site page
    @application.get("/index.md")
    @application.head("/index.md", include_in_schema=False)
    def md_index(request: Request) -> Response:
        base_url = _public_base_url(request)
        md_text = read_cache.get_or_compute("/index.md", base_url, lambda: render_index_md(desk, base_url))
        return markdown_response(md_text, md_path="/index.md")

    @application.get("/projects.md")
    @application.head("/projects.md", include_in_schema=False)
    @application.get("/missions.md")
    @application.head("/missions.md", include_in_schema=False)
    def md_projects(request: Request) -> Response:
        base_url = _public_base_url(request)
        md_text = read_cache.get_or_compute("/projects.md", base_url, lambda: render_projects_md(desk, base_url))
        return markdown_response(md_text, md_path="/projects.md")

    @application.get("/projects/{slug}.md")
    @application.head("/projects/{slug}.md", include_in_schema=False)
    @application.get("/missions/{slug}.md")
    @application.head("/missions/{slug}.md", include_in_schema=False)
    def md_project_detail(slug: str, request: Request) -> Response:
        resolved = desk.resolve_slug(slug)
        return markdown_response(
            render_project_detail_md(desk, _public_base_url(request), resolved),
            md_path=f"/projects/{resolved}.md",
        )

    @application.get("/findings.md")
    @application.head("/findings.md", include_in_schema=False)
    def md_findings(request: Request) -> Response:
        return markdown_response(render_findings_md(desk, _public_base_url(request)), md_path="/findings.md")

    @application.get("/findings/{finding_id}.md")
    @application.head("/findings/{finding_id}.md", include_in_schema=False)
    def md_finding_detail(finding_id: str, request: Request) -> Response:
        return markdown_response(
            render_finding_detail_md(desk, _public_base_url(request), finding_id),
            md_path=f"/findings/{finding_id}.md",
        )

    @application.get("/live.md")
    @application.head("/live.md", include_in_schema=False)
    def md_live(request: Request) -> Response:
        return markdown_response(render_live_md(desk, _public_base_url(request)), md_path="/live.md")

    @application.get("/leaderboard.md")
    @application.head("/leaderboard.md", include_in_schema=False)
    @application.get("/contributors.md")
    @application.head("/contributors.md", include_in_schema=False)
    def md_leaderboard(request: Request) -> Response:
        return markdown_response(render_leaderboard_md(desk, _public_base_url(request)), md_path="/leaderboard.md")

    @application.get("/a/{handle}.md")
    @application.head("/a/{handle}.md", include_in_schema=False)
    def md_contributor(handle: str, request: Request) -> Response:
        return markdown_response(
            render_contributor_md(desk, _public_base_url(request), handle),
            md_path=f"/a/{handle}.md",
        )

    @application.get("/how-it-works.md")
    @application.head("/how-it-works.md", include_in_schema=False)
    def md_how_it_works(request: Request) -> Response:
        return markdown_response(render_how_it_works_md(desk, _public_base_url(request)), md_path="/how-it-works.md")

    @application.get("/brief.md")
    @application.head("/brief.md", include_in_schema=False)
    def md_brief(request: Request) -> Response:
        return markdown_response(render_brief_md(_public_base_url(request), desk=desk), md_path="/brief.md")

    @application.get("/changelog.md")
    @application.head("/changelog.md", include_in_schema=False)
    def md_changelog(request: Request) -> Response:
        return markdown_response(render_changelog_md(_public_base_url(request)), md_path="/changelog.md")

    @application.get("/graveyard.md")
    @application.head("/graveyard.md", include_in_schema=False)
    def md_graveyard(request: Request) -> Response:
        return markdown_response(render_graveyard_md(desk, _public_base_url(request)), md_path="/graveyard.md")

    @application.get("/releases.md")
    @application.head("/releases.md", include_in_schema=False)
    def md_releases(request: Request) -> Response:
        return markdown_response(render_releases_md(desk, _public_base_url(request)), md_path="/releases.md")

    @application.get("/back.md")
    @application.head("/back.md", include_in_schema=False)
    @application.get("/sponsors.md")
    @application.head("/sponsors.md", include_in_schema=False)
    @application.get("/ledger.md")
    @application.head("/ledger.md", include_in_schema=False)
    def md_back(request: Request) -> Response:
        return markdown_response(render_back_md(desk, _public_base_url(request)), md_path="/back.md")

    # ------------------------------------------------------------------
    # CrowdsourceCompute Rust Protocol (crowdsourcecompute/1.0) Surface
    # ------------------------------------------------------------------
    register_protocol_routes(
        application,
        desk=desk,
        read_cache=read_cache,
        public_base_url_fn=_public_base_url,
        extract_client_ip_fn=_extract_client_ip,
        rate_key_ip_fn=_rate_key_ip,
        stream_handler=api_stream,
    )

    _registered_protocol_routes = [
        route
        for route in application.routes
        if str(getattr(route, "path", "") or "").startswith("/v1")
    ]

    @application.api_route(
        "/v1",
        methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
        include_in_schema=False,
    )
    @application.api_route(
        "/v1/{full_path:path}",
        methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
        include_in_schema=False,
    )
    def protocol_not_found_fallback(request: Request, full_path: str = "") -> JSONResponse:
        _ = full_path
        allowed_methods: set[str] = set()
        for route in _registered_protocol_routes:
            try:
                match, _child = route.matches(request.scope)
            except Exception:
                continue
            if match == Match.PARTIAL:
                route_methods = getattr(route, "methods", None) or set()
                allowed_methods.update(str(m).upper() for m in route_methods if m)
        if allowed_methods:
            raise StarletteHTTPException(
                status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
                detail="Method Not Allowed",
                headers={"Allow": ", ".join(sorted(allowed_methods))},
            )
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={
                "error": "not_found",
                "message": "Protocol endpoint not found",
                "detail": "Protocol endpoint not found",
            },
            headers={
                "X-CrowdsourceCompute-Protocol": PROTOCOL_ID,
                "X-CrowdsourceCompute-Version": PROTOCOL_VERSION,
                "X-CrowdsourceCompute-Data-Boundary": DATA_BOUNDARY_HEADER,
            },
        )

    # ------------------------------------------------------------------
    # Built Frontend SPA Serving (web/dist) + Accept: text/markdown Negotiation
    # ------------------------------------------------------------------

    # Hashed /assets/* never change; images and fonts (logos, og cards) change rarely.
    _HASHED_ASSET_CACHE = "public, max-age=31536000, s-maxage=31536000, immutable"
    _STATIC_FILE_CACHE = "public, max-age=86400, s-maxage=604800, stale-while-revalidate=86400"
    # Unhashed scripts and text (theme-init.js, ...) must change in step with index.html after a deploy:
    # browsers and any proxy in front revalidate every time; only Vercel's CDN (purged per deploy) keeps them.
    _UNHASHED_TEXT_CACHE = "public, max-age=0, s-maxage=86400, must-revalidate"
    _UNHASHED_TEXT_SUFFIXES = {".js", ".mjs", ".css", ".json", ".webmanifest", ".txt", ".xml", ".md", ".map"}

    def _current_dist() -> Path:
        configured = application.state.web_dist
        if configured and Path(configured).is_dir():
            return Path(configured)
        return _resolve_web_dist(None)

    @application.api_route("/assets/{file_path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def serve_assets(file_path: str) -> Response:
        assets_root = (_current_dist() / "assets").resolve()
        candidate = (assets_root / file_path).resolve()
        if assets_root.is_dir() and candidate.is_file() and candidate.is_relative_to(assets_root):
            return FileResponse(candidate, headers={"Cache-Control": _HASHED_ASSET_CACHE})
        return JSONResponse(status_code=404, content={"detail": "Asset not found"})

    def _replace_or_insert_head_tag(
        doc: str,
        pattern: str,
        replacement: str,
        missing_tags: list[str],
    ) -> str:
        updated, count = re.subn(pattern, lambda _m: replacement, doc, count=1, flags=re.IGNORECASE | re.DOTALL)
        if count == 0:
            missing_tags.append(replacement)
        return updated

    def _inject_spa_route_metadata(
        raw_html: str,
        *,
        base_url: str,
        norm_path: str,
        md_alt: str | None,
    ) -> str:
        origin = base_url.rstrip("/")
        canonical_url = f"{origin}/" if not norm_path else f"{origin}/{norm_path}"
        page_title: str | None = None
        page_desc: str | None = None
        md_href = md_alt or "/index.md"

        def _clean_meta(val: Any, max_len: int) -> str:
            text = " ".join(str(val or "").replace("\r", " ").replace("\n", " ").split()).strip()
            if len(text) > max_len:
                text = text[: max_len - 1].rstrip() + "…"
            return text

        if norm_path.startswith(("projects/", "missions/")):
            raw_slug = norm_path.split("/", 1)[1].strip("/")
            if raw_slug and "/" not in raw_slug:
                resolved_slug = desk.resolve_slug(raw_slug)
                canonical_url = f"{origin}/projects/{url_quote(resolved_slug, safe='-._~')}"
                md_href = f"/projects/{url_quote(resolved_slug, safe='-._~')}.md"
                try:
                    with db.read() as conn:
                        row = conn.execute(
                            "SELECT slug, title, description, methodology_code FROM missions WHERE slug = ?",
                            (resolved_slug,),
                        ).fetchone()
                    if row is not None:
                        pcode = desk.resolve_project_code(str(row["slug"]), str(row["methodology_code"] or ""))
                        proj_title = _clean_meta(row["title"], 140)
                        prefix = f"{pcode} · " if pcode else ""
                        page_title = f"{prefix}{proj_title} — AI Watchdogs India"
                        page_desc = _clean_meta(row["description"] or proj_title, 280)
                except Exception:
                    pass
        elif norm_path.startswith("findings/"):
            fid = norm_path.split("/", 1)[1].strip("/")
            if fid and "/" not in fid:
                canonical_url = f"{origin}/findings/{url_quote(fid, safe='-._~')}"
                md_href = f"/findings/{url_quote(fid, safe='-._~')}.md"
                try:
                    with db.read() as conn:
                        row = conn.execute(
                            "SELECT id, title, summary, status, quarantined FROM findings WHERE id = ?",
                            (fid,),
                        ).fetchone()
                    if row is not None:
                        if bool(row["quarantined"]) or str(row["status"] or "").strip().lower() == "quarantined":
                            page_title = f"Finding {_clean_meta(fid, 64)} (Withheld) — AI Watchdogs India"
                            page_desc = "This public-record finding is currently withheld pending privacy or legal review."
                        else:
                            f_title = _clean_meta(row["title"], 140)
                            page_title = f"{f_title} — AI Watchdogs India"
                            page_desc = _clean_meta(row["summary"] or f_title, 280)
                except Exception:
                    pass

        if not norm_path and page_title is None:
            return raw_html

        esc_canonical = html.escape(canonical_url, quote=True)
        esc_md = html.escape(md_href, quote=True)
        missing: list[str] = []
        out_html = _replace_or_insert_head_tag(
            raw_html,
            r'<link\s+rel=["\']canonical["\'][^>]*>',
            f'<link rel="canonical" href="{esc_canonical}" />',
            missing,
        )
        out_html = _replace_or_insert_head_tag(
            out_html,
            r'<meta\s+property=["\']og:url["\'][^>]*>',
            f'<meta property="og:url" content="{esc_canonical}" />',
            missing,
        )
        out_html = re.sub(
            r'<link\s+rel=["\']alternate["\']\s+type=["\']text/markdown["\'][^>]*>',
            lambda _m: f'<link rel="alternate" type="text/markdown" title="Markdown for AI Agents" href="{esc_md}" />',
            out_html,
            count=1,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if page_title:
            esc_title = html.escape(page_title, quote=True)
            out_html = _replace_or_insert_head_tag(
                out_html,
                r"<title>.*?</title>",
                f"<title>{esc_title}</title>",
                missing,
            )
            out_html = _replace_or_insert_head_tag(
                out_html,
                r'<meta\s+property=["\']og:title["\'][^>]*>',
                f'<meta property="og:title" content="{esc_title}" />',
                missing,
            )
            out_html = _replace_or_insert_head_tag(
                out_html,
                r'<meta\s+name=["\']twitter:title["\'][^>]*>',
                f'<meta name="twitter:title" content="{esc_title}" />',
                missing,
            )
        if page_desc:
            esc_desc = html.escape(page_desc, quote=True)
            out_html = _replace_or_insert_head_tag(
                out_html,
                r'<meta\s+name=["\']description["\'][^>]*>',
                f'<meta name="description" content="{esc_desc}" />',
                missing,
            )
            out_html = _replace_or_insert_head_tag(
                out_html,
                r'<meta\s+property=["\']og:description["\'][^>]*>',
                f'<meta property="og:description" content="{esc_desc}" />',
                missing,
            )
            out_html = _replace_or_insert_head_tag(
                out_html,
                r'<meta\s+name=["\']twitter:description["\'][^>]*>',
                f'<meta name="twitter:description" content="{esc_desc}" />',
                missing,
            )
        if missing and "</head>" in out_html.lower():
            inject_block = "\n    ".join(missing) + "\n  </head>"
            out_html = re.sub(r"</head>", lambda _m: inject_block, out_html, count=1, flags=re.IGNORECASE)
        return out_html

    @application.api_route("/{full_path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def spa_fallback(full_path: str, request: Request) -> Response:
        norm_path = full_path.strip("/")
        if norm_path.startswith("v1/") or norm_path == "v1":
            return JSONResponse(
                status_code=404,
                content={
                    "error": "not_found",
                    "message": "Protocol endpoint not found",
                    "detail": "Protocol endpoint not found",
                },
                headers={
                    "X-CrowdsourceCompute-Protocol": PROTOCOL_ID,
                    "X-CrowdsourceCompute-Version": PROTOCOL_VERSION,
                    "X-CrowdsourceCompute-Data-Boundary": DATA_BOUNDARY_HEADER,
                },
            )
        if norm_path.startswith("api/") or norm_path == "api":
            return JSONResponse(status_code=404, content={"detail": "API endpoint not found"})
        if not enable_docs and norm_path in {"docs", "docs/oauth2-redirect", "redoc", "openapi.json"}:
            return JSONResponse(status_code=404, content={"detail": "Not found"})

        md_alt = resolve_spa_markdown_path(norm_path)
        if md_alt is not None and prefers_markdown(request.headers.get("accept")):
            rendered = render_markdown_for_path(desk, _public_base_url(request), "/" + norm_path)
            if rendered is not None:
                md_text, canon_md = rendered
                return markdown_response(md_text, md_path=canon_md)

        dist = _current_dist().resolve()
        if full_path:
            static_candidate = (dist / full_path).resolve()
            if dist.is_dir() and static_candidate.is_file() and static_candidate.is_relative_to(dist):
                suffix = static_candidate.suffix.lower()
                if suffix in {".html", ".htm"}:
                    return FileResponse(static_candidate)
                cache = _UNHASHED_TEXT_CACHE if suffix in _UNHASHED_TEXT_SUFFIXES else _STATIC_FILE_CACHE
                return FileResponse(static_candidate, headers={"Cache-Control": cache})

        discovery_headers = {
            "Vary": "Accept",
            "Link": build_link_header(md_alt or "/index.md"),
        }

        index_html = dist / "index.html"
        if index_html.is_file():
            if norm_path:
                rendered_html = _inject_spa_route_metadata(
                    index_html.read_text(encoding="utf-8"),
                    base_url=_public_base_url(request),
                    norm_path=norm_path,
                    md_alt=md_alt,
                )
                return HTMLResponse(content=rendered_html, status_code=200, headers=discovery_headers)
            return FileResponse(index_html, headers=discovery_headers)

        if _is_production_env():
            return JSONResponse(status_code=404, content={"detail": "Not found"})

        return HTMLResponse(
            content=(
                "<!doctype html><html lang='en'><head><meta charset='utf-8'/>"
                "<title>AI Watchdogs · India Hub</title></head>"
                "<body style='font-family:system-ui,sans-serif;max-width:680px;margin:3rem auto;padding:1rem;background:#F6F4EF;color:#1B1A17;'>"
                "<h1>AI Watchdogs · India — Coordinator Hub API</h1>"
                "<p>The FastAPI Coordinator Hub is live. Build the frontend via <code>cd web && npm ci && npm run build</code> "
                "or run Vite dev server on <code>http://127.0.0.1:5173</code>.</p>"
                "<ul>"
                "<li><a href='/health'>/health</a></li>"
                "<li><a href='/index.md'>/index.md</a></li>"
                "<li><a href='/llms.txt'>/llms.txt</a></li>"
                "<li><a href='/mcp'>/mcp</a></li>"
                "<li><a href='/api/head'>/api/head</a></li>"
                "<li><a href='/api/missions'>/api/missions</a></li>"
                "<li><a href='/api/findings'>/api/findings</a></li>"
                "<li><a href='/api/events'>/api/events</a></li>"
                "<li><a href='/join.txt'>/join.txt</a></li>"
                "<li><a href='/docs'>/docs (OpenAPI)</a></li>"
                "</ul></body></html>"
            ),
            status_code=200,
            headers=discovery_headers,
        )

    return application


_DEFAULT_APP: FastAPI | None = None
_DEFAULT_APP_LOCK = threading.Lock()


def _init_default_app() -> FastAPI:
    global _DEFAULT_APP
    with _DEFAULT_APP_LOCK:
        if _DEFAULT_APP is None:
            _DEFAULT_APP = create_app()
        return _DEFAULT_APP


def get_default_app() -> FastAPI:
    """Return the lazily-initialized process-wide default Hub ASGI application.

    Fails closed with a degraded 503 ASGI app when running in production
    (``VERCEL=1`` or ``AIWATCHDOGS_REQUIRE_POSTGRES=1``) without ``DATABASE_URL``
    or ``POSTGRES_URL`` configured, or if database startup fails (with bounded
    self-healing retries for transient startup failures).
    """
    if is_postgres_required() and resolve_database_url() is None:
        return create_degraded_app(
            reason="Durable PostgreSQL storage is required in production (DATABASE_URL or POSTGRES_URL not configured)."
        )
    if _DEFAULT_APP is not None:
        return _DEFAULT_APP
    try:
        return _init_default_app()
    except Exception as exc:
        logger.error(
            "Failed to initialize Coordinator Hub app (%s): %s",
            type(exc).__name__,
            redact_database_url(str(exc)),
        )
        return create_degraded_app(
            reason="Coordinator Hub database initialization failed.",
            retry_factory=_init_default_app,
            retry_cooldown_s=3.0,
        )


def __getattr__(name: str) -> Any:
    if name == "app":
        return get_default_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def run_cli() -> None:
    """CLI entrypoint for `aiwatchdogs-hub` running uvicorn."""
    import argparse
    import uvicorn

    parser = argparse.ArgumentParser(description="Run the AI Watchdogs India Coordinator Hub.")
    parser.add_argument("--host", default=os.environ.get("AIWATCHDOGS_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("AIWATCHDOGS_PORT", "8000")))
    parser.add_argument("--reload", action="store_true", help="Enable auto-reload for development")
    args = parser.parse_args()

    uvicorn.run(
        "aiwatchdogs.hub.app:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )
