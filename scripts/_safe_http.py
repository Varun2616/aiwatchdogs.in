"""Shared safe HTTP(S) fetch helper for project build scripts.

Enforces SSRF, redirect-chain, Content-Length, and bounded streaming protections:
- Validates initial URL and EVERY redirect target via ``aiwatchdogs.core.safety.validate_safe_http_url``
  (blocking ``file://``, embedded credentials, loopback, private/CGNAT/link-local/cloud-metadata IPs).
- Resolves hostnames via ``socket.getaddrinfo`` and rejects any host resolving to a non-public IP.
- Disables automatic redirect following so every 3xx ``Location`` hop is re-validated before fetching.
- Safely parses ``Content-Length`` (never crashing on non-integer headers) and enforces bounded
  streaming reads (``max_bytes``) so oversized responses cannot exhaust memory.
"""

from __future__ import annotations

import ipaddress
import socket
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urljoin, urlsplit

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from aiwatchdogs.core.safety import is_public_ip_address, validate_safe_http_url  # noqa: E402

DEFAULT_MAX_BYTES = 100 * 1024 * 1024  # 100 MiB upper bound for official datasets/PDFs
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_CHUNK_SIZE = 65_536
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_NO_RETRY_HTTP_STATUSES = frozenset({400, 401, 403, 404, 405, 410, 422, 451})


class UnsafeUrlError(ValueError):
    """Raised when a URL or redirect target fails safe public HTTP(S) validation."""


class ResponseTooLargeError(ValueError):
    """Raised when an HTTP response exceeds the configured ``max_bytes`` limit."""


class SafeHttpStatusError(RuntimeError):
    """Raised when an HTTP request returns an unexpected non-2xx status code."""

    def __init__(self, status_code: int, url: str, message: str | None = None) -> None:
        self.status_code = int(status_code)
        self.url = url
        super().__init__(message or f"HTTP {self.status_code} for {url}")


@dataclass(frozen=True)
class SafeHttpResponse:
    url: str
    status_code: int
    headers: dict[str, str]
    content: bytes


def parse_content_length(value: str | None) -> int | None:
    """Safely parse an HTTP Content-Length header, returning None if absent or non-integer."""
    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned or not cleaned.isdigit():
        return None
    try:
        parsed = int(cleaned)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None


def validate_public_fetch_url(
    url: str,
    *,
    require_https: bool = True,
    resolve_dns: bool = True,
) -> str:
    """Validate URL syntax/scheme/host AND verify resolved DNS IPs are globally routable."""
    try:
        cleaned = validate_safe_http_url(url, require_https=require_https, allow_private=False)
    except ValueError as exc:
        raise UnsafeUrlError(str(exc)) from exc

    parsed = urlsplit(cleaned)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

    if resolve_dns:
        # Skip DNS lookup if host is already a validated public IP literal.
        try:
            ip_lit = ipaddress.ip_address(host)
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise UnsafeUrlError(f"DNS resolution failed for {host!r}: {exc}") from exc
            if not infos:
                raise UnsafeUrlError(f"DNS resolution returned no addresses for {host!r}")
            for _family, _socktype, _proto, _canonname, sockaddr in infos:
                addr_str = str(sockaddr[0]).split("%", 1)[0]
                try:
                    ip_obj = ipaddress.ip_address(addr_str)
                except ValueError as exc:
                    raise UnsafeUrlError(f"Invalid resolved IP {addr_str!r} for {host!r}") from exc
                if not is_public_ip_address(ip_obj):
                    raise UnsafeUrlError(
                        f"Blocked non-public resolved IP {addr_str!r} for hostname {host!r}"
                    )
        else:
            if not is_public_ip_address(ip_lit):
                raise UnsafeUrlError(f"Blocked non-public IP address: {host!r}")

    return cleaned


def _fetch_once(
    url: str,
    *,
    headers: Mapping[str, str] | None,
    timeout: float | httpx.Timeout,
    max_bytes: int,
    max_redirects: int,
    require_https: bool,
    resolve_dns: bool,
    client: httpx.Client | None,
) -> SafeHttpResponse:
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive.")
    if max_redirects < 0:
        raise ValueError("max_redirects must be >= 0.")

    current_url = validate_public_fetch_url(
        url, require_https=require_https, resolve_dns=resolve_dns
    )
    req_headers = dict(headers or {})
    owns_client = client is None
    active_client = (
        httpx.Client(follow_redirects=False, timeout=timeout, headers=req_headers)
        if owns_client
        else client
    )
    assert active_client is not None
    try:
        hops = 0
        while True:
            with active_client.stream(
                "GET",
                current_url,
                headers=None if owns_client else req_headers,
                follow_redirects=False,
            ) as resp:
                status = int(resp.status_code)
                if status in _REDIRECT_STATUSES:
                    location = resp.headers.get("location")
                    if not location:
                        raise SafeHttpStatusError(status, current_url, f"HTTP {status} redirect without Location for {current_url}")
                    hops += 1
                    if hops > max_redirects:
                        raise UnsafeUrlError(f"Exceeded max_redirects ({max_redirects}) fetching {url}")
                    next_raw = urljoin(current_url, location.strip())
                    current_url = validate_public_fetch_url(
                        next_raw, require_https=require_https, resolve_dns=resolve_dns
                    )
                    continue

                clen = parse_content_length(resp.headers.get("content-length"))
                if clen is not None and clen > max_bytes:
                    raise ResponseTooLargeError(
                        f"Content-Length {clen} exceeds max_bytes={max_bytes} for {current_url}"
                    )

                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes(chunk_size=DEFAULT_CHUNK_SIZE):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise ResponseTooLargeError(
                            f"Response body exceeded max_bytes={max_bytes} for {current_url}"
                        )
                    chunks.append(chunk)

                hdr_map = {k.lower(): v for k, v in resp.headers.items()}
                return SafeHttpResponse(
                    url=current_url,
                    status_code=status,
                    headers=hdr_map,
                    content=b"".join(chunks),
                )
    finally:
        if owns_client:
            active_client.close()


def safe_fetch_bytes(
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    timeout: float | httpx.Timeout = 60.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    require_https: bool = True,
    resolve_dns: bool = True,
    retries: int = 3,
    retry_backoff: float = 1.0,
    raise_for_status: bool = True,
    client: httpx.Client | None = None,
) -> SafeHttpResponse:
    """Safely fetch a public HTTP(S) URL with SSRF, redirect, Content-Length, and size guards."""
    attempts = max(1, int(retries))
    last_exc: Exception | None = None
    for attempt in range(attempts):
        try:
            resp = _fetch_once(
                url,
                headers=headers,
                timeout=timeout,
                max_bytes=max_bytes,
                max_redirects=max_redirects,
                require_https=require_https,
                resolve_dns=resolve_dns,
                client=client,
            )
            if raise_for_status and resp.status_code != 200:
                raise SafeHttpStatusError(resp.status_code, resp.url)
            return resp
        except (UnsafeUrlError, ResponseTooLargeError):
            raise
        except SafeHttpStatusError as exc:
            if exc.status_code in _NO_RETRY_HTTP_STATUSES or attempt == attempts - 1:
                raise
            last_exc = exc
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            last_exc = exc
            if attempt == attempts - 1:
                raise RuntimeError(f"Failed fetching {url}: {exc}") from exc
        if retry_backoff > 0:
            time.sleep(retry_backoff * (attempt + 1))
    raise RuntimeError(f"Failed fetching {url}: {last_exc}")


def safe_get_bytes(
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    timeout: float | httpx.Timeout = 60.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    require_https: bool = True,
    resolve_dns: bool = True,
    retries: int = 3,
    retry_backoff: float = 1.0,
    client: httpx.Client | None = None,
) -> bytes:
    """Fetch a public HTTP(S) URL and return its bounded raw bytes (raising on non-200)."""
    return safe_fetch_bytes(
        url,
        headers=headers,
        timeout=timeout,
        max_bytes=max_bytes,
        max_redirects=max_redirects,
        require_https=require_https,
        resolve_dns=resolve_dns,
        retries=retries,
        retry_backoff=retry_backoff,
        raise_for_status=True,
        client=client,
    ).content


def safe_get_text(
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    timeout: float | httpx.Timeout = 30.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    require_https: bool = True,
    resolve_dns: bool = True,
    retries: int = 3,
    retry_backoff: float = 1.0,
    encoding: str = "utf-8",
    client: httpx.Client | None = None,
) -> str:
    """Fetch a public HTTP(S) URL and return bounded decoded text (raising on non-200)."""
    raw = safe_get_bytes(
        url,
        headers=headers,
        timeout=timeout,
        max_bytes=max_bytes,
        max_redirects=max_redirects,
        require_https=require_https,
        resolve_dns=resolve_dns,
        retries=retries,
        retry_backoff=retry_backoff,
        client=client,
    )
    return raw.decode(encoding, errors="replace")
