"""Kerala Finance Department budget-document connector (Tier 1).

The Kerala Finance Department publishes its budget papers on
``https://www.finance.kerala.gov.in/bdgtDcs.jsp``.  Each row on that public
index carries a JavaScript ``dwldDoc('...')`` handler; the actual PDF is served
by ``/includeWeb/fileViewer.jsp?dId=...`` with
``Content-Disposition: attachment``.

This connector:

* parses the public index into :class:`KeralaBudgetDocument` records;
* resolves the official download URL for a document id; and
* loads the PDF through :func:`aiwatchdogs.connectors.loader.load_dataset`, so
  the normal fail-closed SHA-256, bounded-download and PII-scrubbing guarantees
  apply.

It is a Tier-1 connector: no login, CAPTCHA, cookie or credential is used.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Final
from urllib.parse import quote, urljoin, urlparse

import httpx
from protego import Protego

from aiwatchdogs.connectors.loader import (
    USER_AGENT,
    _ORIGINAL_HTTPX_STREAM,
    _build_pinned_stream_kwargs,
    _resolve_and_validate_public_https_url,
    load_dataset,
)
from aiwatchdogs.core.models import LoadedDataset
from aiwatchdogs.core.safety import is_public_ip_address, validate_safe_http_url

KERALA_FINANCE_HOSTS: Final[frozenset[str]] = frozenset(
    {"www.finance.kerala.gov.in", "finance.kerala.gov.in"}
)
KERALA_BUDGET_LANDING_URL: Final[str] = "https://www.finance.kerala.gov.in/bdgtDcs.jsp"
KERALA_BUDGET_VIEWER_PATH: Final[str] = "includeWeb/fileViewer.jsp"
KERALA_BUDGET_PUBLISHER: Final[str] = "Finance Department, Government of Kerala"
KERALA_BUDGET_JURISDICTION: Final[str] = "State:Kerala"
MAX_INDEX_BYTES: Final[int] = 5 * 1024 * 1024
MAX_INDEX_REDIRECTS: Final[int] = 5
MAX_ROBOTS_BYTES: Final[int] = 512 * 1024
DEFAULT_POLITE_INTERVAL_SECONDS: Final[float] = 1.0

_REDIRECT_STATUSES: Final[frozenset[int]] = frozenset({301, 302, 303, 307, 308})
_RATE_LIMIT_LOCK = threading.Lock()
_LAST_REQUEST_TS: dict[str, float] = {}

KERALA_BUDGET_SOURCE: Final[dict[str, Any]] = {
    "id": "src-kerala-finance",
    "slug": "kerala-finance-budget",
    "name": "Kerala Finance Department Budget Documents",
    "pillar": "budget",
    "authority": "Finance Department, Government of Kerala",
    "base_url": "https://www.finance.kerala.gov.in",
    "official_publisher": KERALA_BUDGET_PUBLISHER,
    "source_landing_page": KERALA_BUDGET_LANDING_URL,
    "mirror_name": "",
    "retrieval_url": KERALA_BUDGET_LANDING_URL,
    "ingestion_tier": 1,
    "connector_type": "http_pdf",
    "data_contents": (
        "Kerala Annual Financial Statements, Revised Annual Financial Statements "
        "and related budget documents"
    ),
    "format_access": "Official Finance Department PDF downloads (public, no login)",
    "robots_policy": "strict-polite-1rps",
}

_DOC_ID_RE = re.compile(r"^[A-Za-z0-9]{6,64}$")
_DWLD_DOC_RE = re.compile(r"dwldDoc\(\s*['\"]([A-Za-z0-9]{6,64})['\"]\s*\)")
_DID_QUERY_RE = re.compile(r"[?&]dId=([A-Za-z0-9]{6,64})")
_DATE_ISO_RE = re.compile(r"\b(20\d{2})-(\d{2})-(\d{2})\b")
_DATE_DMY_RE = re.compile(r"\b(\d{2})-(\d{2})-(20\d{2})\b")
_FISCAL_YEAR_RE = re.compile(r"\b(20\d{2})\s*[-–]\s*(20\d{2}|\d{2})(?!\s*[-–]\s*\d{2})\b")


@dataclass(frozen=True, slots=True)
class KeralaBudgetDocument:
    """One document listed on the Kerala Finance Department budget page."""

    doc_id: str
    title: str
    published_on: str | None
    fiscal_year: str | None
    download_url: str
    landing_page: str = KERALA_BUDGET_LANDING_URL

    def as_record(self) -> dict[str, Any]:
        """Return a provenance-friendly record for the generic dataset pipeline."""
        return {
            "record_type": "kerala_budget_document",
            "doc_id": self.doc_id,
            "title": self.title,
            "published_on": self.published_on,
            "fiscal_year": self.fiscal_year,
            "download_url": self.download_url,
            "landing_page": self.landing_page,
            "official_publisher": KERALA_BUDGET_PUBLISHER,
            "jurisdiction": KERALA_BUDGET_JURISDICTION,
            "source_url": self.download_url,
        }


def _clean_text(value: str) -> str:
    return " ".join(value.replace("\xa0", " ").split())


def _parse_date(value: str) -> str | None:
    """Normalise the printed ``DD-MM-YYYY`` / hidden ``YYYY-MM-DD`` date to ISO."""
    iso = _DATE_ISO_RE.search(value)
    if iso:
        return f"{iso.group(1)}-{iso.group(2)}-{iso.group(3)}"
    dmy = _DATE_DMY_RE.search(value)
    if dmy:
        return f"{dmy.group(3)}-{dmy.group(2)}-{dmy.group(1)}"
    return None


def _parse_fiscal_year(value: str) -> str | None:
    for match in _FISCAL_YEAR_RE.finditer(value):
        start_year = int(match.group(1))
        end = match.group(2)
        if len(end) == 4:
            if int(end) != start_year + 1:
                continue
        else:
            if int(end) != (start_year + 1) % 100:
                continue
        return f"{start_year}-{end[-2:]}"
    return None


def _validate_kerala_finance_url(url: str) -> str:
    cleaned = validate_safe_http_url(url, require_https=True, allow_private=False)
    host = (urlparse(cleaned).hostname or "").lower().rstrip(".")
    if host not in KERALA_FINANCE_HOSTS:
        raise ValueError(
            f"Refusing non-Kerala Finance Department host {host!r} in {url!r}."
        )
    return cleaned


def _resolve_kerala_finance_url(url: str, *, live_transport: bool) -> tuple[str, str | None]:
    """Validate Kerala host/HTTPS AND resolve DNS to pin a public IP (closes DNS-rebinding SSRF)."""
    cleaned = _validate_kerala_finance_url(url)
    if live_transport:
        pinned_ip = _resolve_and_validate_public_https_url(cleaned, resolve_dns=True)
        return cleaned, pinned_ip

    # Even with an injected MockTransport client, reject non-public DNS results (while tolerating
    # offline gaierror when no external DNS is available in unit tests).
    parsed = urlparse(cleaned)
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return cleaned, None
    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        try:
            resolved_ip = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            continue
        if not is_public_ip_address(resolved_ip):
            raise PermissionError(
                f"Refused URL {cleaned!r}: hostname '{hostname}' resolved to non-public IP address '{resolved_ip}'."
            )
        resolved_ips.append(resolved_ip)
    pinned = str(min(resolved_ips, key=lambda addr: addr.version)) if resolved_ips else None
    return cleaned, pinned


def _validate_doc_id(doc_id: str) -> str:
    cleaned = str(doc_id).strip()
    if not _DOC_ID_RE.fullmatch(cleaned):
        raise ValueError(
            "Kerala budget document id must be 6-64 ASCII letters/digits "
            f"(got {doc_id!r})."
        )
    return cleaned


def resolve_kerala_budget_download_url(
    doc_id: str,
    *,
    landing_page: str = KERALA_BUDGET_LANDING_URL,
) -> str:
    """Build the official ``fileViewer.jsp`` URL for a Kerala budget document id."""
    base = _validate_kerala_finance_url(landing_page)
    clean_id = _validate_doc_id(doc_id)
    return urljoin(base, f"{KERALA_BUDGET_VIEWER_PATH}?dId={quote(clean_id, safe='')}")


class _BudgetIndexParser(HTMLParser):
    """Extract ``dwldDoc`` rows from the Kerala budget index without regex backtracking."""

    _BREAK_TAGS = frozenset({"br", "p", "div", "li", "hr"})
    _DISPLAY_NONE_RE = re.compile(r"display\s*:\s*none", re.IGNORECASE)

    def __init__(self, *, landing_page: str) -> None:
        super().__init__(convert_charrefs=True)
        self.landing_page = landing_page
        self.documents: list[KeralaBudgetDocument] = []
        self._seen: set[str] = set()
        self._in_row = False
        self._in_cell = False
        self._cells: list[str] = []
        self._cell_parts: list[str] = []
        self._row_doc_id: str | None = None
        self._hidden_tag_stack: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        name = tag.lower()
        if name == "tr":
            if self._in_cell:
                self._flush_cell()
            if self._in_row:
                self._flush_row()
            self._in_row = True
            self._cells = []
            self._row_doc_id = None
            self._hidden_tag_stack = []
        elif name in {"td", "th"} and self._in_row:
            if self._in_cell:
                self._flush_cell()
            self._in_cell = True
            self._cell_parts = []
            self._hidden_tag_stack = []
            self._capture_doc_id(attrs)
        elif name == "a" and self._in_row:
            self._capture_doc_id(attrs)
        elif self._in_cell:
            if name in self._BREAK_TAGS:
                self._cell_parts.append(" ")
            else:
                for k, v in attrs:
                    if k.lower() == "style" and v and self._DISPLAY_NONE_RE.search(v):
                        self._cell_parts.append(" ")
                        self._hidden_tag_stack.append(name)
                        break

    def handle_endtag(self, tag: str) -> None:
        name = tag.lower()
        if name in {"td", "th"} and self._in_cell:
            self._flush_cell()
        elif name == "tr" and self._in_row:
            if self._in_cell:
                self._flush_cell()
            self._flush_row()
            self._in_row = False
        elif name == "table" and self._in_row:
            if self._in_cell:
                self._flush_cell()
            self._flush_row()
            self._in_row = False
        elif self._in_cell:
            if name in self._BREAK_TAGS:
                self._cell_parts.append(" ")
            elif self._hidden_tag_stack and self._hidden_tag_stack[-1] == name:
                self._hidden_tag_stack.pop()
                self._cell_parts.append(" ")

    def handle_data(self, data: str) -> None:
        if self._in_cell:
            self._cell_parts.append(data)

    def close(self) -> None:
        super().close()
        if self._in_cell:
            self._flush_cell()
        if self._in_row:
            self._flush_row()
            self._in_row = False

    def _flush_cell(self) -> None:
        self._cells.append(_clean_text("".join(self._cell_parts)))
        self._cell_parts = []
        self._hidden_tag_stack = []
        self._in_cell = False

    def _capture_doc_id(self, attrs: list[tuple[str, str | None]]) -> None:
        for key, value in attrs:
            if not value or key.lower() not in {"onclick", "href"}:
                continue
            match = _DWLD_DOC_RE.search(value) or _DID_QUERY_RE.search(value)
            if match:
                self._row_doc_id = match.group(1)
                return

    def _flush_row(self) -> None:
        doc_id = self._row_doc_id
        self._row_doc_id = None
        if not doc_id or doc_id in self._seen:
            self._cells = []
            return
        title = self._cells[0] if self._cells else ""
        if not title:
            self._cells = []
            return
        published_on = _parse_date(self._cells[1]) if len(self._cells) > 1 else None
        fiscal_year = (
            _parse_fiscal_year(self._cells[2]) if len(self._cells) > 2 else None
        )
        if fiscal_year is None:
            fiscal_year = _parse_fiscal_year(title)
        self._seen.add(doc_id)
        self.documents.append(
            KeralaBudgetDocument(
                doc_id=doc_id,
                title=title,
                published_on=published_on,
                fiscal_year=fiscal_year,
                download_url=resolve_kerala_budget_download_url(
                    doc_id, landing_page=self.landing_page
                ),
                landing_page=self.landing_page,
            )
        )
        self._cells = []


def parse_kerala_budget_documents(
    html: str,
    *,
    landing_page: str = KERALA_BUDGET_LANDING_URL,
) -> list[KeralaBudgetDocument]:
    """Parse the Kerala Finance Department budget index into document records."""
    base = _validate_kerala_finance_url(landing_page)
    parser = _BudgetIndexParser(landing_page=base)
    parser.feed(html)
    parser.close()
    return parser.documents


def _decode_bytes_safe(payload: bytes, encoding: str | None) -> str:
    enc = (encoding or "utf-8").strip() or "utf-8"
    try:
        return payload.decode(enc, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _polite_wait(host: str, min_interval: float) -> None:
    """Enforce ``strict-polite-1rps`` spacing between remote requests to a Kerala host."""
    interval = max(0.0, float(min_interval))
    if interval <= 0.0:
        return
    with _RATE_LIMIT_LOCK:
        now = time.monotonic()
        last = _LAST_REQUEST_TS.get(host)
        if last is not None:
            remaining = (last + interval) - now
            if remaining > 0.0:
                time.sleep(remaining)
        _LAST_REQUEST_TS[host] = time.monotonic()


def _check_robots_permission(
    client: httpx.Client,
    url: str,
    *,
    live_transport: bool,
    robots_cache: dict[str, Protego],
    min_interval: float,
) -> float:
    """Honor ``robots_policy='strict-polite-1rps'`` using Protego before issuing a remote fetch."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    rules = robots_cache.get(host)
    if rules is None:
        robots_url = f"https://{host}/robots.txt"
        current_robots = robots_url
        body = ""
        for _hop in range(MAX_INDEX_REDIRECTS + 1):
            clean_r, pinned_r = _resolve_kerala_finance_url(current_robots, live_transport=live_transport)
            req_url, req_kwargs, _used_pin = _build_pinned_stream_kwargs(
                clean_r, pinned_r, live_transport=live_transport
            )
            req_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
            if "headers" in req_kwargs:
                req_headers.update(req_kwargs["headers"])
            stream_kwargs = {k: v for k, v in req_kwargs.items() if k != "headers"}
            _polite_wait(host, min_interval)
            with client.stream(
                "GET",
                req_url,
                headers=req_headers,
                follow_redirects=False,
                **stream_kwargs,
            ) as response:
                if response.status_code in _REDIRECT_STATUSES:
                    location = response.headers.get("location", "").strip()
                    if not location:
                        raise PermissionError(f"robots.txt redirect from {current_robots} missing Location header.")
                    next_url = _validate_kerala_finance_url(urljoin(current_robots, location))
                    if urlparse(next_url).path != "/robots.txt":
                        raise PermissionError(f"Refused non-robots.txt redirect target {next_url!r}.")
                    current_robots = next_url
                    continue
                if response.status_code in {404, 410}:
                    body = ""
                    break
                if response.status_code != 200:
                    raise PermissionError(
                        f"Unable to verify robots.txt for {host!r} (HTTP {response.status_code}); failing closed."
                    )
                ct = response.headers.get("content-type", "").lower()
                chunks: list[bytes] = []
                total = 0
                for chunk in response.iter_bytes():
                    total += len(chunk)
                    if total > MAX_ROBOTS_BYTES:
                        raise PermissionError(f"robots.txt for {host!r} exceeded maximum size.")
                    chunks.append(chunk)
                decoded = _decode_bytes_safe(b"".join(chunks), response.encoding)
                if "html" in ct or decoded.lstrip().startswith("<"):
                    raise PermissionError(
                        f"robots.txt for {host!r} returned HTML instead of robots directives; failing closed."
                    )
                body = decoded
                break
        else:
            raise PermissionError(f"robots.txt for {host!r} exceeded maximum redirects.")
        rules = Protego.parse(body)
        robots_cache[host] = rules

    if not rules.can_fetch(url, USER_AGENT):
        raise PermissionError(f"robots.txt on {host!r} disallows fetching {url!r} for {USER_AGENT}.")
    delay = max(float(min_interval), float(rules.crawl_delay(USER_AGENT) or 0.0))
    rate = rules.request_rate(USER_AGENT)
    if rate and rate.requests:
        delay = max(delay, float(rate.seconds) / float(rate.requests))
    return delay


def _read_index_html(
    client: httpx.Client,
    url: str,
    *,
    max_bytes: int,
    max_redirects: int = MAX_INDEX_REDIRECTS,
    live_transport: bool = False,
    respect_robots: bool = False,
    min_interval: float = DEFAULT_POLITE_INTERVAL_SECONDS,
) -> tuple[str, str]:
    """Fetch the budget index with hop-by-hop redirect & DNS/IP validation.

    Automatic redirect following is disabled (both on the client we create and
    per request, including for injected clients).  Every redirect destination is
    validated against the official Kerala Finance hosts and public DNS IPs
    *before* any request is made to it, so a redirect or DNS rebinding cannot
    steer the request to a blocked or private host.
    """
    current_url, pinned_ip = _resolve_kerala_finance_url(url, live_transport=live_transport)
    robots_cache: dict[str, Protego] = {}
    for _hop in range(max_redirects + 1):
        host = (urlparse(current_url).hostname or "").lower().rstrip(".")
        if respect_robots:
            delay = _check_robots_permission(
                client,
                current_url,
                live_transport=live_transport,
                robots_cache=robots_cache,
                min_interval=min_interval,
            )
            _polite_wait(host, delay)
        req_url, req_kwargs, used_pinned_ip = _build_pinned_stream_kwargs(
            current_url, pinned_ip, live_transport=live_transport
        )
        req_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
        if "headers" in req_kwargs:
            req_headers.update(req_kwargs["headers"])
        stream_kwargs = {k: v for k, v in req_kwargs.items() if k != "headers"}
        with client.stream(
            "GET",
            req_url,
            headers=req_headers,
            follow_redirects=False,
            **stream_kwargs,
        ) as response:
            if response.status_code in _REDIRECT_STATUSES:
                location = response.headers.get("location", "").strip()
                if not location:
                    raise ValueError(
                        f"Redirect response from {current_url} missing Location header."
                    )
                next_url, next_pinned_ip = _resolve_kerala_finance_url(
                    urljoin(current_url, location),
                    live_transport=live_transport,
                )
                current_url = next_url
                pinned_ip = next_pinned_ip
                continue
            response.raise_for_status()
            if used_pinned_ip:
                final_url = current_url
            else:
                final_url = _validate_kerala_finance_url(str(response.url or current_url))
            content_type = response.headers.get("content-type", "").lower()
            if (
                content_type
                and "html" not in content_type
                and "text/plain" not in content_type
            ):
                raise ValueError(
                    f"Kerala budget index returned non-HTML content type {content_type!r}."
                )
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(
                        f"Kerala budget index exceeds maximum allowed size of {max_bytes} bytes."
                    )
                chunks.append(chunk)
            return _decode_bytes_safe(b"".join(chunks), response.encoding), final_url
    raise ValueError(
        f"Kerala budget index exceeded maximum allowed redirects ({max_redirects})."
    )


def fetch_kerala_budget_documents(
    *,
    client: httpx.Client | None = None,
    timeout: float = 30.0,
    max_bytes: int = MAX_INDEX_BYTES,
    respect_robots: bool | None = None,
    min_request_interval: float = DEFAULT_POLITE_INTERVAL_SECONDS,
) -> list[KeralaBudgetDocument]:
    """Fetch and parse the live Kerala Finance Department budget index.

    ``client`` is injectable for offline tests.  Automatic redirect following is
    disabled; every redirect destination is validated against the official
    Kerala Finance hosts and resolved public IPs before any request is made to it.
    Remote fetches disable environment proxies/netrc (``trust_env=False``) and
    honor ``robots_policy='strict-polite-1rps'``.
    """
    landing = _validate_kerala_finance_url(KERALA_BUDGET_LANDING_URL)
    owns_client = client is None
    if client is None:
        client = httpx.Client(
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
            follow_redirects=False,
            timeout=timeout,
            trust_env=False,
        )
    is_mock_transport = isinstance(getattr(client, "_transport", None), httpx.MockTransport)
    live_transport = (
        owns_client
        and not is_mock_transport
        and httpx.Client.stream is _ORIGINAL_HTTPX_STREAM
    )
    should_check_robots = (
        bool(respect_robots)
        if respect_robots is not None
        else (owns_client or not is_mock_transport)
    )
    try:
        html, final_url = _read_index_html(
            client,
            landing,
            max_bytes=max_bytes,
            live_transport=live_transport,
            respect_robots=should_check_robots,
            min_interval=min_request_interval,
        )
    finally:
        if owns_client:
            client.close()
    return parse_kerala_budget_documents(html, landing_page=final_url)


def load_kerala_budget_document(
    doc_id: str,
    *,
    expected_sha256: str | None = None,
    landing_page: str = KERALA_BUDGET_LANDING_URL,
) -> LoadedDataset:
    """Load one official Kerala budget PDF through the fail-closed dataset loader.

    Passing ``expected_sha256`` makes a digest mismatch raise
    :class:`aiwatchdogs.connectors.loader.DigestMismatchError` before parsing.
    """
    base = _validate_kerala_finance_url(landing_page)
    url = resolve_kerala_budget_download_url(doc_id, landing_page=base)
    return load_dataset(
        url,
        fmt="pdf",
        context={
            "official_publisher": KERALA_BUDGET_PUBLISHER,
            "source_landing_page": base,
            "retrieval_url": url,
            "jurisdiction": KERALA_BUDGET_JURISDICTION,
        },
        expected_sha256=expected_sha256,
    )


__all__ = [
    "KERALA_BUDGET_JURISDICTION",
    "KERALA_BUDGET_LANDING_URL",
    "KERALA_BUDGET_PUBLISHER",
    "KERALA_BUDGET_SOURCE",
    "KERALA_FINANCE_HOSTS",
    "MAX_INDEX_BYTES",
    "KeralaBudgetDocument",
    "fetch_kerala_budget_documents",
    "load_kerala_budget_document",
    "parse_kerala_budget_documents",
    "resolve_kerala_budget_download_url",
]
