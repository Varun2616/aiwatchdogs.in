"""Release watcher: notice new official releases (press notes, audit reports, datasets) as they appear.

A scheduled scan (``POST /api/releases/scan``) reads a fixed list of official "what's new" feeds,
stores each item it has not seen before in ``release_items`` and, when configured, posts a short
alert to Discord and/or Telegram. The public can browse them at ``/releases`` and ``/releases.atom``.

New releases of the kinds worth auditing (audit reports, datasets, bills by default) are also turned
into Stage 1 source-discovery tasks in the standing "Just Released" project (``queue_release_tasks``),
so the swarm's normal S1 -> R1 -> X1 pipeline audits them. A daily cap and a kill switch bound this.

Safety rules:
- Only the hosts each feed declares are fetched, over HTTPS, with redirects checked hop by hop.
- Responses are size-capped and XML with a DOCTYPE/ENTITY declaration is refused.
- Titles are scrubbed of personal data (Aadhaar, PAN, phone numbers, emails) before storage, and
  feeds about named individuals (for example SEBI enforcement orders) are skipped.
- The first scan of a feed records what is already there as a baseline and sends no alert, so a
  newly added feed never floods the alert channels.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

from aiwatchdogs.core.safety import scrub_pii, validate_safe_http_url
from aiwatchdogs.hub.database import dumps_json

RELEASE_CATEGORIES: dict[str, str] = {
    "press": "Press releases",
    "bill": "Bills and Acts",
    "audit": "Audit reports",
    "dataset": "New datasets",
    "finance": "Money and banking",
    "regulation": "Regulations and circulars",
}

MAX_FEED_BYTES = 3 * 1024 * 1024
MAX_REDIRECTS = 3
FETCH_TIMEOUT_SECONDS = 12.0
MAX_ITEMS_PER_FEED = 200
MAX_TITLE_CHARS = 300
# Identifies the watcher honestly. (PIB answers 403 when the User-Agent carries a URL, so none is included.)
USER_AGENT = "AIWatchdogsIndia-ReleaseWatcher/1.0"

_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
# PIB's feed serves English or Hindi titles depending on its own session state, so both are matched:
# विधेयक = bill, अधिनियम = Act, अध्यादेश = ordinance; सूचकांक = index, आंकड़े/आँकड़े = data, सर्वेक्षण = survey.
_BILL_RE = re.compile(r"\b(bill|bills|act,?\s+20\d\d|ordinance)\b|विधेयक|अधिनियम|अध्यादेश", re.IGNORECASE)
_DATA_RE = re.compile(
    r"\b(index|indices|data|dataset|statistics|statistical|survey|estimates?|gdp|inflation|cpi|wpi|iip|"
    r"census|bulletin)\b|सूचकांक|आंकड़े|आँकड़े|सर्वेक्षण",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ReleaseFeed:
    id: str
    name: str
    publisher: str
    url: str
    kind: str  # "rss" | "cag_html" | "datagovin"
    category: str
    hosts: frozenset[str]
    exclude_url: re.Pattern[str] | None = None
    # Feeds that need configuration are skipped until this environment variable is set.
    requires_env: str | None = None
    classify_titles: bool = False


FEEDS: tuple[ReleaseFeed, ...] = (
    ReleaseFeed(
        id="pib",
        name="PIB press releases",
        publisher="Press Information Bureau",
        url="https://pib.gov.in/RssMain.aspx?ModId=6&Lang=2&Regid=3",
        kind="rss",
        category="press",
        hosts=frozenset({"pib.gov.in", "www.pib.gov.in"}),
        classify_titles=True,
    ),
    ReleaseFeed(
        id="cag",
        name="CAG audit reports",
        publisher="Comptroller and Auditor General of India",
        url="https://cag.gov.in/en/audit-report",
        kind="cag_html",
        category="audit",
        hosts=frozenset({"cag.gov.in", "www.cag.gov.in"}),
    ),
    ReleaseFeed(
        id="rbi-press",
        name="RBI press releases",
        publisher="Reserve Bank of India",
        url="https://rbi.org.in/pressreleases_rss.xml",
        kind="rss",
        category="finance",
        hosts=frozenset({"rbi.org.in", "www.rbi.org.in"}),
        classify_titles=True,
    ),
    ReleaseFeed(
        id="rbi-publications",
        name="RBI publications and data",
        publisher="Reserve Bank of India",
        url="https://rbi.org.in/Publication_rss.xml",
        kind="rss",
        category="dataset",
        hosts=frozenset({"rbi.org.in", "www.rbi.org.in"}),
    ),
    ReleaseFeed(
        id="sebi",
        name="SEBI circulars, reports and regulations",
        publisher="Securities and Exchange Board of India",
        url="https://www.sebi.gov.in/sebirss.xml",
        kind="rss",
        category="regulation",
        hosts=frozenset({"sebi.gov.in", "www.sebi.gov.in"}),
        # Enforcement orders name private individuals; the project audits institutions only.
        exclude_url=re.compile(r"/enforcement/", re.IGNORECASE),
    ),
    ReleaseFeed(
        id="data-gov-in",
        name="New datasets on data.gov.in",
        publisher="Open Government Data Platform India",
        url="https://api.data.gov.in/lists?format=json&limit=50&filters%5Bactive%5D=1&sort%5Bcreated%5D=desc",
        kind="datagovin",
        category="dataset",
        hosts=frozenset({"api.data.gov.in", "data.gov.in", "www.data.gov.in"}),
        requires_env="AIWATCHDOGS_DATA_GOV_IN_API_KEY",
    ),
)
FEEDS_BY_ID: dict[str, ReleaseFeed] = {f.id: f for f in FEEDS}


@dataclass
class ReleaseItem:
    feed_id: str
    category: str
    title: str
    url: str
    publisher: str
    published_at: str | None = None

    @property
    def id(self) -> str:
        return hashlib.sha256(self.url.encode("utf-8")).hexdigest()[:24]


@dataclass
class FeedResult:
    feed_id: str
    items: list[ReleaseItem] = field(default_factory=list)
    error: str | None = None
    skipped: bool = False


def _clean_text(raw: str | None) -> str:
    text = html.unescape(_TAG_RE.sub(" ", raw or ""))
    text = _WS_RE.sub(" ", text).strip()
    scrubbed, _ = scrub_pii(text)
    return scrubbed[:MAX_TITLE_CHARS].strip()


def _host_ok(url: str, hosts: frozenset[str]) -> bool:
    return (urlsplit(url).hostname or "").lower().rstrip(".") in hosts


def _clean_link(raw: str | None, base: str, feed: ReleaseFeed) -> str | None:
    href = html.unescape((raw or "").strip())
    if not href:
        return None
    url = urljoin(base, href)
    if url.startswith("http://"):
        url = "https://" + url[len("http://"):]
    try:
        url = validate_safe_http_url(url, require_https=True, allow_private=False)
    except ValueError:
        return None
    if not _host_ok(url, feed.hosts):
        return None
    if feed.exclude_url is not None and feed.exclude_url.search(url):
        return None
    return url


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_date(raw: str | None) -> str | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return _iso(parsedate_to_datetime(text))
    except (TypeError, ValueError, IndexError):
        pass
    try:
        return _iso(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except ValueError:
        return None


def classify(feed: ReleaseFeed, title: str) -> str:
    """Bills and data releases announced through general press feeds get their own category."""
    if feed.classify_titles:
        if _BILL_RE.search(title):
            return "bill"
        if feed.category == "press" and _DATA_RE.search(title):
            return "dataset"
    return feed.category


def parse_rss(body: bytes, feed: ReleaseFeed) -> list[ReleaseItem]:
    head = body[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in body.lower():
        raise ValueError("feed declares a DOCTYPE/ENTITY; refusing to parse")
    root = ET.fromstring(body.lstrip(b"\xef\xbb\xbf").strip())
    items: list[ReleaseItem] = []
    nodes = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
    for node in nodes[:MAX_ITEMS_PER_FEED]:
        title = _clean_text(node.findtext("title") or node.findtext("{http://www.w3.org/2005/Atom}title"))
        link_raw = node.findtext("link")
        if not link_raw:
            atom_link = node.find("{http://www.w3.org/2005/Atom}link")
            link_raw = atom_link.get("href") if atom_link is not None else None
        url = _clean_link(link_raw, feed.url, feed)
        if not title or len(title) < 6 or not url:
            continue
        published = _parse_date(
            node.findtext("pubDate")
            or node.findtext("{http://www.w3.org/2005/Atom}updated")
            or node.findtext("{http://purl.org/dc/elements/1.1/}date")
        )
        items.append(ReleaseItem(feed.id, classify(feed, title), title, url, feed.publisher, published))
    return items


_CAG_LINK_RE = re.compile(r'href="(/en/audit-report/details/\d+)"[^>]*>([^<]{6,400})<', re.IGNORECASE)


def parse_cag_html(body: bytes, feed: ReleaseFeed) -> list[ReleaseItem]:
    text = body.decode("utf-8", errors="replace")
    items: list[ReleaseItem] = []
    seen: set[str] = set()
    for href, raw_title in _CAG_LINK_RE.findall(text):
        url = _clean_link(href, feed.url, feed)
        title = _clean_text(raw_title)
        if not url or url in seen or len(title) < 6:
            continue
        seen.add(url)
        items.append(ReleaseItem(feed.id, feed.category, title, url, feed.publisher, None))
        if len(items) >= MAX_ITEMS_PER_FEED:
            break
    return items


def parse_datagovin(body: bytes, feed: ReleaseFeed) -> list[ReleaseItem]:
    data = json.loads(body.decode("utf-8", errors="replace"))
    records = data.get("records") if isinstance(data, dict) else None
    items: list[ReleaseItem] = []
    for rec in (records if isinstance(records, list) else [])[:MAX_ITEMS_PER_FEED]:
        if not isinstance(rec, dict):
            continue
        index_name = str(rec.get("index_name") or "").strip()
        if not re.fullmatch(r"[0-9a-f-]{36}", index_name):
            continue
        title = _clean_text(str(rec.get("title") or ""))
        url = _clean_link(f"https://www.data.gov.in/resource/{index_name}", feed.url, feed)
        if not url or len(title) < 6:
            continue
        orgs = rec.get("org") if isinstance(rec.get("org"), list) else []
        publisher = _clean_text(" / ".join(str(o) for o in orgs[:2])) or feed.publisher
        published = _parse_date(str(rec.get("created_date") or ""))
        items.append(ReleaseItem(feed.id, feed.category, title, url, publisher[:200], published))
    return items


PARSERS = {"rss": parse_rss, "cag_html": parse_cag_html, "datagovin": parse_datagovin}


def _feed_url(feed: ReleaseFeed) -> str:
    if feed.requires_env:
        key = os.environ.get(feed.requires_env, "").strip()
        sep = "&" if "?" in feed.url else "?"
        return f"{feed.url}{sep}api-key={key}"
    return feed.url


def fetch_feed(feed: ReleaseFeed, client: Any) -> bytes:
    """GET a feed over HTTPS, following at most 3 redirects that stay on the feed's own hosts."""
    url = _feed_url(feed)
    for _ in range(MAX_REDIRECTS + 1):
        url = validate_safe_http_url(url, require_https=True, allow_private=False)
        if not _host_ok(url, feed.hosts):
            raise ValueError(f"refusing to fetch off-list host {urlsplit(url).hostname!r}")
        with client.stream("GET", url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"}) as resp:
            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("location", "").strip()
                if not location:
                    raise ValueError("redirect without Location")
                url = urljoin(url, location)
                continue
            if resp.status_code != 200:
                raise ValueError(f"HTTP {resp.status_code}")
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > MAX_FEED_BYTES:
                    raise ValueError("feed larger than 3 MB")
                chunks.append(chunk)
            return b"".join(chunks)
    raise ValueError("too many redirects")


def _redact(message: str) -> str:
    """Keep API keys out of stored error messages."""
    return re.sub(r"api-key=[^&\s]+", "api-key=***", message)[:300]


def scan_feed(feed: ReleaseFeed, client: Any) -> FeedResult:
    if feed.requires_env and not os.environ.get(feed.requires_env, "").strip():
        return FeedResult(feed.id, skipped=True, error=f"not configured (set {feed.requires_env})")
    try:
        body = fetch_feed(feed, client)
        return FeedResult(feed.id, items=PARSERS[feed.kind](body, feed))
    except Exception as exc:  # one broken feed must never stop the others
        return FeedResult(feed.id, error=_redact(f"{type(exc).__name__}: {exc}"))


def scan_feeds(feeds: tuple[ReleaseFeed, ...] = FEEDS, *, client: Any = None) -> list[FeedResult]:
    """Fetch every feed in parallel (the whole scan fits well inside one 60 s function run)."""
    import httpx

    own_client = client is None
    if own_client:
        client = httpx.Client(timeout=httpx.Timeout(FETCH_TIMEOUT_SECONDS), follow_redirects=False)
    try:
        with ThreadPoolExecutor(max_workers=max(1, len(feeds))) as pool:
            return list(pool.map(lambda f: scan_feed(f, client), feeds))
    finally:
        if own_client:
            client.close()


def utc_now() -> str:
    return _iso(datetime.now(UTC)) or ""


def store_results(db: Any, results: list[FeedResult], *, now: str | None = None) -> dict[str, Any]:
    """Insert unseen items and update each feed's status. Returns per-feed counts and new items.

    Items from a feed's very first successful scan are stored with status ``baseline`` and are not
    returned as new, so adding a feed never triggers an alert for its whole back catalogue.
    """
    stamp = now or utc_now()
    summary: dict[str, Any] = {"scanned_at": stamp, "feeds": {}, "new_items": []}
    with db.transaction() as conn:
        for res in results:
            prev = conn.execute(
                "SELECT last_ok_at, total_items FROM release_feed_status WHERE feed_id = ?", (res.feed_id,)
            ).fetchone()
            first_ok = prev is None or not prev["last_ok_at"]
            new_count = 0
            if not res.error and not res.skipped:
                for item in res.items:
                    cur = conn.execute(
                        "INSERT INTO release_items (id, feed_id, category, title, url, publisher, published_at, "
                        "first_seen_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                        (item.id, item.feed_id, item.category, item.title, item.url, item.publisher,
                         item.published_at, stamp, "baseline" if first_ok else "new"),
                    )
                    if getattr(cur, "rowcount", 0) == 1:
                        new_count += 1
                        if not first_ok:
                            summary["new_items"].append(
                                {"id": item.id, "feed_id": item.feed_id, "category": item.category,
                                 "title": item.title, "url": item.url, "publisher": item.publisher}
                            )
            total = int(prev["total_items"] or 0) if prev is not None else 0
            ok_at = stamp if not res.error and not res.skipped else (prev["last_ok_at"] if prev is not None else None)
            conn.execute(
                "INSERT INTO release_feed_status (feed_id, last_checked_at, last_ok_at, last_error, "
                "last_new_count, total_items) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (feed_id) DO UPDATE SET "
                "last_checked_at = excluded.last_checked_at, last_ok_at = excluded.last_ok_at, "
                "last_error = excluded.last_error, last_new_count = excluded.last_new_count, "
                "total_items = excluded.total_items",
                (res.feed_id, stamp, ok_at, res.error, new_count, total + new_count),
            )
            summary["feeds"][res.feed_id] = {
                "fetched": len(res.items),
                "new": new_count,
                "baseline": bool(first_ok and new_count),
                "skipped": res.skipped,
                "error": res.error,
            }
    return summary


# ----------------------------------------------------------------------------- alerts


def _alert_lines(items: list[dict[str, Any]], limit: int = 10) -> list[str]:
    lines = [f"• [{RELEASE_CATEGORIES.get(i['category'], i['category'])}] {i['title']} — {i['url']}" for i in items[:limit]]
    if len(items) > limit:
        lines.append(f"…and {len(items) - limit} more at https://aiwatchdogs.in/releases")
    return lines


def send_alerts(items: list[dict[str, Any]], *, client: Any = None) -> dict[str, str]:
    """Post a digest of releases just sent to the swarm for audit (Discord and/or Telegram, when configured).

    Only releases that became audit tasks are posted, so routine press notes never reach the channel.
    """
    if not items:
        return {}
    import httpx

    n = len(items)
    header = f"{n} new government release{'s' if n != 1 else ''} sent to the swarm for audit"
    text = header + "\n" + "\n".join(_alert_lines(items))
    out: dict[str, str] = {}
    own = client is None
    if own:
        client = httpx.Client(timeout=httpx.Timeout(10.0), follow_redirects=False)
    try:
        discord = os.environ.get("AIWATCHDOGS_RELEASES_DISCORD_WEBHOOK", "").strip()
        if discord:
            try:
                url = validate_safe_http_url(discord, require_https=True, allow_private=False)
                if (urlsplit(url).hostname or "") not in ("discord.com", "discordapp.com"):
                    raise ValueError("not a Discord webhook URL")
                resp = client.post(url, json={"content": text[:1990], "allowed_mentions": {"parse": []}})
                out["discord"] = "ok" if resp.status_code < 300 else f"HTTP {resp.status_code}"
            except Exception as exc:
                out["discord"] = f"error: {type(exc).__name__}"
        token = os.environ.get("AIWATCHDOGS_RELEASES_TELEGRAM_BOT_TOKEN", "").strip()
        chat_id = os.environ.get("AIWATCHDOGS_RELEASES_TELEGRAM_CHAT_ID", "").strip()
        if token and chat_id:
            try:
                resp = client.post(
                    f"https://api.telegram.org/bot{token}/sendMessage",
                    json={"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True},
                )
                out["telegram"] = "ok" if resp.status_code < 300 else f"HTTP {resp.status_code}"
            except Exception as exc:
                out["telegram"] = f"error: {type(exc).__name__}"
    finally:
        if own:
            client.close()
    return out


# ----------------------------------------------------------------------------- auto-audit (part B)

RELEASES_PROJECT_SLUG = "just-released"
RELEASES_MISSION_ID = f"project-{RELEASES_PROJECT_SLUG}"
DEFAULT_TASK_CATEGORIES = ("audit", "bill", "dataset")
DEFAULT_DAILY_TASK_CAP = 30
PENDING_WINDOW_DAYS = 7

# Where each feed's actual documents live, beyond the pages the feed links to.
_DOCUMENT_HOSTS: dict[str, tuple[str, ...]] = {
    "pib": ("pib.gov.in", "www.pib.gov.in", "static.pib.gov.in"),
    "cag": ("cag.gov.in", "d1jmc0u14z2tmp.cloudfront.net"),
    "rbi-press": ("rbi.org.in", "www.rbi.org.in", "rbidocs.rbi.org.in"),
    "rbi-publications": ("rbi.org.in", "www.rbi.org.in", "rbidocs.rbi.org.in"),
    "sebi": ("sebi.gov.in", "www.sebi.gov.in"),
    "data-gov-in": ("data.gov.in", "www.data.gov.in", "api.data.gov.in"),
}

_MONEY_FIELDS = ["label", "entity_name", "amount_printed", "unit", "amount_inr"]
_MONEY_NUMS = ["amount_printed", "amount_inr"]
_MONEY_RULE = (
    "Keep amount_printed verbatim, copy unit verbatim (crore/lakh/rupees/Rs/₹), compute amount_inr, keep optional "
    "status_text neutral, and put exact official wording only in verbatim_quote."
)

# What the swarm checks in each kind of release. Questions are neutral: what to check, never who to blame.
TASK_TEMPLATES: dict[str, dict[str, Any]] = {
    "audit": {
        "financial_quantity_type": "cag_report_monetary_figures",
        "audit_question": (
            "Which observations in this newly published audit report put a rupee amount on a problem (excess or "
            "avoidable payment, loss, unspent or blocked funds, unrecovered dues), and which public body does each concern?"
        ),
        "document_type": "cag_audit_observation_table",
        "extraction_goal": (
            "Extract every quantified audit observation where a heading, sentence or table cell explicitly links the "
            "amount to the observation. Attribute each figure strictly to the exact department, body or unit printed. "
            + _MONEY_RULE
        ),
        "required_fields": _MONEY_FIELDS,
        "numeric_fields": _MONEY_NUMS,
        "find": "Open the release page, find the full report PDF (English) and fingerprint it",
    },
    "bill": {
        "financial_quantity_type": "public_record_audit",
        "audit_question": (
            "What amounts, funds, levies, penalties or spending commitments does this newly announced Bill or Act set "
            "out (including its financial memorandum), and do they match the figures in the official announcement?"
        ),
        "document_type": "bill_financial_provisions_table",
        "extraction_goal": (
            "Extract every amount the Bill, Act or its financial memorandum states (outlays, funds, fees, penalties, "
            "levies), each attributed to the exact clause or body printed. " + _MONEY_RULE
        ),
        "required_fields": _MONEY_FIELDS,
        "numeric_fields": _MONEY_NUMS,
        "find": (
            "Open the announcement, then find the Bill or Act text (and its financial memorandum) on an official site "
            "and fingerprint it; if only the announcement exists, fingerprint the announcement page"
        ),
    },
    "dataset": {
        "financial_quantity_type": "public_record_audit",
        "audit_question": (
            "Do the tables in this newly released dataset or statistical report add up to their printed totals, and "
            "how do its headline figures compare with the previous release of the same series?"
        ),
        "document_type": "official_statistics_table",
        "extraction_goal": (
            "Extract the main table rows exactly as printed (label, the entity or period each row covers, the value as "
            "printed, its unit) and the printed total where one exists. Attribute every figure to the exact row printed. "
            "Keep optional status_text neutral and put exact official wording only in verbatim_quote."
        ),
        "required_fields": ["label", "entity_name", "value_printed", "unit"],
        "numeric_fields": ["value_printed"],
        "find": "Open the release, find the data file or full report it announces (PDF, CSV or XLSX) and fingerprint it",
    },
}


def auto_task_settings() -> dict[str, Any]:
    """Kill switch, categories and daily cap, from the environment."""
    enabled = os.environ.get("AIWATCHDOGS_RELEASE_AUTO_TASKS", "1").strip().lower() not in ("0", "false", "no", "off")
    raw_cats = os.environ.get("AIWATCHDOGS_RELEASE_TASK_CATEGORIES", "").strip()
    cats = tuple(c for c in (x.strip() for x in raw_cats.split(",")) if c in TASK_TEMPLATES) if raw_cats else DEFAULT_TASK_CATEGORIES
    try:
        cap = max(0, min(int(os.environ.get("AIWATCHDOGS_RELEASE_DAILY_TASK_CAP", DEFAULT_DAILY_TASK_CAP)), 500))
    except ValueError:
        cap = DEFAULT_DAILY_TASK_CAP
    return {"enabled": enabled, "categories": cats, "daily_cap": cap}


def release_task_id(item_id: str) -> str:
    # The "tsk-sw-" prefix marks hub-spawned tasks, which project syncs leave in place.
    return f"tsk-sw-rel-{item_id}"


def build_release_task(item: dict[str, Any]) -> dict[str, Any] | None:
    """The Stage 1 source-discovery task for one release, or None for kinds that aren't audited."""
    tpl = TASK_TEMPLATES.get(str(item.get("category") or ""))
    if tpl is None:
        return None
    feed = FEEDS_BY_ID.get(str(item.get("feed_id") or ""))
    hosts = sorted(set(_DOCUMENT_HOSTS.get(str(item.get("feed_id")), ())) | set(feed.hosts if feed else ()))
    title = str(item.get("title") or "")[:200]
    tid = release_task_id(str(item["id"]))
    payload: dict[str, Any] = {
        "methodology_code": "S1",
        "project_slug": RELEASES_PROJECT_SLUG,
        "dataset_key": tid,
        "financial_quantity_type": tpl["financial_quantity_type"],
        "official_publisher": str(item.get("publisher") or ""),
        "source_landing_page": str(item["url"]),
        "dataset_url": str(item["url"]),
        "source_url": str(item["url"]),
        "is_demo_sample": False,
        "context": {
            "discovery": {
                "audit_question": tpl["audit_question"],
                "seed_urls": [str(item["url"])],
                "allowed_domains": hosts,
                "max_sources": 2,
                "extraction_schema": {
                    "document_type": tpl["document_type"],
                    "extraction_goal": tpl["extraction_goal"],
                    "required_fields": list(tpl["required_fields"]),
                    "numeric_fields": list(tpl["numeric_fields"]),
                    "min_rows": 1,
                    "spawn_cross_check": True,
                },
            },
            "release": {
                "id": str(item["id"]),
                "feed_id": str(item.get("feed_id") or ""),
                "category": str(item.get("category") or ""),
                "title": title,
                "first_seen_at": str(item.get("first_seen_at") or ""),
            },
        },
    }
    label = RELEASE_CATEGORIES.get(str(item.get("category")), "release")
    return {
        "id": tid,
        "title": f"Just released · {title}"[:200],
        "instructions": (
            f"Newly published ({label.lower()}, {item.get('publisher')}): {title}. {tpl['find']} with "
            "`aiwatchdogs fetch-source '<URL>'` (add `--allow-domain <host>` for official hosts outside .gov.in/.nic.in), "
            "then submit via `aiwatchdogs swarm-submit`."
        ),
        "payload": payload,
        "financial_quantity_type": tpl["financial_quantity_type"],
    }


def queue_release_tasks(db: Any, *, now: str | None = None) -> dict[str, Any]:
    """Turn pending releases (status ``new``, seen in the last 7 days) into Stage 1 tasks, newest first.

    Bounded by the daily cap; anything over the cap stays ``new`` and is picked up by a later scan once
    the day's budget allows. Does nothing while the kill switch is off or the project isn't live.
    """
    settings = auto_task_settings()
    out: dict[str, Any] = {"enabled": settings["enabled"], "queued": [], "skipped_reason": None}
    if not settings["enabled"]:
        out["skipped_reason"] = "auto-tasking is switched off (AIWATCHDOGS_RELEASE_AUTO_TASKS)"
        return out
    stamp = now or utc_now()
    day_start = stamp[:10] + "T00:00:00Z"
    window_start = _iso(datetime.fromisoformat(stamp.replace("Z", "+00:00")) - timedelta(days=PENDING_WINDOW_DAYS))
    with db.transaction() as conn:
        mission = conn.execute(
            "SELECT id, slug, status FROM missions WHERE slug = ?", (RELEASES_PROJECT_SLUG,)
        ).fetchone()
        if mission is None or str(mission["status"] or "") in ("archived", "paused"):
            out["skipped_reason"] = f"project '{RELEASES_PROJECT_SLUG}' is not live"
            return out
        used = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM release_items WHERE task_id IS NOT NULL AND queued_at >= ?", (day_start,)
            ).fetchone()["n"]
        )
        budget = settings["daily_cap"] - used
        out["daily_cap"] = settings["daily_cap"]
        out["used_today"] = used
        if budget <= 0:
            out["skipped_reason"] = "daily cap reached"
            return out
        cats = settings["categories"]
        if not cats:
            out["skipped_reason"] = "no categories enabled"
            return out
        ph = ",".join("?" for _ in cats)
        rows = conn.execute(
            "SELECT id, feed_id, category, title, url, publisher, first_seen_at FROM release_items "
            f"WHERE status = 'new' AND task_id IS NULL AND category IN ({ph}) AND first_seen_at >= ? "
            "ORDER BY first_seen_at DESC, id ASC LIMIT ?",
            (*cats, window_start, budget),
        ).fetchall()
        created = 0
        for row in rows:
            task = build_release_task(dict(row))
            if task is None:
                continue
            cur = conn.execute(
                """
                INSERT INTO tasks (
                    id, mission_id, mission_slug, methodology_code, task_type,
                    title, instructions, payload_json, target_finding_id,
                    excluded_handles_json, status, dataset_key, financial_quantity_type,
                    work_type, estimated_tokens, estimate_basis, created_at, updated_at
                ) VALUES (?, ?, ?, 'S1', 'anomaly_scan', ?, ?, ?, NULL, '[]', 'queued', ?, ?, 'find_sources', ?, ?, ?, ?)
                ON CONFLICT(id) DO NOTHING
                """,
                (
                    task["id"], mission["id"], mission["slug"], task["title"], task["instructions"],
                    dumps_json(task["payload"]), task["id"],
                    task["financial_quantity_type"], 200_000,
                    "Stage 1 discovery for a newly published release (about 4 turns x 50k tokens).", stamp, stamp,
                ),
            )
            conn.execute(
                "UPDATE release_items SET status = 'queued', task_id = ?, queued_at = ? WHERE id = ?",
                (task["id"], stamp, row["id"]),
            )
            if getattr(cur, "rowcount", 0) == 1:
                created += 1
                out["queued"].append({
                    "release_id": row["id"], "task_id": task["id"], "category": row["category"],
                    "title": row["title"], "url": row["url"], "publisher": row["publisher"],
                })
        if created:
            conn.execute(
                "UPDATE missions SET total_tasks = total_tasks + ? WHERE id = ?",
                (created, mission["id"]),
            )
    return out


# ----------------------------------------------------------------------------- reads


def list_releases(
    db: Any, *, category: str | None = None, feed_id: str | None = None, limit: int = 50, offset: int = 0
) -> dict[str, Any]:
    eff_limit = max(1, min(int(limit), 200))
    eff_offset = max(0, min(int(offset), 50_000))
    clauses: list[str] = []
    params: list[Any] = []
    if category and category in RELEASE_CATEGORIES:
        clauses.append("category = ?")
        params.append(category)
    if feed_id and feed_id in FEEDS_BY_ID:
        clauses.append("feed_id = ?")
        params.append(feed_id)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.read() as conn:
        total = int(conn.execute(f"SELECT COUNT(*) AS n FROM release_items {where}", tuple(params)).fetchone()["n"])
        rows = conn.execute(
            "SELECT id, feed_id, category, title, url, publisher, published_at, first_seen_at, status, task_id "
            f"FROM release_items {where} ORDER BY first_seen_at DESC, COALESCE(published_at, '') DESC, id ASC "
            "LIMIT ? OFFSET ?",
            (*params, eff_limit, eff_offset),
        ).fetchall()
        counts = conn.execute("SELECT category, COUNT(*) AS n FROM release_items GROUP BY category").fetchall()
    return {
        "items": [dict(r) for r in rows],
        "total": total,
        "limit": eff_limit,
        "offset": eff_offset,
        "categories": [
            {"id": cid, "label": label, "count": next((int(c["n"]) for c in counts if c["category"] == cid), 0)}
            for cid, label in RELEASE_CATEGORIES.items()
        ],
    }


def feed_statuses(db: Any) -> list[dict[str, Any]]:
    with db.read() as conn:
        rows = {str(r["feed_id"]): dict(r) for r in conn.execute("SELECT * FROM release_feed_status").fetchall()}
    out = []
    for f in FEEDS:
        st = rows.get(f.id, {})
        out.append({
            "id": f.id,
            "name": f.name,
            "publisher": f.publisher,
            "category": f.category,
            "source_url": f.url.split("?")[0] if f.requires_env else f.url,
            "enabled": not f.requires_env or bool(os.environ.get(f.requires_env, "").strip()),
            "last_checked_at": st.get("last_checked_at"),
            "last_ok_at": st.get("last_ok_at"),
            "last_error": st.get("last_error"),
            "last_new_count": int(st.get("last_new_count") or 0),
            "total_items": int(st.get("total_items") or 0),
        })
    return out


def atom_entries(db: Any, limit: int = 100) -> list[dict[str, str]]:
    data = list_releases(db, limit=limit)
    return [
        {
            "key": f"release-{r['id']}",
            "title": r["title"],
            "updated": r["first_seen_at"],
            "path": "/releases",
            "href": r["url"],
            "term": r["category"],
            "summary": f"{r['publisher']} · {RELEASE_CATEGORIES.get(r['category'], r['category'])}",
        }
        for r in data["items"]
    ]
