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
import time
import unicodedata
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

from aiwatchdogs.core.safety import scrub_pii, validate_safe_http_url
from aiwatchdogs.hub.database import _ensure_column, dumps_json, loads_json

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
PER_FEED_DEADLINE_SECONDS = 20.0
SCAN_TOTAL_DEADLINE_SECONDS = 45.0
MAX_ITEMS_PER_FEED = 200
MAX_TITLE_CHARS = 300
PG_RELEASE_SCAN_ADVISORY_LOCK_KEY = 84729107
RELEASE_LANGUAGE_RULE_KEY = "release_language_rule"
RELEASE_LANGUAGE_RULE_VERSION = 1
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


# /releases lists English titles only. PIB in particular serves many notes in Hindi (and other Indian
# languages); those are dropped when a feed is read, so they are never stored, listed, alerted on or turned
# into tasks. Rows stored before this rule are marked NON_ENGLISH_STATUS by migration v25.
NON_ENGLISH_STATUS = "non_english"


_BRACKETED_RE = re.compile(r"\([^()]*\)|\[[^\[\]]*\]")


def _script_word_counts(text: str) -> tuple[int, int]:
    """Count (english_words, other_script_words) where all-caps Latin acronyms count as neither."""
    english_words = other_words = 0
    word: list[str] = []

    def _close() -> None:
        nonlocal english_words, other_words
        if not word:
            return
        if ord(word[0]) < 0x0250:
            if any(c.islower() for c in word):
                english_words += 1
        else:
            other_words += 1
        word.clear()

    for ch in text:
        cat = unicodedata.category(ch)[0]
        if cat == "L" or (cat == "M" and word):
            word.append(ch)
        else:
            _close()
    _close()
    return english_words, other_words


def is_english_title(title: str) -> bool:
    """True when a title is written mainly in English.

    Works on words, not letters (Indic vowel signs used to outweigh English): every run of letters and
    combining marks is one word, attributed to the script of its first letter.

    - Text in (...) or [...] is ignored when there is English prose outside the brackets, so English
      titles quoting a scheme name stay ("Launch of the PM-KISAN (पीएम-किसान) portal for farmers"),
      while acronym + bracketed Hindi ("PM-KISAN (पीएम किसान की किस्त जारी)") is dropped.
    - A Latin word counts as English only if it has a lowercase letter, so acronyms such as PM-KISAN,
      GDP or CAG -- which Hindi headlines carry too -- are not evidence either way.

    A title with no non-Latin words anywhere is English. When non-Latin words appear outside brackets,
    strictly more English words than other-script words are required, so "PM-KISAN: किस्त जारी" and
    "Press Release: किस्त जारी" are dropped.
    """
    raw = title or ""
    _, oth_all = _script_word_counts(raw)
    if oth_all == 0:
        return True
    eng_out, oth_out = _script_word_counts(_BRACKETED_RE.sub(" ", raw))
    if oth_out == 0:
        return eng_out >= 1
    return eng_out > oth_out


def hide_non_english_releases(conn: Any) -> dict[str, int]:
    """Mark stored non-English releases hidden and withdraw their audit tasks nobody has claimed yet.

    Tasks already claimed or finished are left alone (work in flight is never thrown away).
    """
    rows = conn.execute(
        "SELECT id, title, task_id FROM release_items WHERE status != ?", (NON_ENGLISH_STATUS,)
    ).fetchall()
    hidden = withdrawn = 0
    for row in rows:
        if is_english_title(str(row["title"] or "")):
            continue
        conn.execute("UPDATE release_items SET status = ? WHERE id = ?", (NON_ENGLISH_STATUS, row["id"]))
        hidden += 1
        task_id = row["task_id"]
        if task_id:
            cur = conn.execute(
                "DELETE FROM tasks WHERE id = ? AND status = 'queued' AND claimed_by_handle IS NULL", (task_id,)
            )
            deleted = max(0, int(getattr(cur, "rowcount", 0) or 0))
            if deleted:
                conn.execute(
                    "UPDATE release_items SET task_id = NULL, queued_at = NULL WHERE id = ?",
                    (row["id"],),
                )
                withdrawn += deleted
    if withdrawn:
        mission = conn.execute("SELECT id FROM missions WHERE slug = ?", (RELEASES_PROJECT_SLUG,)).fetchone()
        if mission is not None:
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM tasks WHERE mission_id = ? AND task_type != 'peer_verify' "
                "AND status != 'retired'",
                (mission["id"],),
            ).fetchone()
            conn.execute("UPDATE missions SET total_tasks = ? WHERE id = ?", (int(cnt["c"]), mission["id"]))
    return {"hidden": hidden, "tasks_withdrawn": withdrawn}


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


def fetch_feed(feed: ReleaseFeed, client: Any, *, deadline: float | None = None) -> bytes:
    """GET a feed over HTTPS, following at most 3 redirects that stay on the feed's own hosts."""
    eff_deadline = deadline if deadline is not None else (time.monotonic() + PER_FEED_DEADLINE_SECONDS)
    url = _feed_url(feed)
    for _ in range(MAX_REDIRECTS + 1):
        if time.monotonic() > eff_deadline:
            raise TimeoutError("feed fetch exceeded wall-clock deadline")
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
                if time.monotonic() > eff_deadline:
                    raise TimeoutError("feed body stream exceeded wall-clock deadline")
                total += len(chunk)
                if total > MAX_FEED_BYTES:
                    raise ValueError("feed larger than 3 MB")
                chunks.append(chunk)
            return b"".join(chunks)
    raise ValueError("too many redirects")


def _redact(message: str) -> str:
    """Keep API keys out of stored error messages."""
    return re.sub(r"api-key=[^&\s]+", "api-key=***", message)[:300]


def _sanitize_public_feed_error(raw_error: str | None) -> str | None:
    """Strip internal env-var names, host details, and raw exception strings for public endpoints."""
    if not raw_error:
        return None
    text = str(raw_error).strip()
    if not text:
        return None
    lowered = text.lower()
    if "not configured" in lowered:
        return "Feed not configured"
    http_match = re.search(r"\bHTTP\s+(\d{3})\b", text)
    if http_match:
        return f"Upstream HTTP {http_match.group(1)}"
    if "timeout" in lowered or "timed out" in lowered or "deadline" in lowered:
        return "Feed request timed out"
    return "Feed temporarily unavailable"


def scan_feed(feed: ReleaseFeed, client: Any, *, deadline: float | None = None) -> FeedResult:
    if feed.requires_env and not os.environ.get(feed.requires_env, "").strip():
        return FeedResult(feed.id, skipped=True, error=f"not configured (set {feed.requires_env})")
    try:
        body = fetch_feed(feed, client, deadline=deadline)
        items = [i for i in PARSERS[feed.kind](body, feed) if is_english_title(i.title)]
        return FeedResult(feed.id, items=items)
    except Exception as exc:  # one broken feed must never stop the others
        return FeedResult(feed.id, error=_redact(f"{type(exc).__name__}: {exc}"))


def scan_feeds(
    feeds: tuple[ReleaseFeed, ...] = FEEDS,
    *,
    client: Any = None,
    per_feed_deadline_s: float = PER_FEED_DEADLINE_SECONDS,
    total_deadline_s: float = SCAN_TOTAL_DEADLINE_SECONDS,
) -> list[FeedResult]:
    """Fetch every feed in parallel within a strict per-feed and total wall-clock budget.

    When no custom ``client`` is supplied, each worker owns and closes its own ``httpx.Client``
    so a timed-out worker thread is never left streaming on a client closed by the main thread.
    """
    import httpx

    now_mono = time.monotonic()
    total_deadline = now_mono + max(0.05, float(total_deadline_s))
    feed_deadline = min(now_mono + max(0.05, float(per_feed_deadline_s)), total_deadline)
    pool = ThreadPoolExecutor(max_workers=max(1, len(feeds)))
    any_timed_out = False

    def _run_one(feed: ReleaseFeed) -> FeedResult:
        if client is not None:
            return scan_feed(feed, client, deadline=feed_deadline)
        with httpx.Client(
            timeout=httpx.Timeout(FETCH_TIMEOUT_SECONDS), follow_redirects=False
        ) as worker_client:
            return scan_feed(feed, worker_client, deadline=feed_deadline)

    try:
        futures = [(f, pool.submit(_run_one, f)) for f in feeds]
        results: list[FeedResult] = []
        for feed, fut in futures:
            remaining = max(0.0, total_deadline - time.monotonic())
            try:
                results.append(fut.result(timeout=remaining))
            except FutureTimeoutError:
                any_timed_out = True
                fut.cancel()
                results.append(FeedResult(feed.id, error="TimeoutError: feed scan exceeded wall-clock deadline"))
        return results
    finally:
        pool.shutdown(wait=not any_timed_out, cancel_futures=True)


def utc_now() -> str:
    return _iso(datetime.now(UTC)) or ""


def store_results(
    db: Any,
    results: list[FeedResult],
    *,
    now: str | None = None,
    force_reconcile: bool = False,
) -> dict[str, Any]:
    """Insert unseen items and update each feed's status. Returns per-feed counts and new items.

    Items from a feed's very first successful scan are stored with status ``baseline`` and are not
    returned as new, so adding a feed never triggers an alert for its whole back catalogue.
    """
    stamp = now or utc_now()
    summary: dict[str, Any] = {"scanned_at": stamp, "feeds": {}, "new_items": []}
    with db.transaction() as conn:
        if getattr(db, "is_postgres", False):
            conn.execute(f"SELECT pg_advisory_xact_lock({PG_RELEASE_SCAN_ADVISORY_LOCK_KEY})")
        for res in results:
            prev = conn.execute(
                "SELECT last_ok_at, total_items FROM release_feed_status WHERE feed_id = ?", (res.feed_id,)
            ).fetchone()
            prev_total = int(prev["total_items"] or 0) if prev is not None else 0
            # A feed is bootstrapped ONLY once at least one recognizable item has been recorded.
            # An empty HTTP 200 maintenance page or Hindi-only first scan MUST NOT establish the
            # baseline and cause a later normal scan to flood the back catalogue as 'new'.
            bootstrapped = prev is not None and bool(prev["last_ok_at"]) and prev_total > 0
            first_ok = not bootstrapped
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
            new_total = prev_total + new_count
            if not res.error and not res.skipped:
                if bootstrapped or len(res.items) > 0 or new_total > 0:
                    ok_at = stamp
                else:
                    ok_at = prev["last_ok_at"] if prev is not None else None
            else:
                ok_at = prev["last_ok_at"] if prev is not None else None
            conn.execute(
                "INSERT INTO release_feed_status (feed_id, last_checked_at, last_ok_at, last_error, "
                "last_new_count, total_items) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (feed_id) DO UPDATE SET "
                "last_checked_at = excluded.last_checked_at, last_ok_at = excluded.last_ok_at, "
                "last_error = excluded.last_error, last_new_count = excluded.last_new_count, "
                "total_items = excluded.total_items",
                (res.feed_id, stamp, ok_at, res.error, new_count, new_total),
            )
            summary["feeds"][res.feed_id] = {
                "fetched": len(res.items),
                "new": new_count,
                "baseline": bool(first_ok and new_count),
                "skipped": res.skipped,
                "error": res.error,
            }
        # Gate the full-table language reconciliation behind a versioned marker in seed_state so
        # routine 15-minute scans do not scan every historical release_items row repeatedly.
        lang_row = conn.execute(
            "SELECT version FROM seed_state WHERE key = ?",
            (RELEASE_LANGUAGE_RULE_KEY,),
        ).fetchone()
        applied_lang_ver = int(lang_row["version"]) if lang_row is not None else 0
        if force_reconcile or applied_lang_ver != RELEASE_LANGUAGE_RULE_VERSION:
            summary["language"] = reconcile_release_languages(conn)
            conn.execute(
                """
                INSERT INTO seed_state (key, version, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET version = excluded.version, updated_at = excluded.updated_at
                """,
                (RELEASE_LANGUAGE_RULE_KEY, RELEASE_LANGUAGE_RULE_VERSION, stamp),
            )
        else:
            summary["language"] = {"hidden": 0, "tasks_withdrawn": 0, "restored": 0, "skipped": True}
    return summary


def restore_english_releases(conn: Any) -> int:
    """Un-hide stored releases that the current English rule accepts (they were hidden by an older rule).

    A restored row comes back as ``baseline`` (with stale ``task_id`` / ``queued_at`` cleared so /releases
    does not render a false 'Being audited' badge) -- listed on /releases, never alerted on or turned into
    a task after the fact -- or as ``queued`` when its audit task still exists.
    """
    rows = conn.execute(
        "SELECT ri.id, ri.title, ri.task_id, t.id AS live_task FROM release_items ri "
        "LEFT JOIN tasks t ON t.id = ri.task_id WHERE ri.status = ?",
        (NON_ENGLISH_STATUS,),
    ).fetchall()
    restored = 0
    for row in rows:
        if not is_english_title(str(row["title"] or "")):
            continue
        if row["live_task"]:
            conn.execute("UPDATE release_items SET status = 'queued' WHERE id = ?", (row["id"],))
        else:
            conn.execute(
                "UPDATE release_items SET status = 'baseline', task_id = NULL, queued_at = NULL WHERE id = ?",
                (row["id"],),
            )
        restored += 1
    return restored


def reconcile_release_languages(conn: Any) -> dict[str, int]:
    """Re-apply the current English-only rule to every stored release, in both directions."""
    out = hide_non_english_releases(conn)
    out["restored"] = restore_english_releases(conn)
    return out


# ----------------------------------------------------------------------------- alerts


MAX_ALERT_RETRY_ATTEMPTS = 5
_ALERT_DEST_COLUMN: dict[str, str] = {
    "discord": "discord_notified_at",
    "telegram": "telegram_notified_at",
}


def _ensure_alert_delivery_columns(conn: Any, *, is_postgres: bool) -> None:
    """Idempotently ensure per-destination alert delivery columns exist on release_items."""
    cache: dict[str, set[str]] = {}
    _ensure_column(conn, "release_items", "discord_notified_at", "TEXT", is_postgres=is_postgres, column_cache=cache)
    _ensure_column(conn, "release_items", "telegram_notified_at", "TEXT", is_postgres=is_postgres, column_cache=cache)
    _ensure_column(
        conn,
        "release_items",
        "alert_delivery_json",
        "TEXT NOT NULL DEFAULT '{}'",
        is_postgres=is_postgres,
        column_cache=cache,
    )


def _alert_lines(items: list[dict[str, Any]], limit: int = 10) -> list[str]:
    lines = [f"• [{RELEASE_CATEGORIES.get(i['category'], i['category'])}] {i['title']} — {i['url']}" for i in items[:limit]]
    if len(items) > limit:
        lines.append(f"…and {len(items) - limit} more at https://aiwatchdogs.in/releases")
    return lines


def _format_alert_text(items: list[dict[str, Any]]) -> str:
    n = len(items)
    header = f"{n} new government release{'s' if n != 1 else ''} sent to the swarm for audit"
    return header + "\n" + "\n".join(_alert_lines(items))


def _item_release_id(item: dict[str, Any]) -> str | None:
    rid = item.get("release_id") or item.get("id")
    cleaned = str(rid or "").strip()
    return cleaned or None


def _load_pending_alert_items_for_dest(
    conn: Any,
    destination: str,
    *,
    window_start: str,
    max_attempts: int = MAX_ALERT_RETRY_ATTEMPTS,
) -> list[dict[str, Any]]:
    col = _ALERT_DEST_COLUMN[destination]
    rows = conn.execute(
        f"SELECT id, task_id, category, title, url, publisher, alert_delivery_json "
        f"FROM release_items "
        f"WHERE status = 'queued' AND task_id IS NOT NULL AND queued_at >= ? AND {col} IS NULL "
        f"ORDER BY queued_at ASC, id ASC LIMIT 50",
        (window_start,),
    ).fetchall()
    pending: list[dict[str, Any]] = []
    for r in rows:
        state = loads_json(r["alert_delivery_json"], {})
        dest_state = state.get(destination) if isinstance(state, dict) else None
        attempts = int(dest_state.get("attempts", 0)) if isinstance(dest_state, dict) else 0
        if attempts >= max_attempts:
            continue
        pending.append(
            {
                "release_id": r["id"],
                "task_id": r["task_id"],
                "category": r["category"],
                "title": r["title"],
                "url": r["url"],
                "publisher": r["publisher"],
            }
        )
    return pending


def _record_alert_delivery(
    conn: Any,
    items: list[dict[str, Any]],
    destination: str,
    *,
    result: str,
    stamp: str,
) -> None:
    col = _ALERT_DEST_COLUMN[destination]
    rids = [rid for rid in (_item_release_id(i) for i in items) if rid]
    if not rids:
        return
    succeeded = result == "ok"
    for rid in rids:
        row = conn.execute(
            "SELECT alert_delivery_json FROM release_items WHERE id = ?",
            (rid,),
        ).fetchone()
        if row is None:
            continue
        state = loads_json(row["alert_delivery_json"], {})
        if not isinstance(state, dict):
            state = {}
        prev = state.get(destination) if isinstance(state.get(destination), dict) else {}
        attempts = int(prev.get("attempts", 0)) + 1
        state[destination] = {
            "status": "ok" if succeeded else "failed",
            "attempts": attempts,
            "last_attempt_at": stamp,
            "notified_at": stamp if succeeded else prev.get("notified_at"),
            "last_error": None if succeeded else result,
        }
        if succeeded:
            conn.execute(
                f"UPDATE release_items SET {col} = ?, alert_delivery_json = ? WHERE id = ?",
                (stamp, dumps_json(state), rid),
            )
        else:
            conn.execute(
                "UPDATE release_items SET alert_delivery_json = ? WHERE id = ?",
                (dumps_json(state), rid),
            )


def _merge_dest_items(
    passed: list[dict[str, Any]],
    pending: list[dict[str, Any]],
    already_delivered_ids: set[str],
) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in (*pending, *passed):
        rid = _item_release_id(item)
        if rid:
            if rid in already_delivered_ids or rid in seen:
                continue
            seen.add(rid)
        merged.append(item)
    return merged


def send_alerts(
    items: list[dict[str, Any]],
    *,
    client: Any = None,
    db: Any = None,
    now: str | None = None,
    max_attempts: int = MAX_ALERT_RETRY_ATTEMPTS,
) -> dict[str, str]:
    """Post a digest of releases just sent to the swarm for audit (Discord and/or Telegram, when configured).

    Only releases that became audit tasks are posted, so routine press notes never reach the channel.
    When ``db`` is provided, per-destination delivery state is persisted on ``release_items`` and
    previously failed/pending deliveries within the active window are retried per destination without
    re-posting to destinations that already succeeded.
    """
    if not items and db is None:
        return {}

    discord = os.environ.get("AIWATCHDOGS_RELEASES_DISCORD_WEBHOOK", "").strip()
    token = os.environ.get("AIWATCHDOGS_RELEASES_TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("AIWATCHDOGS_RELEASES_TELEGRAM_CHAT_ID", "").strip()
    has_discord = bool(discord)
    has_telegram = bool(token and chat_id)
    if not has_discord and not has_telegram:
        return {}

    stamp = now or utc_now()
    window_start = _iso(datetime.fromisoformat(stamp.replace("Z", "+00:00")) - timedelta(days=PENDING_WINDOW_DAYS)) or ""

    dest_items: dict[str, list[dict[str, Any]]] = {
        "discord": list(items) if has_discord else [],
        "telegram": list(items) if has_telegram else [],
    }
    if db is not None:
        is_pg = bool(getattr(db, "is_postgres", False))
        with db.transaction() as conn:
            _ensure_alert_delivery_columns(conn, is_postgres=is_pg)
            passed_rids = [rid for rid in (_item_release_id(i) for i in items) if rid]
            for dest, enabled in (("discord", has_discord), ("telegram", has_telegram)):
                if not enabled:
                    continue
                col = _ALERT_DEST_COLUMN[dest]
                already_done: set[str] = set()
                if passed_rids:
                    ph = ",".join("?" for _ in passed_rids)
                    for r in conn.execute(
                        f"SELECT id FROM release_items WHERE id IN ({ph}) AND {col} IS NOT NULL",
                        tuple(passed_rids),
                    ).fetchall():
                        already_done.add(str(r["id"]))
                pending = _load_pending_alert_items_for_dest(
                    conn, dest, window_start=window_start, max_attempts=max_attempts
                )
                dest_items[dest] = _merge_dest_items(items, pending, already_done)

    if not dest_items["discord"] and not dest_items["telegram"]:
        return {}

    import httpx

    out: dict[str, str] = {}
    own = client is None
    if own:
        client = httpx.Client(timeout=httpx.Timeout(10.0), follow_redirects=False)
    try:
        if has_discord and dest_items["discord"]:
            text = _format_alert_text(dest_items["discord"])
            try:
                url = validate_safe_http_url(discord, require_https=True, allow_private=False)
                if (urlsplit(url).hostname or "") not in ("discord.com", "discordapp.com"):
                    raise ValueError("not a Discord webhook URL")
                resp = client.post(url, json={"content": text[:1990], "allowed_mentions": {"parse": []}})
                out["discord"] = "ok" if resp.status_code < 300 else f"HTTP {resp.status_code}"
            except Exception as exc:
                out["discord"] = f"error: {type(exc).__name__}"
        if has_telegram and dest_items["telegram"]:
            text = _format_alert_text(dest_items["telegram"])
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

    if db is not None and out:
        with db.transaction() as conn:
            for dest, res_str in out.items():
                if dest in _ALERT_DEST_COLUMN and dest_items.get(dest):
                    _record_alert_delivery(conn, dest_items[dest], dest, result=res_str, stamp=stamp)
    return out


def retry_pending_alerts(
    db: Any,
    *,
    client: Any = None,
    now: str | None = None,
    max_attempts: int = MAX_ALERT_RETRY_ATTEMPTS,
) -> dict[str, str]:
    """Retry any pending/failed per-destination release alerts stored on ``release_items``."""
    return send_alerts([], client=client, db=db, now=now, max_attempts=max_attempts)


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
        is_pg = bool(getattr(db, "is_postgres", False))
        if is_pg:
            conn.execute(f"SELECT pg_advisory_xact_lock({PG_RELEASE_SCAN_ADVISORY_LOCK_KEY})")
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
        lock_suffix = " FOR UPDATE SKIP LOCKED" if is_pg else ""
        # Skip release items whose target task ID already exists in ``tasks`` so pre-existing
        # orphaned task IDs cannot consume daily LIMIT budget slots for 7 days.
        rows = conn.execute(
            "SELECT ri.id, ri.feed_id, ri.category, ri.title, ri.url, ri.publisher, ri.first_seen_at "
            "FROM release_items ri "
            f"WHERE ri.status = 'new' AND ri.task_id IS NULL AND ri.category IN ({ph}) AND ri.first_seen_at >= ? "
            "AND NOT EXISTS (SELECT 1 FROM tasks t WHERE t.id = ('tsk-sw-rel-' || ri.id)) "
            f"ORDER BY ri.first_seen_at DESC, ri.id ASC LIMIT ?{lock_suffix}",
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
            if getattr(cur, "rowcount", 0) == 1:
                conn.execute(
                    "UPDATE release_items SET status = 'queued', task_id = ?, queued_at = ? WHERE id = ?",
                    (task["id"], stamp, row["id"]),
                )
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
    clauses: list[str] = ["ri.status != ?"]
    params: list[Any] = [NON_ENGLISH_STATUS]
    if category and category in RELEASE_CATEGORIES:
        clauses.append("ri.category = ?")
        params.append(category)
    if feed_id and feed_id in FEEDS_BY_ID:
        clauses.append("ri.feed_id = ?")
        params.append(feed_id)
    where = f"WHERE {' AND '.join(clauses)}"
    with db.read() as conn:
        total = int(conn.execute(f"SELECT COUNT(*) AS n FROM release_items ri {where}", tuple(params)).fetchone()["n"])
        rows = conn.execute(
            "SELECT ri.id, ri.feed_id, ri.category, ri.title, ri.url, ri.publisher, ri.published_at, "
            "ri.first_seen_at, ri.status, ri.task_id, t.status AS task_status "
            f"FROM release_items ri LEFT JOIN tasks t ON t.id = ri.task_id {where} "
            "ORDER BY ri.first_seen_at DESC, COALESCE(ri.published_at, '') DESC, ri.id ASC "
            "LIMIT ? OFFSET ?",
            (*params, eff_limit, eff_offset),
        ).fetchall()
        counts = conn.execute(
            "SELECT category, COUNT(*) AS n FROM release_items WHERE status != ? GROUP BY category",
            (NON_ENGLISH_STATUS,),
        ).fetchall()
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


def feed_statuses(db: Any, *, sanitize_errors: bool = False) -> list[dict[str, Any]]:
    with db.read() as conn:
        rows = {str(r["feed_id"]): dict(r) for r in conn.execute("SELECT * FROM release_feed_status").fetchall()}
    out = []
    for f in FEEDS:
        st = rows.get(f.id, {})
        raw_err = st.get("last_error")
        out.append({
            "id": f.id,
            "name": f.name,
            "publisher": f.publisher,
            "category": f.category,
            "source_url": f.url.split("?")[0] if f.requires_env else f.url,
            "enabled": not f.requires_env or bool(os.environ.get(f.requires_env, "").strip()),
            "last_checked_at": st.get("last_checked_at"),
            "last_ok_at": st.get("last_ok_at"),
            "last_error": _sanitize_public_feed_error(raw_err) if sanitize_errors else raw_err,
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
