import { ArrowUpRight, CalendarDays, ChevronLeft, ChevronRight, Search, SlidersHorizontal, X } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../api/client';
import { FindingsCalendar, formatDay, isValidCalendarDate } from '../components/FindingsCalendar';
import { isRecordsView } from '../lib/reports';
import { FINDING_FILTER_OPTIONS, FINDING_TAGS, getFindingDisplayTag } from '../lib/tags';
import { Link, useRouter } from '../router';
import type { FindingItem, MissionItem } from '../types';
import {
  SLUG_PROJECT_CODES,
  formatRelativeTime,
  isClearedStatus,
  isOfficialGovUrl,
  isProposalMission,
  projectCodeFor,
  safeExternalUrl,
  truncateChars,
} from '../utils';

interface FindingsPageProps {
  initialMissions?: MissionItem[];
  onSelectFinding: (id: string | number) => void;
  refreshTick: number;
}

const PAGE_SIZE = 30;
/** How many of the latest verified findings lead the default view. */
const FEATURED_COUNT = 3;

type SortKey = 'latest' | 'oldest' | 'most_read' | 'largest';

const SORT_OPTIONS: Array<{ value: SortKey; label: string }> = [
  { value: 'latest', label: 'Latest' },
  { value: 'oldest', label: 'Oldest' },
  { value: 'most_read', label: 'Most read' },
  { value: 'largest', label: 'Largest amount' },
];

const MAX_SEARCH_LENGTH = 120;
export const MIN_FINDINGS_SEARCH_CHARS = 2;

/**
 * Normalize a findings search query against the Hub's 2-character minimum
 * (`GET /api/findings?search=` rejects 1-char queries with HTTP 422).
 * Returns `null` when the user has typed only 1 character so callers hold off firing a request.
 */
export function normalizeFindingsSearchQuery(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return '';
  if (Array.from(trimmed).length < MIN_FINDINGS_SEARCH_CHARS) return null;
  return trimmed;
}

// Short human-readable fallback titles keyed by slug; project codes derive from the
// canonical `SLUG_PROJECT_CODES` map in `../utils` so new projects are registered once.
const TOPIC_LABELS: Record<string, string> = {
  'police-finances': 'Police Finances',
  'gov-in-public-information': 'Gov.in Public Information',
  'union-budget-unspent-funds': 'Unspent Union Budget',
  'one-road-two-bills': 'One Road, Two Bills',
  'one-teacher-five-grades': 'One Teacher, Five Grades',
  'parliaments-to-do-list': "Parliament's To-Do List",
  'only-one-bid': 'Only One Bid',
  'only-one-bid-round-2': 'Only One Bid, Round 2',
  'only-one-bid-round-3': 'Only One Bid, Round 3',
  'greater-hyderabad-municipal-ulb-coverage': 'Greater Hyderabad Municipal Coverage',
  'constituency-size-before-delimitation': 'Constituency Size Before Delimitation',
  'jharkhand-nh-toll-and-cag-highways': 'Jharkhand NH & Toll CAG Audits',
  'east-singhbhum-rcd-highway-tenders': 'East Singhbhum RCD Highway Tenders',
  'east-singhbhum-highway-blackspots-safety': 'East Singhbhum Highway Blackspots',
  'east-singhbhum-highway-land-acquisition': 'East Singhbhum Highway Land Acquisition',
  'east-singhbhum-nh33-elevated-corridor': 'East Singhbhum NH-33 Elevated Corridor',
  'sovereign-lies': 'Sovereign Lies',
  'auditing-government-exams': 'Auditing Government Exams',
  'innocent-but-locked-up': 'Innocent But Locked Up',
  'flagged-and-forgotten': 'Flagged & Forgotten',
  'no-doctor-on-duty': 'No Doctor on Duty',
  'empty-benches': 'Empty Benches',
  'right-to-wait': 'Right to Wait',
  'written-off-never-recovered': 'Written Off, Never Recovered',
  'cess-without-benefit': 'Cess Without Benefit',
  'off-the-tracks': 'Off the Tracks',
  'fined-on-paper': 'Fined on Paper',
  'deadly-highways': 'Deadly Highways',
  'smart-on-paper': 'Smart on Paper',
  'empty-lecture-halls': 'Empty Lecture Halls',
  'subsidies-ranked': 'Subsidies, Ranked',
  'sewer-deaths-vs-manual-scavenging-count': 'Sewer Deaths vs. Manual Scavenging',
  'road-black-spots-rectification-audit': 'Road Black Spots Rectification',
  'karnataka-public-health-procurement-cag': 'Karnataka Public Health Procurement',
  'east-singhbhum-public-spending': 'East Singhbhum Public Spending',
  'chennai-metro-phase-2-porur-connectivity': 'Chennai Metro Phase II (Porur)',
  'just-released': 'Just Released',
  'ap-liquor-procurement': 'AP Liquor Procurement',
};

const TOPICS: Array<{ slug: string; code: string; label: string }> = Object.entries(
  SLUG_PROJECT_CODES,
).map(([slug, code]) => ({
  slug,
  code,
  label:
    TOPIC_LABELS[slug] ??
    slug
      .split('-')
      .map((w) => (w ? w[0].toUpperCase() + w.slice(1) : ''))
      .join(' '),
}));

function clip(text: string | null | undefined, max: number): string {
  const clean = (text || '').replace(/\s+/g, ' ').trim();
  const chars = Array.from(clean);
  if (chars.length <= max) return clean;
  const cut = chars.slice(0, Math.max(1, max - 1)).join('');
  const space = cut.lastIndexOf(' ');
  return space > cut.length * 0.6
    ? `${cut.slice(0, space).trimEnd()}…`
    : truncateChars(clean, max);
}

/** Pulse names its source in a few words; use a body's own abbreviation when it gives one. */
function shortEntity(name?: string | null): string {
  const clean = (name || '').replace(/\|\|/g, ', ').replace(/\s+/g, ' ').trim();
  if (!clean || /^(public authority|official authority)$/i.test(clean)) return '';
  const abbr = clean.match(/\(([A-Z][A-Za-z&.]{1,11}(?:\s[A-Z][A-Za-z&.]{1,11})?)\)$/);
  if (abbr && clean.length > 28) return abbr[1];
  return clip(clean, 90);
}

function projectNameForSlug(slug?: string | null, lookup?: Map<string, string>): string {
  const key = (slug || '').trim();
  if (!key) return '';
  const found = lookup?.get(key) || TOPIC_LABELS[key];
  if (found) return found;
  return key
    .split('-')
    .map((w) => (w ? w[0].toUpperCase() + w.slice(1) : ''))
    .join(' ');
}

interface ProjectTrend {
  slug: string;
  code: string;
  label: string;
  /** Short readable project name without project code prefix. */
  name: string;
  /** Verified findings, or null when the projects API could not be reached. */
  count: number | null;
}

/** Live projects with published findings, named the way the Projects page names them. */
/** Project number for ordering: P7 -> 7; codes without a number sort last. */
function codeNumber(code: string): number {
  const m = code.match(/(\d+)/);
  return m ? Number(m[1]) : 9999;
}

/** Every live project, numbered the way the Projects page numbers it, in project order. */
function projectTrends(missions: MissionItem[]): ProjectTrend[] {
  const out: ProjectTrend[] = [];
  for (const m of missions) {
    const slug = (m.slug || '').trim();
    if (!slug || m.status === 'archived' || isProposalMission(m)) continue;
    const name = Object.hasOwn(TOPIC_LABELS, slug) ? TOPIC_LABELS[slug] : (m.title || slug).split(':')[0].trim();
    const code = projectCodeFor(m);
    out.push({ slug, code, name, label: code ? `${code} · ${name}` : name, count: Number(m.verified_findings_count || 0) });
  }
  return out.sort((a, b) => codeNumber(a.code) - codeNumber(b.code) || a.label.localeCompare(b.label));
}

const ACTIVE_REVIEW_STATUSES = new Set([
  'peer_review',
  'raw_lead',
  'needs_adjudication',
  'disputed',
  'under_review',
]);

const VALID_SORT_KEYS = new Set<SortKey>(['latest', 'oldest', 'most_read', 'largest']);

function parseValidDateParam(qs: string): string {
  const d = new URLSearchParams(qs).get('date') || '';
  return isValidCalendarDate(d) ? d : '';
}

const VALID_STATUS_KEYS = new Set(FINDING_FILTER_OPTIONS.map((o) => o.value));

function parseStatusParam(qs: string): string {
  const raw = (new URLSearchParams(qs).get('status') || '').trim().toLowerCase();
  const normalized = raw === 'peer_review' ? 'in_review' : raw;
  return VALID_STATUS_KEYS.has(normalized) ? normalized : '';
}

function parseMissionParam(qs: string): string {
  return (new URLSearchParams(qs).get('mission') || '').trim();
}

function parseSortParam(qs: string): SortKey {
  const raw = (new URLSearchParams(qs).get('sort') || '').trim().toLowerCase() as SortKey;
  return VALID_SORT_KEYS.has(raw) ? raw : 'latest';
}

function parseSearchParam(qs: string): string {
  const sp = new URLSearchParams(qs);
  return (sp.get('search') ?? sp.get('q') ?? '').slice(0, MAX_SEARCH_LENGTH);
}

function parsePageParam(qs: string): number {
  const raw = Number(new URLSearchParams(qs).get('page'));
  return Number.isInteger(raw) && raw >= 1 ? raw - 1 : 0;
}

/** "State:Assam" and "A||B" are storage formats; show "Assam" and "A, B". */
export function plainPlace(text: string): string {
  return (text || '').replace(/\s*\|\|\s*/g, ', ').replace(/^(State|UT)\s*:\s*/i, '').trim();
}

type RecordRow =
  | { kind: 'one'; finding: FindingItem }
  | { kind: 'cleared'; findings: FindingItem[] };

/** Runs of 3+ cleared checks from the same source read as one row, so findings stand out. */
export function groupClearedRuns(findings: FindingItem[], minRun = 3): RecordRow[] {
  const rows: RecordRow[] = [];
  let run: FindingItem[] = [];
  const flush = () => {
    if (run.length >= minRun) rows.push({ kind: 'cleared', findings: run });
    else run.forEach((f) => rows.push({ kind: 'one', finding: f }));
    run = [];
  };
  for (const f of findings) {
    const cleared = isClearedStatus(f.status);
    if (cleared && (run.length === 0 || (run[0].entity_name || '') === (f.entity_name || ''))) {
      run.push(f);
      continue;
    }
    flush();
    if (cleared) run.push(f);
    else rows.push({ kind: 'one', finding: f });
  }
  flush();
  return rows;
}

function ClearedRun({
  findings,
  onSelect,
}: {
  findings: FindingItem[];
  onSelect: (id: string | number) => void;
}) {
  const entity = shortEntity(findings[0].entity_name || '');
  return (
    <li className="pulse-item pulse-cleared-run">
      <div className="pulse-top">
        <span className={`pulse-status ${FINDING_TAGS.cleared.badgeClass}`} title={FINDING_TAGS.cleared.description}>
          {FINDING_TAGS.cleared.label}
        </span>
        <span className="pulse-when">{formatRelativeTime(findings[0].verified_at || findings[0].created_at)}</span>
      </div>
      <div className="pulse-copy">
        <p className="pulse-headline">
          {findings.length.toLocaleString('en-IN')} records checked, nothing flagged
        </p>
        <details className="pulse-cleared-details">
          <summary>Show the {findings.length.toLocaleString('en-IN')} records</summary>
          <ul>
            {findings.map((f) => (
              <li key={f.id}>
                <a
                  href={`/findings/${encodeURIComponent(String(f.id))}`}
                  onClick={(e) => {
                    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
                    e.preventDefault();
                    onSelect(f.id);
                  }}
                >
                  {f.headline || clip(f.title, 140)}
                </a>
              </li>
            ))}
          </ul>
        </details>
      </div>
      <div className="pulse-footer">
        <div className="pulse-meta">{entity && <span className="pulse-entity">{entity}</span>}</div>
      </div>
    </li>
  );
}

function PulseItem({
  finding,
  projectName,
  onSelect,
}: {
  finding: FindingItem;
  projectName?: string;
  onSelect: (id: string | number) => void;
}) {
  const withheld = Boolean(finding.quarantined || finding.status === 'quarantined');
  // Older API responses carry no headline or brief, so fall back to the stored text.
  const headline = finding.headline || clip(finding.title, 140);
  const brief = finding.brief || (withheld ? '' : clip(finding.summary, 220));
  const status = getFindingDisplayTag(finding);
  const entity = withheld ? '' : shortEntity(finding.entity_name || '');
  const source = withheld ? undefined : safeExternalUrl(finding.source_url || '');
  const sourceIsOfficial = Boolean(
    source && isOfficialGovUrl(source) && !finding.provenance?.mirror_name,
  );
  const sourceLabel = sourceIsOfficial
    ? 'Official record'
    : finding.provenance?.mirror_name
      ? `Mirror (${finding.provenance.mirror_name})`
      : 'Source mirror';
  const showQuorum =
    (ACTIVE_REVIEW_STATUSES.has((finding.status || '').toLowerCase()) ||
      status.id === 'editorially_verified') &&
    Boolean(finding.required_quorum);
  const checks = showQuorum ? ` ${finding.confirm_count ?? 0}/${finding.required_quorum}` : '';
  const missionSlug = (finding.mission_slug || '').trim();
  const displayProject = projectName || projectNameForSlug(missionSlug);

  return (
    <li className="pulse-item">
      <div className="pulse-top">
        <div className="pulse-top-badges">
          <span className={`pulse-status ${status.badgeClass}`} title={status.description}>
            {status.label}
            {checks}
          </span>
          {displayProject && missionSlug && (
            <Link
              to={`/projects/${encodeURIComponent(missionSlug)}`}
              className="pulse-project-link"
            >
              {displayProject}
            </Link>
          )}
          {finding.editorial_notice && finding.status === 'verified' && (
            <span className="badge">Editorial update</span>
          )}
          {finding.is_demo_sample && (
            <span
              className="badge badge-demo-sample"
              title="Sample demonstration data ([SAMPLE DEMO DATA]) — not a live public-portal audit finding"
            >
              Demo / sample
            </span>
          )}
        </div>
        <span className="pulse-when">
          {formatRelativeTime(finding.verified_at || finding.created_at)}
        </span>
      </div>
      <div className="pulse-copy">
        <a
          className="pulse-headline"
          href={`/findings/${encodeURIComponent(String(finding.id))}`}
          onClick={(e) => {
            if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
            e.preventDefault();
            onSelect(finding.id);
          }}
        >
          {headline}
        </a>
        {brief && <p className="pulse-brief">{brief}</p>}
      </div>
      <div className="pulse-footer">
        <div className="pulse-meta">
          {entity && <span className="pulse-entity" title={finding.entity_name || undefined}>{entity}</span>}
          {finding.jurisdiction && <span className="pulse-place">{plainPlace(finding.jurisdiction)}</span>}
          {source && (
            <a href={source} target="_blank" rel="noopener noreferrer" className="pulse-source">
              {sourceLabel} <ArrowUpRight size={14} aria-hidden="true" />
            </a>
          )}
        </div>
      </div>
    </li>
  );
}

export function FindingsPage({
  initialMissions,
  onSelectFinding,
  refreshTick,
}: FindingsPageProps) {
  const { pathname, search: urlSearch, hash, navigate } = useRouter();
  const [status, setStatus] = useState(() => parseStatusParam(urlSearch));
  const [topic, setTopic] = useState(() => parseMissionParam(urlSearch));
  const [sort, setSort] = useState<SortKey>(() => parseSortParam(urlSearch));
  const [search, setSearch] = useState(() => parseSearchParam(urlSearch));
  const searchRef = useRef<HTMLInputElement>(null);
  const [debouncedSearch, setDebouncedSearch] = useState(
    () => normalizeFindingsSearchQuery(parseSearchParam(urlSearch)) ?? '',
  );
  const [page, setPage] = useState(() => parsePageParam(urlSearch));
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [total, setTotal] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [retryTick, setRetryTick] = useState(0);
  const [projects, setProjects] = useState<ProjectTrend[]>([]);
  const projectNames = new Map(projects.map((p) => [p.slug, p.name]));
  const [featured, setFeatured] = useState<FindingItem[]>([]);
  // A chosen day (YYYY-MM-DD, India Standard Time) lives in the URL (?date=) so a day can be shared.
  const [day, setDay] = useState<string>(() => parseValidDateParam(urlSearch));
  const [calendarOpen, setCalendarOpen] = useState(() => Boolean(day));
  const [mobileFiltersOpen, setMobileFiltersOpen] = useState(false);
  const urlSearchRef = useRef(urlSearch);
  urlSearchRef.current = urlSearch;
  const routeLocRef = useRef({ pathname, hash });
  routeLocRef.current = { pathname, hash };
  const prevUrlSearchRef = useRef<string | null>(null);

  const syncUrlParams = useCallback(
    (updates: {
      status?: string;
      mission?: string;
      sort?: SortKey;
      search?: string;
      date?: string;
      page?: number;
    }) => {
      const sp = new URLSearchParams(urlSearchRef.current);
      if (updates.status !== undefined) {
        if (updates.status) sp.set('status', updates.status);
        else sp.delete('status');
      }
      if (updates.mission !== undefined) {
        if (updates.mission) sp.set('mission', updates.mission);
        else sp.delete('mission');
      }
      if (updates.sort !== undefined) {
        if (updates.sort && updates.sort !== 'latest') sp.set('sort', updates.sort);
        else sp.delete('sort');
      }
      if (updates.search !== undefined) {
        sp.delete('q');
        const trimmed = updates.search.trim().slice(0, MAX_SEARCH_LENGTH);
        if (trimmed) sp.set('search', trimmed);
        else sp.delete('search');
      }
      if (updates.date !== undefined) {
        if (updates.date && isValidCalendarDate(updates.date)) sp.set('date', updates.date);
        else sp.delete('date');
      }
      if (updates.page !== undefined) {
        if (updates.page > 0) sp.set('page', String(updates.page + 1));
        else sp.delete('page');
      }
      const { pathname: curPath, hash: curHash } = routeLocRef.current;
      // Keep readers in the records view when clearing the last filter on a legacy link.
      if (curPath === '/findings' && !isRecordsView(sp.toString())) sp.set('view', 'records');
      const nextQs = sp.toString();
      const nextUrl = `${curPath}${nextQs ? `?${nextQs}` : ''}${curHash || ''}`;
      const currentUrl = `${curPath}${urlSearchRef.current}${curHash || ''}`;
      if (nextUrl !== currentUrl) {
        navigate(nextUrl, { replace: true, preserveScroll: true });
      }
    },
    [navigate],
  );

  // Keep filter state synchronized when URL query params change (e.g. Back/Forward or incoming links),
  // without clobbering in-progress search typing when unrelated params like ?finding= change.
  useEffect(() => {
    const prevQs = prevUrlSearchRef.current;

    const sp = new URLSearchParams(urlSearch);
    const rawDate = sp.get('date');
    let effectiveSearch = urlSearch;
    if (rawDate !== null && !isValidCalendarDate(rawDate)) {
      sp.delete('date');
      // Keep readers in the records view when clearing the last filter on a legacy link.
      if (pathname === '/findings' && !isRecordsView(sp.toString())) sp.set('view', 'records');
      const nextQs = sp.toString();
      effectiveSearch = nextQs ? `?${nextQs}` : '';
      prevUrlSearchRef.current = effectiveSearch;
      navigate(`${pathname}${effectiveSearch}${hash || ''}`, { replace: true });
      setDay('');
    } else {
      prevUrlSearchRef.current = urlSearch;
      const urlDay = rawDate && isValidCalendarDate(rawDate) ? rawDate : '';
      if (prevQs === null || urlDay !== parseValidDateParam(prevQs)) {
        setDay((prev) => (prev === urlDay ? prev : urlDay));
        if (urlDay) setCalendarOpen(true);
      }
    }

    const urlStatus = parseStatusParam(effectiveSearch);
    if (prevQs === null || urlStatus !== parseStatusParam(prevQs)) {
      setStatus((prev) => (prev === urlStatus ? prev : urlStatus));
    }

    const urlMission = parseMissionParam(effectiveSearch);
    if (prevQs === null || urlMission !== parseMissionParam(prevQs)) {
      setTopic((prev) => (prev === urlMission ? prev : urlMission));
    }

    const urlSort = parseSortParam(effectiveSearch);
    if (prevQs === null || urlSort !== parseSortParam(prevQs)) {
      setSort((prev) => (prev === urlSort ? prev : urlSort));
    }

    const urlQuery = parseSearchParam(effectiveSearch);
    if (prevQs !== null && urlQuery !== parseSearchParam(prevQs)) {
      setSearch((prev) => (prev.trim() === urlQuery.trim() ? prev : urlQuery));
      const nextDebounced = normalizeFindingsSearchQuery(urlQuery) ?? '';
      setDebouncedSearch((prev) => (prev === nextDebounced ? prev : nextDebounced));
    }

    const urlPage = parsePageParam(effectiveSearch);
    if (prevQs === null || urlPage !== parsePageParam(prevQs)) {
      setPage((prev) => (prev === urlPage ? prev : urlPage));
    }
  }, [pathname, urlSearch, hash, navigate]);

  const selectDay = useCallback(
    (nextDay: string) => {
      const valid = isValidCalendarDate(nextDay) ? nextDay : '';
      setDay(valid);
      setPage(0);
      syncUrlParams({ date: valid, page: 0 });
    },
    [syncUrlParams],
  );

  // The default view (no filter, search, day or chosen order) leads with the latest verified findings.
  const defaultView = !status && !topic && !debouncedSearch && !day && sort === 'latest';

  useEffect(() => {
    if (!defaultView) return;
    let cancelled = false;
    const controller = new AbortController();
    api
      .getFindings(
        { status: 'verified', sort: 'latest', limit: FEATURED_COUNT },
        { signal: controller.signal },
      )
      .then((res) => {
        if (!cancelled && !controller.signal.aborted) setFeatured(res.items);
      })
      .catch(() => {
        if (!cancelled && !controller.signal.aborted) setFeatured([]);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [defaultView, refreshTick]);

  useEffect(() => {
    if (initialMissions && initialMissions.length > 0 && refreshTick === 0) {
      setProjects(projectTrends(initialMissions));
      return;
    }
    let cancelled = false;
    const controller = new AbortController();
    api
      .getMissions({ signal: controller.signal })
      .then((missions) => {
        if (!cancelled && !controller.signal.aborted) setProjects(projectTrends(missions));
      })
      .catch(() => {
        if (!cancelled && !controller.signal.aborted)
          setProjects(TOPICS.map((t) => ({ ...t, name: t.label, label: `${t.code} · ${t.label}`, count: null })));
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [initialMissions, refreshTick]);

  // Debounce syncing typed search query into the shareable URL & API query (holding off on 1-char input).
  useEffect(() => {
    const normalized = normalizeFindingsSearchQuery(search);
    if (normalized === null) return;
    const currentUrlSearch = parseSearchParam(urlSearchRef.current).trim();
    if (normalized === debouncedSearch && normalized === currentUrlSearch) return;
    const timer = window.setTimeout(() => {
      setDebouncedSearch((prev) => (prev === normalized ? prev : normalized));
      setPage(0);
      if (normalized !== currentUrlSearch) {
        syncUrlParams({ search: normalized, page: 0 });
      }
    }, 200);
    return () => window.clearTimeout(timer);
  }, [search, debouncedSearch, syncUrlParams]);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    const safeSearch = normalizeFindingsSearchQuery(debouncedSearch) ?? '';
    setLoading(true);
    setError(null);
    api
      .getFindings(
        {
          status: status || undefined,
          mission: topic || undefined,
          sort,
          search: safeSearch || undefined,
          date: day || undefined,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        },
        { signal: controller.signal },
      )
      .then((res) => {
        if (cancelled || controller.signal.aborted) return;
        const nextTotalPages = Math.max(1, Math.ceil(res.total / PAGE_SIZE));
        const clampedPage = res.total > 0 ? nextTotalPages - 1 : 0;
        if (page > 0 && res.items.length === 0 && clampedPage !== page) {
          setTotal(res.total);
          setHasMore(false);
          setPage(clampedPage);
          syncUrlParams({ page: clampedPage });
          return;
        }
        setFindings(res.items);
        setTotal(res.total);
        setHasMore(res.has_more);
      })
      .catch((err) => {
        if (!cancelled && !controller.signal.aborted) {
          setError(err instanceof Error ? err.message : 'Failed to load findings');
        }
      })
      .finally(() => {
        if (!cancelled && !controller.signal.aborted) setLoading(false);
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [status, topic, debouncedSearch, sort, day, page, refreshTick, retryTick, syncUrlParams]);

  const isSearchTooShort = normalizeFindingsSearchQuery(search) === null;
  const filtered = Boolean(status || topic || debouncedSearch || day);
  const activeFilterCount =
    (topic ? 1 : 0) + (status ? 1 : 0) + (sort !== 'latest' ? 1 : 0) + (day ? 1 : 0);
  const clearFilters = () => {
    setSearch('');
    setDebouncedSearch('');
    setTopic('');
    setStatus('');
    setSort('latest');
    setDay('');
    setCalendarOpen(false);
    setPage(0);
    searchRef.current?.focus();
    syncUrlParams({ search: '', mission: '', status: '', sort: 'latest', date: '', page: 0 });
  };
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const isOutOfRangePage = page > 0 && findings.length === 0 && (total > 0 || page >= totalPages);
  const goToPage = (next: number) => {
    setPage(next);
    syncUrlParams({ page: next });
    window.scrollTo({ top: 0, behavior: 'auto' });
  };

  return (
    <div className="container pulse-page">
      <header className="pulse-header">
        <Link to="/findings" className="go-link pulse-reports-link">← Findings</Link>
        <h1 className="pulse-title">Audit records</h1>
        <p className="pulse-tagline">
          Explore the sources, figures and independent checks behind each finding.
        </p>
        <div className={`pulse-tools${mobileFiltersOpen ? ' is-filters-open' : ''}`}>
          <div className="pulse-search-row">
            <label className="pulse-search">
              <Search size={17} aria-hidden="true" />
              <input
                type="search"
                placeholder="Search findings"
                ref={searchRef}
                aria-label="Search findings"
                aria-describedby={isSearchTooShort ? 'findings-search-min-hint' : undefined}
                maxLength={MAX_SEARCH_LENGTH}
                value={search}
                onChange={(e) => {
                  const next = e.target.value.slice(0, MAX_SEARCH_LENGTH);
                  setSearch(next);
                  if (!next.trim()) {
                    setPage(0);
                    setDebouncedSearch('');
                    syncUrlParams({ search: '', page: 0 });
                  }
                }}
              />
              {search.length >= MAX_SEARCH_LENGTH - 25 && (
                <span
                  className="font-mono tabular"
                  aria-live="polite"
                  style={{
                    fontSize: 11,
                    color: search.length >= MAX_SEARCH_LENGTH ? 'var(--ep-disputed-fg)' : 'var(--ink-3)',
                    flexShrink: 0,
                  }}
                >
                  {search.length}/{MAX_SEARCH_LENGTH}
                </span>
              )}
            </label>
            <button
              type="button"
              className={`btn btn-secondary btn-sm pulse-filters-toggle${mobileFiltersOpen ? ' is-open' : ''}`}
              aria-expanded={mobileFiltersOpen}
              aria-controls="findings-filter-controls"
              onClick={() => setMobileFiltersOpen((v) => !v)}
            >
              <SlidersHorizontal size={15} aria-hidden="true" />
              <span>Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ''}</span>
            </button>
          </div>
          <div id="findings-filter-controls" className="pulse-filter-controls">
            <select
              className="select-field pulse-status-filter"
              value={topic}
              onChange={(e) => {
                const next = e.target.value;
                setTopic(next);
                setPage(0);
                syncUrlParams({ mission: next, page: 0 });
              }}
              aria-label="Filter by project"
            >
              <option value="">All projects</option>
              {projects.map((p) => (
                <option key={p.slug} value={p.slug}>
                  {p.label}
                  {p.count ? ` (${p.count.toLocaleString('en-IN')})` : ''}
                </option>
              ))}
            </select>
            <select
              className="select-field pulse-status-filter"
              value={status}
              onChange={(e) => {
                const next = e.target.value;
                setStatus(next);
                setPage(0);
                syncUrlParams({ status: next, page: 0 });
              }}
              aria-label="Filter by status"
            >
              {FINDING_FILTER_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <select
              className="select-field pulse-status-filter"
              value={sort}
              onChange={(e) => {
                const next = e.target.value as SortKey;
                setSort(next);
                setPage(0);
                syncUrlParams({ sort: next, page: 0 });
              }}
              aria-label="Sort findings"
            >
              {SORT_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <button
              type="button"
              className={`btn btn-secondary btn-sm pulse-calendar-toggle${calendarOpen ? ' is-open' : ''}`}
              onClick={() => setCalendarOpen((v) => !v)}
              aria-expanded={calendarOpen}
            >
              <CalendarDays size={14} aria-hidden="true" />
              <span>{calendarOpen ? 'Hide calendar' : 'Browse by day'}</span>
            </button>
          </div>
          {day && (
            <button
              type="button"
              className="pulse-day-chip"
              onClick={() => selectDay('')}
              aria-label={`Showing findings from ${formatDay(day)}. Show all days`}
            >
              {formatDay(day)}
              <X size={12} aria-hidden="true" />
            </button>
          )}
        </div>
        {isSearchTooShort && (
          <p id="findings-search-min-hint" className="findings-hint" role="status">
            Type at least {MIN_FINDINGS_SEARCH_CHARS} characters
          </p>
        )}
      </header>

      {calendarOpen && (
        <FindingsCalendar selected={day} mission={topic || undefined} onSelect={selectDay} />
      )}

      {defaultView && !search.trim() && page === 0 && featured.length > 0 && (
        <section className="pulse-featured" aria-labelledby="pulse-featured-title">
          <h2 className="pulse-featured-title" id="pulse-featured-title">
            Latest verified findings
          </h2>
          <ul className="pulse-list">
            {featured.map((f) => (
              <PulseItem
                key={f.id}
                finding={f}
                projectName={projectNameForSlug(f.mission_slug, projectNames)}
                onSelect={onSelectFinding}
              />
            ))}
          </ul>
        </section>
      )}

      <div className="pulse-summary">
        <p className="pulse-count" aria-live="polite">
          {loading
            ? 'Loading…'
            : error ? 'Results unavailable'
            : `${total.toLocaleString('en-IN')} finding${total === 1 ? '' : 's'}${day ? ` on ${formatDay(day)}` : ''}`}
        </p>
        {(activeFilterCount > 0 || search.length > 0) && (
          <button type="button" className="btn btn-ghost btn-sm" onClick={clearFilters}>
            <X size={15} aria-hidden="true" />
            Clear all
          </button>
        )}
      </div>

      {error && (
        <div className="state-banner" role="alert">
          <div
            className="state-banner-row"
            style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}
          >
            <span>Failed to load findings: {error}</span>
            <button
              type="button"
              className="btn btn-secondary btn-xs"
              onClick={() => setRetryTick((n) => n + 1)}
            >
              Retry
            </button>
          </div>
        </div>
      )}

      {!loading && !error && findings.length === 0 && (
        <div className="state-banner">
          {isOutOfRangePage ? (
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
              <span>
                Page {(page + 1).toLocaleString('en-IN')} is out of range (only{' '}
                {totalPages.toLocaleString('en-IN')} {totalPages === 1 ? 'page' : 'pages'} available).
              </span>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                onClick={() => goToPage(total > 0 ? totalPages - 1 : 0)}
              >
                Go to page {(total > 0 ? totalPages : 1).toLocaleString('en-IN')}
              </button>
            </div>
          ) : day && !status && !topic && !debouncedSearch ? (
            `No findings were made on ${formatDay(day)}. Pick another day.`
          ) : filtered ? (
            'Nothing matches these filters. Try a different topic or clear the search.'
          ) : (
            'There are no published records here. Records made before 30 December 2026 are not currently published.'
          )}
        </div>
      )}

      {!error && findings.length > 0 && (
        /* Laid out as a scannable ledger row by row in the chosen order. */
        <ul className={loading ? 'pulse-list pulse-list--ledger is-loading' : 'pulse-list pulse-list--ledger'}>
          {groupClearedRuns(findings).map((row) =>
            row.kind === 'one' ? (
              <PulseItem
                key={row.finding.id}
                finding={row.finding}
                projectName={projectNameForSlug(row.finding.mission_slug, projectNames)}
                onSelect={onSelectFinding}
              />
            ) : (
              <ClearedRun key={`run-${row.findings[0].id}`} findings={row.findings} onSelect={onSelectFinding} />
            ),
          )}
        </ul>
      )}

      {!error && (total > PAGE_SIZE || page > 0 || hasMore) && (
        <nav className="pagination-bar" aria-label="Findings pagination">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={page <= 0}
            onClick={() => goToPage(Math.max(0, page - 1))}
          >
            <ChevronLeft size={14} aria-hidden="true" />
            <span>Previous</span>
          </button>
          <span className="tabular" style={{ fontSize: 13, color: 'var(--ink-3)' }}>
            Page {Math.min(page + 1, totalPages).toLocaleString('en-IN')} of{' '}
            {totalPages.toLocaleString('en-IN')}
          </span>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={findings.length === 0 || (!hasMore && page + 1 >= totalPages)}
            onClick={() => goToPage(page + 1)}
          >
            <span>Next</span>
            <ChevronRight size={14} aria-hidden="true" />
          </button>
        </nav>
      )}
    </div>
  );
}
