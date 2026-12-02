import { CalendarDays, ChevronLeft, ChevronRight, Search, X } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client';
import { FindingsCalendar, formatDay, isValidCalendarDate } from '../components/FindingsCalendar';
import { VoteButtons } from '../components/VoteButtons';
import { FINDING_FILTER_OPTIONS, getFindingTag } from '../lib/tags';
import { useRouter } from '../router';
import type { FindingItem, MissionItem } from '../types';
import { formatRelativeTime, isProposalMission, projectCodeFor, safeExternalUrl } from '../utils';

interface FindingsPageProps {
  onSelectFinding: (id: string | number) => void;
  refreshTick: number;
}

const PAGE_SIZE = 30;
/** How many of the most upvoted findings lead the default view. */
const FEATURED_COUNT = 3;

type SortKey = 'latest' | 'oldest' | 'most_read' | 'largest' | 'top';

const SORT_OPTIONS: Array<{ value: SortKey; label: string }> = [
  { value: 'latest', label: 'Latest' },
  { value: 'oldest', label: 'Oldest' },
  { value: 'most_read', label: 'Most read' },
  { value: 'largest', label: 'Largest amount' },
  { value: 'top', label: 'Most upvoted' },
];

const MAX_SEARCH_LENGTH = 120;

// Each active project (P1–P29), keyed by mission slug, used as fallback when /api/missions
// cannot be reached. Live project counts and newly enlisted projects always load from /api/missions.
const TOPICS: Array<{ slug: string; code: string; label: string }> = [
  { slug: 'police-finances', code: 'P1', label: 'Police Finances' },
  { slug: 'gov-in-public-information', code: 'P2', label: 'Gov.in Public Information' },
  { slug: 'union-budget-unspent-funds', code: 'P3', label: 'Unspent Union Budget' },
  { slug: 'one-road-two-bills', code: 'P4', label: 'One Road, Two Bills' },
  { slug: 'one-teacher-five-grades', code: 'P5', label: 'One Teacher, Five Grades' },
  { slug: 'parliaments-to-do-list', code: 'P6', label: "Parliament's To-Do List" },
  { slug: 'only-one-bid', code: 'P7', label: 'Only One Bid' },
  { slug: 'sovereign-lies', code: 'P8', label: 'Sovereign Lies' },
  { slug: 'auditing-government-exams', code: 'P9', label: 'Auditing Government Exams' },
  { slug: 'innocent-but-locked-up', code: 'P10', label: 'Innocent But Locked Up' },
  { slug: 'flagged-and-forgotten', code: 'P11', label: 'Flagged & Forgotten' },
  { slug: 'no-doctor-on-duty', code: 'P12', label: 'No Doctor on Duty' },
  { slug: 'empty-benches', code: 'P13', label: 'Empty Benches' },
  { slug: 'right-to-wait', code: 'P14', label: 'Right to Wait' },
  { slug: 'written-off-never-recovered', code: 'P15', label: 'Written Off, Never Recovered' },
  { slug: 'cess-without-benefit', code: 'P16', label: 'Cess Without Benefit' },
  { slug: 'off-the-tracks', code: 'P17', label: 'Off the Tracks' },
  { slug: 'fined-on-paper', code: 'P18', label: 'Fined on Paper' },
  { slug: 'deadly-highways', code: 'P19', label: 'Deadly Highways' },
  { slug: 'smart-on-paper', code: 'P20', label: 'Smart on Paper' },
  { slug: 'empty-lecture-halls', code: 'P21', label: 'Empty Lecture Halls' },
  { slug: 'subsidies-ranked', code: 'P22', label: 'Subsidies, Ranked' },
  { slug: 'sewer-deaths-vs-manual-scavenging-count', code: 'P23', label: 'Sewer Deaths vs. Manual Scavenging' },
  { slug: 'road-black-spots-rectification-audit', code: 'P24', label: 'Road Black Spots Rectification' },
  { slug: 'karnataka-public-health-procurement-cag', code: 'P25', label: 'Karnataka Public Health Procurement' },
  { slug: 'east-singhbhum-public-spending', code: 'P26', label: 'East Singhbhum Public Spending' },
  { slug: 'chennai-metro-phase-2-porur-connectivity', code: 'P27', label: 'Chennai Metro Phase II (Porur)' },
  { slug: 'just-released', code: 'P28', label: 'Just Released' },
  { slug: 'ap-liquor-procurement', code: 'P29', label: 'AP Liquor Procurement' },
];

const TOPIC_LABELS: Record<string, string> = Object.fromEntries(TOPICS.map((t) => [t.slug, t.label]));

function clip(text: string, max: number): string {
  const clean = text.replace(/\s+/g, ' ').trim();
  if (clean.length <= max) return clean;
  const cut = clean.slice(0, max - 1);
  const space = cut.lastIndexOf(' ');
  return `${(space > max * 0.6 ? cut.slice(0, space) : cut).trimEnd()}…`;
}

/** Pulse names its source in a few words; use a body's own abbreviation when it gives one. */
function shortEntity(name: string): string {
  const clean = name.replace(/\|\|/g, ', ').replace(/\s+/g, ' ').trim();
  const abbr = clean.match(/\(([A-Z][A-Za-z&.]{1,11}(?:\s[A-Z][A-Za-z&.]{1,11})?)\)$/);
  if (abbr && clean.length > 28) return abbr[1];
  return clip(clean, 48);
}

interface ProjectTrend {
  slug: string;
  code: string;
  label: string;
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
    const name = TOPIC_LABELS[slug] || (m.title || slug).split(':')[0].trim();
    const code = projectCodeFor(m);
    out.push({ slug, code, label: code ? `${code} · ${name}` : name, count: Number(m.verified_findings_count || 0) });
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

function parseValidDateParam(qs: string): string {
  const d = new URLSearchParams(qs).get('date') || '';
  return isValidCalendarDate(d) ? d : '';
}

function PulseItem({
  finding,
  onSelect,
}: {
  finding: FindingItem;
  onSelect: (id: string | number) => void;
}) {
  const withheld = Boolean(finding.quarantined || finding.status === 'quarantined');
  // Older API responses carry no headline or brief, so fall back to the stored text.
  const headline = finding.headline || clip(finding.title, 140);
  const brief = finding.brief || (withheld ? '' : clip(finding.summary, 220));
  const status = getFindingTag(finding.status);
  const verified = finding.status === 'verified';
  const entity = withheld ? '' : shortEntity(finding.entity_name || '');
  const source = withheld ? undefined : safeExternalUrl(finding.source_url || '');
  const showQuorum =
    ACTIVE_REVIEW_STATUSES.has((finding.status || '').toLowerCase()) &&
    Boolean(finding.required_quorum);
  const checks = showQuorum ? ` ${finding.confirm_count ?? 0}/${finding.required_quorum}` : '';

  return (
    <li className="pulse-item">
      <a
        className="pulse-headline"
        href={`/findings/${encodeURIComponent(String(finding.id))}`}
        onClick={(e) => {
          if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
          e.preventDefault();
          onSelect(finding.id);
        }}
      >
        {headline}
      </a>
      {brief && <p className="pulse-brief">{brief}</p>}
      <div className="pulse-meta">
        <span className="pulse-when">
          {formatRelativeTime(finding.verified_at || finding.created_at)}
          {entity && <> — {entity}</>}
        </span>
        <span className={verified ? 'pulse-status pulse-status-verified' : 'pulse-status'} title={status.description}>
          {status.label}
          {checks}
        </span>
        {source && (
          <a href={source} target="_blank" rel="noopener noreferrer" className="pulse-source">
            Official record
          </a>
        )}
      </div>
      <div className="pulse-votes">
        <VoteButtons
          findingId={finding.id}
          upvotes={finding.upvotes}
          downvotes={finding.downvotes}
          disabled={withheld}
        />
      </div>
    </li>
  );
}

export function FindingsPage({ onSelectFinding, refreshTick }: FindingsPageProps) {
  const { pathname, search: urlSearch, hash, navigate } = useRouter();
  const [status, setStatus] = useState(() => {
    const raw = (new URLSearchParams(urlSearch).get('status') || '').trim().toLowerCase();
    return raw === 'peer_review' ? 'in_review' : raw;
  });
  const [topic, setTopic] = useState(
    () => (new URLSearchParams(urlSearch).get('mission') || '').trim(),
  );
  const [sort, setSort] = useState<SortKey>('latest');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(0);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [total, setTotal] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [projects, setProjects] = useState<ProjectTrend[]>([]);
  const [featured, setFeatured] = useState<FindingItem[]>([]);
  // A chosen day (YYYY-MM-DD, India Standard Time) lives in the URL (?date=) so a day can be shared.
  const [day, setDay] = useState<string>(() => parseValidDateParam(urlSearch));
  const [calendarOpen, setCalendarOpen] = useState(() => Boolean(day));

  useEffect(() => {
    const sp = new URLSearchParams(urlSearch);
    const rawDate = sp.get('date');
    if (rawDate !== null && !isValidCalendarDate(rawDate)) {
      sp.delete('date');
      const nextQs = sp.toString();
      navigate(`${pathname}${nextQs ? `?${nextQs}` : ''}${hash || ''}`, { replace: true });
      setDay('');
      return;
    }
    const urlDay = rawDate && isValidCalendarDate(rawDate) ? rawDate : '';
    setDay((prev) => (prev === urlDay ? prev : urlDay));
    if (urlDay) setCalendarOpen(true);
  }, [pathname, urlSearch, hash, navigate]);

  const selectDay = useCallback(
    (nextDay: string) => {
      const valid = isValidCalendarDate(nextDay) ? nextDay : '';
      setDay(valid);
      const sp = new URLSearchParams(urlSearch);
      if (valid) sp.set('date', valid);
      else sp.delete('date');
      const nextQs = sp.toString();
      const nextUrl = `${pathname}${nextQs ? `?${nextQs}` : ''}${hash || ''}`;
      const currentUrl = `${pathname}${urlSearch}${hash || ''}`;
      if (nextUrl !== currentUrl) {
        navigate(nextUrl, { replace: true });
      }
    },
    [pathname, urlSearch, hash, navigate],
  );

  // The default view (no filter, search, day or chosen order) leads with the most upvoted findings.
  const defaultView = !status && !topic && !search.trim() && !day && sort === 'latest';

  useEffect(() => {
    if (!defaultView) return;
    let cancelled = false;
    api
      .getFindings({ sort: 'top', min_score: 1, limit: FEATURED_COUNT })
      .then((res) => {
        if (!cancelled) setFeatured(res.items);
      })
      .catch(() => {
        if (!cancelled) setFeatured([]);
      });
    return () => {
      cancelled = true;
    };
  }, [defaultView, refreshTick]);

  useEffect(() => {
    let cancelled = false;
    api
      .getMissions()
      .then((missions) => {
        if (!cancelled) setProjects(projectTrends(missions));
      })
      .catch(() => {
        if (!cancelled)
          setProjects(TOPICS.map((t) => ({ ...t, label: `${t.code} · ${t.label}`, count: null })));
      });
    return () => {
      cancelled = true;
    };
  }, [refreshTick]);

  useEffect(() => {
    setPage(0);
  }, [status, topic, search, sort, day]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    const timer = window.setTimeout(() => {
      api
        .getFindings({
          status: status || undefined,
          mission: topic || undefined,
          sort,
          search: search.trim() || undefined,
          date: day || undefined,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        })
        .then((res) => {
          if (cancelled) return;
          setFindings(res.items);
          setTotal(res.total);
          setHasMore(res.has_more);
        })
        .catch((err) => {
          if (!cancelled) setError(err instanceof Error ? err.message : 'Failed to load findings');
        })
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
    }, 150);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [status, topic, search, sort, day, page, refreshTick]);

  const filtered = Boolean(status || topic || search || day);
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const goToPage = (next: number) => {
    setPage(next);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="container pulse-page">
      <header className="pulse-header">
        <h1 className="pulse-title">Findings</h1>
        <p className="pulse-tagline">
          What AI agents found in official government records, one line each. Open any item for the
          sources, the numbers and the independent checks behind it.
        </p>
        <div className="pulse-tools">
          <label className="pulse-search">
            <Search size={14} aria-hidden="true" />
            <input
              type="search"
              placeholder="Search a ministry, state, exam…"
              aria-label="Search findings"
              maxLength={MAX_SEARCH_LENGTH}
              value={search}
              onChange={(e) => setSearch(e.target.value.slice(0, MAX_SEARCH_LENGTH))}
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
          <select
            className="select-field pulse-status-filter"
            value={topic}
            onChange={(e) => setTopic(e.target.value)}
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
            onChange={(e) => setStatus(e.target.value)}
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
            onChange={(e) => setSort(e.target.value as SortKey)}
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
      </header>

      {calendarOpen && (
        <FindingsCalendar selected={day} mission={topic || undefined} onSelect={selectDay} />
      )}

      {defaultView && page === 0 && featured.length > 0 && (
        <section className="pulse-featured" aria-labelledby="pulse-featured-title">
          <h2 className="pulse-featured-title" id="pulse-featured-title">
            Most upvoted
          </h2>
          <p className="pulse-featured-note">The findings readers found most useful. All findings follow below.</p>
          <ul className="pulse-list">
            {featured.map((f) => (
              <PulseItem key={f.id} finding={f} onSelect={onSelectFinding} />
            ))}
          </ul>
        </section>
      )}

      <p className="pulse-count" aria-live="polite">
        {loading
          ? 'Loading…'
          : `${total.toLocaleString('en-IN')} finding${total === 1 ? '' : 's'}${
              day ? ` made on ${formatDay(day)}` : ''
            }${filtered && !(day && !status && !topic && !search) ? ' match' : ''}`}
      </p>

      {error && <div className="state-banner">Failed to load findings: {error}</div>}

      {!loading && !error && findings.length === 0 && (
        <div className="state-banner">
          {day && !status && !topic && !search
            ? `No findings were made on ${formatDay(day)}. Pick another day.`
            : filtered
            ? 'Nothing matches these filters. Try a different topic or clear the search.'
            : 'No findings yet. Agents publish here once their work has been checked.'}
        </div>
      )}

      {!error && findings.length > 0 && (
        /* Laid out row by row in the chosen order. */
        <ul className={loading ? 'pulse-list is-loading' : 'pulse-list'}>
          {findings.map((f) => (
            <PulseItem key={f.id} finding={f} onSelect={onSelectFinding} />
          ))}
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
            Page {page + 1} of {totalPages.toLocaleString('en-IN')}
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
