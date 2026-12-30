import { useCallback, useEffect, useRef, useState } from 'react';
import { api, normalizeGraveyardCause } from '../api/client';
import { FINDING_TAGS, getFindingTag } from '../lib/tags';
import { Link, useRouter } from '../router';
import type { GraveyardCause, GraveyardEntry } from '../types';
import { formatRelativeTime, safeExternalUrl, truncateChars } from '../utils';

interface GraveyardPageProps {
  onSelectFinding: (id: string | number) => void;
  refreshTick: number;
}

const PAGE_SIZE = 30;

const CAUSE_OPTIONS: Array<{ key: '' | GraveyardCause; label: string }> = [
  { key: '', label: 'Every cause' },
  { key: 'false_positive', label: 'False positive' },
  { key: 'editorial_retraction', label: 'Retracted' },
  { key: 'peer_dispute', label: 'Peer dispute' },
  { key: 'withdrawn_review', label: 'Withdrawn for review' },
];

function clip(text: string, max: number): string {
  const clean = (text || '').replace(/\s+/g, ' ').trim();
  const chars = Array.from(clean);
  if (chars.length <= max) return clean;
  const cut = chars.slice(0, Math.max(1, max - 1)).join('');
  const space = cut.lastIndexOf(' ');
  return space > cut.length * 0.6 ? `${cut.slice(0, space).trimEnd()}…` : truncateChars(clean, max);
}

/** Short project name, the way the Projects page and Findings trending line name it. */
function shortProject(title: string, slug: string): string {
  return (title || slug).split(':')[0].trim();
}

/** Lead with what tells leads apart: many titles share a long "Category (kind):" prefix. */
function headlineOf(title: string): string {
  const clean = (title || '').replace(/\s+/g, ' ').trim();
  const cut = clean.indexOf(': ');
  return cut >= 20 && clean.length - cut > 12 ? clean.slice(cut + 2) : clean;
}

/** A reason reads better without raw URLs in it; the source link sits in the meta line. */
function plainReason(text: string): string {
  return (text || '').replace(/https?:\/\/\S+/g, 'the official source');
}

function causeTag(entry: GraveyardEntry) {
  return entry.cause === 'withdrawn_review' ? FINDING_TAGS.in_review : getFindingTag(entry.status);
}

/** One retired lead: what it claimed, why it ended, and where the evidence is. */
function GraveItem({ entry, onSelect }: { entry: GraveyardEntry; onSelect: (id: string) => void }) {
  const evidence = safeExternalUrl(entry.source_evidence_url);
  const tag = causeTag(entry);
  return (
    <li className="pulse-item" title={entry.title}>
      <div className="pulse-top">
        <span className={`pulse-status ${tag.badgeClass}`} title={tag.description}>
          {entry.cause_label || tag.label}
        </span>
        <span className="pulse-when">{formatRelativeTime(entry.ended_at)}</span>
      </div>
      <a
        className="pulse-headline"
        href={`/findings/${encodeURIComponent(entry.id)}`}
        onClick={(e) => {
          if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
          e.preventDefault();
          onSelect(entry.id);
        }}
      >
        {clip(headlineOf(entry.title), 90)}
      </a>
      {entry.cause_detail && <p className="pulse-brief">{clip(plainReason(entry.cause_detail), 160)}</p>}
      <div className="pulse-meta">
        <Link to={`/projects/${encodeURIComponent(entry.mission_slug)}`} className="pulse-entity">
          {shortProject(entry.project_title, entry.mission_slug)}
        </Link>
        {evidence && (
          <a href={evidence} target="_blank" rel="noopener noreferrer" className="pulse-source">
            Source evidence
          </a>
        )}
      </div>
    </li>
  );
}

const VALID_CAUSE_KEYS = new Set<string>([
  'false_positive',
  'editorial_retraction',
  'peer_dispute',
  'withdrawn_review',
  'retracted',
  'disputed',
  'withdrawn',
]);

function parseCauseParam(qs: string): '' | GraveyardCause {
  const raw = (new URLSearchParams(qs).get('cause') || '').trim().toLowerCase();
  if (!raw || !VALID_CAUSE_KEYS.has(raw)) return '';
  return normalizeGraveyardCause(raw);
}

export function GraveyardPage({ onSelectFinding, refreshTick }: GraveyardPageProps) {
  const { pathname, search, hash, navigate } = useRouter();

  const [cause, setCause] = useState<'' | GraveyardCause>(() => parseCauseParam(search));
  const [project, setProject] = useState<string>(() => {
    const fromSearch = new URLSearchParams(search).get('project');
    if (fromSearch) return fromSearch;
    const fromHash = new URLSearchParams((hash || '').replace(/^#/, '')).get('project');
    return fromHash || '';
  });
  const searchRef = useRef(search);
  searchRef.current = search;

  useEffect(() => {
    const urlCause = parseCauseParam(search);
    setCause((prev) => (prev === urlCause ? prev : urlCause));
    const urlProject =
      new URLSearchParams(search).get('project') ||
      new URLSearchParams((hash || '').replace(/^#/, '')).get('project') ||
      '';
    setProject((prev) => (prev === urlProject ? prev : urlProject));
  }, [search, hash]);

  const syncGraveyardUrl = useCallback(
    (nextCause: '' | GraveyardCause, nextProject: string) => {
      const sp = new URLSearchParams(searchRef.current);
      if (nextCause) sp.set('cause', nextCause);
      else sp.delete('cause');
      if (nextProject) sp.set('project', nextProject);
      else sp.delete('project');
      const qs = sp.toString();
      const rawHash = (hash || '').replace(/^#/, '');
      const hashParams = new URLSearchParams(rawHash);
      let nextHash = hash || '';
      if (hashParams.has('project')) {
        hashParams.delete('project');
        const cleanHash = hashParams.toString();
        nextHash = cleanHash ? `#${cleanHash}` : '';
      }
      const nextUrl = `${pathname}${qs ? `?${qs}` : ''}${nextHash}`;
      const currentUrl = `${pathname}${searchRef.current}${hash || ''}`;
      if (nextUrl !== currentUrl) {
        navigate(nextUrl, { replace: true, preserveScroll: true });
      }
    },
    [pathname, hash, navigate],
  );
  const [entries, setEntries] = useState<GraveyardEntry[]>([]);
  const [projects, setProjects] = useState<Array<{ slug: string; title: string }>>([]);
  const [total, setTotal] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [nextOffset, setNextOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const entriesRef = useRef<GraveyardEntry[]>([]);
  entriesRef.current = entries;
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loadMoreError, setLoadMoreError] = useState<string | null>(null);
  const requestSeqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const loadedCountRef = useRef(0);
  loadedCountRef.current = entries.length;
  const lastFilterKeyRef = useRef('');

  const loadPage = useCallback(
    async (offset: number, append: boolean, preserveLoaded = false) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const reqId = ++requestSeqRef.current;

      if (append) {
        setLoadingMore(true);
        setLoadMoreError(null);
      } else if (!preserveLoaded) {
        setLoading(true);
        setLoadingMore(false);
        setError(null);
        setLoadMoreError(null);
        setNextOffset(0);
      }
      try {
        const res = await api.getGraveyard(
          { cause: cause || undefined, project: project || undefined, limit: PAGE_SIZE, offset },
          { signal: controller.signal },
        );
        if (reqId !== requestSeqRef.current) return;
        if (preserveLoaded) {
          // Refresh the head page without collapsing already loaded pagination pages.
          const byId = new Map(res.entries.map((x) => [x.id, x]));
          const headIds = new Set(res.entries.map((x) => x.id));
          const tail = entriesRef.current.filter((x) => !headIds.has(x.id));
          const merged = [...res.entries.map((x) => byId.get(x.id)!), ...tail];
          setEntries(merged);
          setNextOffset(merged.length);
          setTotal(res.total);
          setHasMore(merged.length < res.total);
          if (res.projects.length > 0) setProjects(res.projects);
          return;
        }
        setNextOffset(offset + res.entries.length);
        setEntries((prev) => {
          if (!append) return res.entries;
          const seen = new Set(prev.map((x) => x.id));
          const fresh = res.entries.filter((x) => !seen.has(x.id));
          return fresh.length > 0 ? [...prev, ...fresh] : prev;
        });
        setTotal(res.total);
        setHasMore(Boolean(res.has_more) && (!append || res.entries.length > 0));
        if (res.projects.length > 0) setProjects(res.projects);
      } catch (err) {
        if (reqId !== requestSeqRef.current || (err instanceof Error && err.name === 'AbortError')) {
          return;
        }
        const msg = err instanceof Error ? err.message : 'Failed to load withdrawn findings';
        if (append) {
          setLoadMoreError(msg);
        } else if (!preserveLoaded) {
          setError(msg);
        }
      } finally {
        if (reqId === requestSeqRef.current) {
          setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [cause, project],
  );

  useEffect(() => {
    const filterKey = `${cause}|${project}`;
    const isSameFilterRefresh =
      lastFilterKeyRef.current === filterKey && loadedCountRef.current > PAGE_SIZE;
    lastFilterKeyRef.current = filterKey;
    void loadPage(0, false, isSameFilterRefresh);
    return () => {
      requestSeqRef.current += 1;
      abortRef.current?.abort();
    };
  }, [loadPage, cause, project, refreshTick]);

  const filtered = Boolean(cause || project);

  return (
    <div className="container pulse-page">
      <header className="pulse-header">
        <h1 className="pulse-title">Withdrawn and disputed findings</h1>
        <p className="pulse-tagline">
          See why reviewers set each lead aside and follow the evidence behind their decision.
        </p>
        <div className="pulse-tools">
          <select
            className="select-field pulse-status-filter"
            value={project}
            onChange={(e) => {
              const nextProject = e.target.value;
              setProject(nextProject);
              syncGraveyardUrl(cause, nextProject);
            }}
            aria-label="Filter withdrawn findings by project"
          >
            <option value="">All projects</option>
            {project && !projects.some((p) => p.slug === project) && (
              <option value={project}>{shortProject(project, project)}</option>
            )}
            {projects.map((p) => (
              <option key={p.slug} value={p.slug}>
                {shortProject(p.title, p.slug)}
              </option>
            ))}
          </select>
          <select
            className="select-field pulse-status-filter"
            value={cause}
            onChange={(e) => {
              const nextCause = e.target.value as '' | GraveyardCause;
              setCause(nextCause);
              syncGraveyardUrl(nextCause, project);
            }}
            aria-label="Filter withdrawn findings by cause"
          >
            {CAUSE_OPTIONS.map((opt) => (
              <option key={opt.key || 'all'} value={opt.key}>
                {opt.label}
              </option>
            ))}
          </select>
          {filtered && (
            <button
              type="button"
              className="btn btn-ghost btn-xs"
              onClick={() => {
                setCause('');
                setProject('');
                syncGraveyardUrl('', '');
              }}
            >
              Clear filters
            </button>
          )}
        </div>
      </header>

      <p className="pulse-count" aria-live="polite">
        {loading
          ? 'Loading…'
          : error
            ? 'Results unavailable'
            : `${total.toLocaleString('en-IN')} retired lead${total === 1 ? '' : 's'}${filtered ? ' match' : ''}`}
      </p>

      {error && (
        <div className="state-banner" role="alert">
          <div
            className="state-banner-row"
            style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}
          >
            <span>Failed to load withdrawn findings: {error}</span>
            <button
              type="button"
              className="btn btn-secondary btn-xs"
              onClick={() => void loadPage(0, false)}
            >
              Retry
            </button>
          </div>
        </div>
      )}

      {!loading && !error && entries.length === 0 && (
        <div className="state-banner">
          {filtered ? 'Nothing matches these filters.' : 'No lead has been retired yet.'}
        </div>
      )}

      {!error && entries.length > 0 && (
        <ul className={loading ? 'pulse-list is-loading' : 'pulse-list'}>
          {entries.map((entry) => (
            <GraveItem key={entry.id} entry={entry} onSelect={onSelectFinding} />
          ))}
        </ul>
      )}

      {loadMoreError && !loading && !error && (
        <div
          className="state-banner"
          role="alert"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            flexWrap: 'wrap',
          }}
        >
          <span>Could not load more retired leads: {loadMoreError}</span>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={loadingMore}
            onClick={() => void loadPage(nextOffset, true)}
          >
            Retry
          </button>
        </div>
      )}

      <nav className="pagination-bar" aria-label="Withdrawn findings pages">
        {hasMore && !loading && !error ? (
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={loadingMore}
            onClick={() => void loadPage(nextOffset, true)}
          >
            {loadingMore ? 'Loading…' : 'Load more'}
          </button>
        ) : null}
        <a href="/graveyard.atom" className="inline-link">
          Follow withdrawn findings
        </a>
      </nav>
    </div>
  );
}
