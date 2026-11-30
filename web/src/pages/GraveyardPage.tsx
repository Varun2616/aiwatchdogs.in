import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../api/client';
import { FINDING_TAGS, getFindingTag } from '../lib/tags';
import { Link, useRouter } from '../router';
import type { GraveyardCause, GraveyardEntry } from '../types';
import { formatRelativeTime, safeExternalUrl } from '../utils';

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
  if (clean.length <= max) return clean;
  const cut = clean.slice(0, max - 1);
  const space = cut.lastIndexOf(' ');
  return `${(space > max * 0.6 ? cut.slice(0, space) : cut).trimEnd()}…`;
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
        <span className="pulse-when">
          {formatRelativeTime(entry.ended_at)} —{' '}
          <Link to={`/projects/${encodeURIComponent(entry.mission_slug)}`}>
            {shortProject(entry.project_title, entry.mission_slug)}
          </Link>
        </span>
        <span className="pulse-status" title={tag.description}>
          {entry.cause_label}
        </span>
        {evidence && (
          <a href={evidence} target="_blank" rel="noopener noreferrer" className="pulse-source">
            Source evidence
          </a>
        )}
      </div>
    </li>
  );
}

export function GraveyardPage({ onSelectFinding, refreshTick }: GraveyardPageProps) {
  const { search, hash } = useRouter();

  const [cause, setCause] = useState<'' | GraveyardCause>('');
  const [project, setProject] = useState<string>(() => {
    const fromSearch = new URLSearchParams(search).get('project');
    if (fromSearch) return fromSearch;
    const fromHash = new URLSearchParams((hash || '').replace(/^#/, '')).get('project');
    return fromHash || '';
  });
  const [entries, setEntries] = useState<GraveyardEntry[]>([]);
  const [projects, setProjects] = useState<Array<{ slug: string; title: string }>>([]);
  const [total, setTotal] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const requestSeqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);

  const loadPage = useCallback(
    async (offset: number, append: boolean) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const reqId = ++requestSeqRef.current;

      if (append) {
        setLoadingMore(true);
      } else {
        setLoading(true);
        setLoadingMore(false);
      }
      setError(null);
      try {
        const res = await api.getGraveyard(
          { cause: cause || undefined, project: project || undefined, limit: PAGE_SIZE, offset },
          { signal: controller.signal },
        );
        if (reqId !== requestSeqRef.current) return;
        setEntries((prev) => (append ? [...prev, ...res.entries] : res.entries));
        setTotal(res.total);
        setHasMore(res.has_more);
        if (res.projects.length > 0) setProjects(res.projects);
      } catch (err) {
        if (reqId !== requestSeqRef.current || (err instanceof Error && err.name === 'AbortError')) {
          return;
        }
        setError(err instanceof Error ? err.message : 'Failed to load the graveyard');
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
    void loadPage(0, false);
    return () => {
      requestSeqRef.current += 1;
      abortRef.current?.abort();
    };
  }, [loadPage, refreshTick]);

  const filtered = Boolean(cause || project);

  return (
    <div className="container pulse-page">
      <header className="pulse-header">
        <h1 className="pulse-title">Graveyard</h1>
        <p className="pulse-tagline">
          Leads that did not survive a check, one line each, with the reason. They stay on the
          record so nobody repeats them.
        </p>
        <div className="pulse-tools">
          <select
            className="select-field pulse-status-filter"
            value={project}
            onChange={(e) => setProject(e.target.value)}
            aria-label="Filter the graveyard by project"
          >
            <option value="">All projects</option>
            {projects.map((p) => (
              <option key={p.slug} value={p.slug}>
                {shortProject(p.title, p.slug)}
              </option>
            ))}
          </select>
          <select
            className="select-field pulse-status-filter"
            value={cause}
            onChange={(e) => setCause(e.target.value as '' | GraveyardCause)}
            aria-label="Filter the graveyard by cause"
          >
            {CAUSE_OPTIONS.map((opt) => (
              <option key={opt.key || 'all'} value={opt.key}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      </header>

      <p className="pulse-count" aria-live="polite">
        {loading
          ? 'Loading…'
          : `${total.toLocaleString('en-IN')} retired lead${total === 1 ? '' : 's'}${filtered ? ' match' : ''}`}
      </p>

      {error && <div className="state-banner">Failed to load the graveyard: {error}</div>}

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

      <nav className="pagination-bar" aria-label="Graveyard pages">
        {hasMore && !loading ? (
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={loadingMore}
            onClick={() => void loadPage(entries.length, true)}
          >
            {loadingMore ? 'Loading…' : 'Load more'}
          </button>
        ) : null}
        <a href="/graveyard.atom" className="inline-link">
          Follow the graveyard
        </a>
      </nav>
    </div>
  );
}
