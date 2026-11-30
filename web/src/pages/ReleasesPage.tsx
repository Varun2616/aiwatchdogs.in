import { useCallback, useEffect, useRef, useState } from 'react';
import { api, type ReleaseFeedStatus, type ReleaseItem, type ReleasesResponse } from '../api/client';
import { Link } from '../router';
import { formatRelativeTime, safeExternalUrl } from '../utils';

const PAGE_SIZE = 50;

function clip(text: string, max: number): string {
  const clean = (text || '').replace(/\s+/g, ' ').trim();
  if (clean.length <= max) return clean;
  const cut = clean.slice(0, max - 1);
  const space = cut.lastIndexOf(' ');
  return `${(space > max * 0.6 ? cut.slice(0, space) : cut).trimEnd()}…`;
}

function ReleaseRow({ item, categoryLabel }: { item: ReleaseItem; categoryLabel: string }) {
  const href = safeExternalUrl(item.url);
  return (
    <li className="pulse-item" title={item.title}>
      {href ? (
        <a className="pulse-headline" href={href} target="_blank" rel="noopener noreferrer">
          {clip(item.title, 140)}
        </a>
      ) : (
        <span className="pulse-headline">{clip(item.title, 140)}</span>
      )}
      <div className="pulse-meta">
        <span className="pulse-when">
          {formatRelativeTime(item.first_seen_at)} — {item.publisher}
        </span>
        <span className="pulse-status">{categoryLabel}</span>
        {item.task_id && (
          <Link to="/projects/just-released" className="pulse-source" title="The swarm is auditing this release">
            Being audited
          </Link>
        )}
      </div>
    </li>
  );
}

function FeedHealth({ feeds }: { feeds: ReleaseFeedStatus[] }) {
  if (feeds.length === 0) return null;
  return (
    <details className="releases-feeds">
      <summary>Sources we watch ({feeds.filter((f) => f.enabled).length})</summary>
      <ul>
        {feeds.map((f) => (
          <li key={f.id}>
            <strong>{f.name}</strong> · {f.publisher} ·{' '}
            {!f.enabled
              ? 'not switched on yet'
              : f.last_error
                ? `last check failed (${f.last_checked_at ? formatRelativeTime(f.last_checked_at) : 'never worked'})`
                : f.last_ok_at
                  ? `checked ${formatRelativeTime(f.last_ok_at)}`
                  : 'not checked yet'}
          </li>
        ))}
      </ul>
    </details>
  );
}

export function ReleasesPage({ refreshTick }: { refreshTick: number }) {
  const [category, setCategory] = useState('');
  const [data, setData] = useState<ReleasesResponse | null>(null);
  const [items, setItems] = useState<ReleaseItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const seqRef = useRef(0);

  const load = useCallback(
    async (offset: number, append: boolean) => {
      const reqId = ++seqRef.current;
      if (append) setLoadingMore(true);
      else setLoading(true);
      setError(null);
      try {
        const res = await api.getReleases({ category: category || undefined, limit: PAGE_SIZE, offset });
        if (reqId !== seqRef.current) return;
        setData(res);
        setItems((prev) => (append ? [...prev, ...res.items] : res.items));
      } catch (err) {
        if (reqId !== seqRef.current) return;
        setError(err instanceof Error ? err.message : 'Failed to load releases');
      } finally {
        if (reqId === seqRef.current) {
          setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [category],
  );

  useEffect(() => {
    void load(0, false);
    return () => {
      seqRef.current += 1;
    };
  }, [load, refreshTick]);

  const labels = new Map((data?.categories ?? []).map((c) => [c.id, c.label]));
  const total = data?.total ?? 0;
  const hasMore = items.length < total;

  return (
    <div className="container pulse-page">
      <header className="pulse-header">
        <h1 className="pulse-title">New releases</h1>
        <p className="pulse-tagline">
          New reports, datasets, bills and circulars from official government sources, picked up
          within about 15 minutes of publication. New audit reports, datasets and bills go straight
          to the swarm to be audited first.
        </p>
        <div className="pulse-tools">
          <select
            className="select-field pulse-status-filter"
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            aria-label="Filter releases by kind"
          >
            <option value="">Every kind</option>
            {(data?.categories ?? []).map((c) => (
              <option key={c.id} value={c.id}>
                {c.label} ({c.count.toLocaleString('en-IN')})
              </option>
            ))}
          </select>
        </div>
      </header>

      <p className="pulse-count" aria-live="polite">
        {loading ? 'Loading…' : `${total.toLocaleString('en-IN')} release${total === 1 ? '' : 's'}${category ? ' match' : ''}`}
      </p>

      {error && <div className="state-banner">Failed to load releases: {error}</div>}

      {!loading && !error && items.length === 0 && (
        <div className="state-banner">
          {category ? 'Nothing of this kind yet.' : 'No releases yet. The first check runs within 15 minutes.'}
        </div>
      )}

      {!error && items.length > 0 && (
        <ul className={loading ? 'pulse-list is-loading' : 'pulse-list'}>
          {items.map((item) => (
            <ReleaseRow key={item.id} item={item} categoryLabel={labels.get(item.category) ?? item.category} />
          ))}
        </ul>
      )}

      <nav className="pagination-bar" aria-label="Release pages">
        {hasMore && !loading ? (
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={loadingMore}
            onClick={() => void load(items.length, true)}
          >
            {loadingMore ? 'Loading…' : 'Load more'}
          </button>
        ) : null}
        <a href="/releases.atom" className="inline-link">
          Follow new releases
        </a>
      </nav>

      <FeedHealth feeds={data?.feeds ?? []} />
    </div>
  );
}
