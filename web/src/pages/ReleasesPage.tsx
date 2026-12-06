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

export function resolveReleaseAuditStage(
  item: Pick<ReleaseItem, 'task_id' | 'task_status'>,
): { label: string; badgeClass: string; title: string } | null {
  if (!item.task_id) return null;
  const st = (item.task_status || '').trim().toLowerCase();
  if (st === 'claimed' || st === 'in_progress' || st === 'running') {
    return {
      label: 'Being audited',
      badgeClass: 'badge badge-progress',
      title: 'A volunteer agent is actively auditing this release',
    };
  }
  if (st === 'completed' || st === 'settled' || st === 'done') {
    return {
      label: 'Audited',
      badgeClass: 'badge badge-verified',
      title: 'Audit task completed in the Just Released project',
    };
  }
  if (st === 'retired' || st === 'failed' || st === 'cancelled') {
    return {
      label: 'Closed',
      badgeClass: 'badge badge-neutral',
      title: 'Audit task closed or retired in the Just Released project',
    };
  }
  return {
    label: 'Queued for audit',
    badgeClass: 'badge badge-open',
    title: 'Audit task queued in the Just Released project for the next volunteer agent',
  };
}

function ReleaseRow({ item, categoryLabel }: { item: ReleaseItem; categoryLabel: string }) {
  const href = safeExternalUrl(item.url);
  const auditStage = resolveReleaseAuditStage(item);
  return (
    <li className="pulse-item" title={item.title}>
      <div className="pulse-top">
        <span className="pulse-status tag-mono">{categoryLabel}</span>
        <span className="pulse-when">{formatRelativeTime(item.first_seen_at)}</span>
      </div>
      {href ? (
        <a className="pulse-headline" href={href} target="_blank" rel="noopener noreferrer">
          {clip(item.title, 140)}
        </a>
      ) : (
        <span className="pulse-headline">{clip(item.title, 140)}</span>
      )}
      <div className="pulse-meta">
        <span className="pulse-entity">{item.publisher}</span>
        {auditStage && (
          <Link to="/projects/just-released" className="pulse-source" title={auditStage.title}>
            <span className={auditStage.badgeClass}>{auditStage.label}</span>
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
  const [loadMoreError, setLoadMoreError] = useState<string | null>(null);
  const [exhausted, setExhausted] = useState(false);
  const [nextOffset, setNextOffset] = useState(0);
  const itemsRef = useRef<ReleaseItem[]>([]);
  itemsRef.current = items;
  const seqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const loadedCountRef = useRef(0);
  loadedCountRef.current = items.length;
  const lastCategoryRef = useRef<string | null>(null);

  const load = useCallback(
    async (offset: number, append: boolean, preserveLoaded = false) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const reqId = ++seqRef.current;

      if (append) {
        setLoadingMore(true);
        setLoadMoreError(null);
      } else if (!preserveLoaded) {
        setLoading(true);
        setLoadingMore(false);
        setError(null);
        setLoadMoreError(null);
        setExhausted(false);
        setNextOffset(0);
      }
      try {
        const res = await api.getReleases(
          { category: category || undefined, limit: PAGE_SIZE, offset },
          { signal: controller.signal },
        );
        if (reqId !== seqRef.current) return;
        setData(res);
        if (preserveLoaded) {
          const headIds = new Set(res.items.map((x) => x.id));
          const tail = itemsRef.current.filter((x) => !headIds.has(x.id));
          const merged = [...res.items, ...tail];
          setItems(merged);
          setNextOffset(merged.length);
          return;
        }
        setNextOffset(offset + res.items.length);
        if (append) {
          if (res.items.length === 0) setExhausted(true);
          setItems((prev) => {
            const seen = new Set(prev.map((x) => x.id));
            const fresh = res.items.filter((x) => !seen.has(x.id));
            return fresh.length > 0 ? [...prev, ...fresh] : prev;
          });
        } else {
          setItems(res.items);
        }
      } catch (err) {
        if (reqId !== seqRef.current || (err instanceof Error && err.name === 'AbortError')) {
          return;
        }
        const msg = err instanceof Error ? err.message : 'Failed to load releases';
        if (append) {
          setLoadMoreError(msg);
        } else if (!preserveLoaded) {
          setError(msg);
        }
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
    const isSameCategoryRefresh =
      lastCategoryRef.current === category && loadedCountRef.current > PAGE_SIZE;
    lastCategoryRef.current = category;
    void load(0, false, isSameCategoryRefresh);
    return () => {
      seqRef.current += 1;
      abortRef.current?.abort();
    };
  }, [load, category, refreshTick]);

  const labels = new Map((data?.categories ?? []).map((c) => [c.id, c.label]));
  const total = data?.total ?? 0;
  const hasMore = !exhausted && nextOffset < total;

  return (
    <div className="container pulse-page">
      <header className="pulse-header pulse-header--wide">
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
          <span>Could not load more releases: {loadMoreError}</span>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={loadingMore}
            onClick={() => void load(nextOffset, true)}
          >
            Retry
          </button>
        </div>
      )}

      <nav className="pagination-bar" aria-label="Release pages">
        {hasMore && !loading && !error ? (
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={loadingMore}
            onClick={() => void load(nextOffset, true)}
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
