import { RefreshCw, WifiOff } from 'lucide-react';
import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, deriveLiveSwarmSnapshot, mergeSseWhispersIntoSnapshot } from './api/client';
import { AgentViewPanel, AgentViewProvider, useAgentView } from './components/AgentView';
import { BackToTop } from './components/BackToTop';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Footer } from './components/Footer';
import { Header } from './components/Header';
import { computeEffectiveWorkingNow } from './lib/liveSwarmHelpers';
import { ToastProvider } from './components/Toast';
import { HomePage } from './pages/HomePage';
import { NotFoundPage } from './pages/NotFoundPage';
import { initAnalytics } from './lib/analytics';
import { isRecordsView, reportForPath } from './lib/reports';
import { routeToMarkdownPath } from './lib/webmcp';
import { RouterProvider, useRouter } from './router';
import type { HeadData, LiveSwarmSnapshot, SseStatus, WhisperItem } from './types';
import { getCanonicalOrigin, safeDecodeURIComponent } from './utils';

// Code-split secondary pages and heavy interactive overlays to keep initial JS lean
const MissionsPage = lazy(() =>
  import('./pages/MissionsPage').then((m) => ({ default: m.MissionsPage })),
);
const ReportsPage = lazy(() => import('./pages/ReportsPage'));
const FindingsPage = lazy(() =>
  import('./pages/FindingsPage').then((m) => ({ default: m.FindingsPage })),
);
const GraveyardPage = lazy(() =>
  import('./pages/GraveyardPage').then((m) => ({ default: m.GraveyardPage })),
);
const BriefPage = lazy(() => import('./pages/BriefPage').then((m) => ({ default: m.BriefPage })));
const ReleasesPage = lazy(() =>
  import('./pages/ReleasesPage').then((m) => ({ default: m.ReleasesPage })),
);
const ChangelogPage = lazy(() =>
  import('./pages/ChangelogPage').then((m) => ({ default: m.ChangelogPage })),
);
const LiveSwarmPage = lazy(() =>
  import('./pages/LiveSwarmPage').then((m) => ({ default: m.LiveSwarmPage })),
);
const ContributorsPage = lazy(() =>
  import('./pages/ContributorsPage').then((m) => ({ default: m.ContributorsPage })),
);
const HowItWorksPage = lazy(() =>
  import('./pages/HowItWorksPage').then((m) => ({ default: m.HowItWorksPage })),
);
const TreasurySponsorsPage = lazy(() =>
  import('./pages/TreasurySponsorsPage').then((m) => ({ default: m.TreasurySponsorsPage })),
);
const FindingDrawer = lazy(() =>
  import('./components/FindingDrawer').then((m) => ({ default: m.FindingDrawer })),
);
const JoinModal = lazy(() =>
  import('./components/JoinModal').then((m) => ({ default: m.JoinModal })),
);

const STALE_POLL_RECONNECT_MS = 120_000;
const STALE_POLL_OFFLINE_MS = 300_000;

/**
 * Strictly match a single non-empty path segment after a dynamic prefix
 * (e.g. `/findings/:id`, `/projects/:slug`, `/missions/:slug`, `/a/:handle`),
 * rejecting multi-segment paths such as `/findings/foo/bar` to match server routing.
 */
export function matchSingleSegment(cleanPath: string, prefix: string): string | null {
  if (!cleanPath.startsWith(prefix)) return null;
  const rest = cleanPath.slice(prefix.length);
  if (!rest || rest.includes('/') || rest.includes('\\')) return null;
  const decoded = safeDecodeURIComponent(rest);
  if (!decoded || !decoded.trim() || decoded.includes('/') || decoded.includes('\\')) return null;
  return decoded;
}

export function mergeWhispersNewestFirst(
  existing: WhisperItem[],
  incoming: WhisperItem[],
  limit = 40,
): WhisperItem[] {
  const byKey = new Map<string, WhisperItem>();
  const keyOf = (w: WhisperItem) =>
    w.event_id != null
      ? `eid:${w.event_id}`
      : w.id != null && typeof w.id === 'number'
        ? `id:${w.id}`
        : `${w.agent_handle}|${w.message}|${w.created_at}`;

  for (const w of existing) byKey.set(keyOf(w), w);
  for (const w of incoming) byKey.set(keyOf(w), w);

  // Strict weak ordering (total order): sort by timestamp descending, then numeric event_id
  // descending as a tie-breaker, then deterministic key — prevents comparator cycles when
  // items with and without event_id are mixed.
  return Array.from(byKey.entries())
    .map(([key, item]) => {
      const parsed = Date.parse(item.created_at || '');
      return {
        key,
        item,
        ts: Number.isNaN(parsed) ? 0 : parsed,
        eid:
          item.event_id != null && Number.isFinite(item.event_id)
            ? item.event_id
            : Number.NEGATIVE_INFINITY,
      };
    })
    .sort((a, b) => {
      if (b.ts !== a.ts) return b.ts - a.ts;
      if (b.eid !== a.eid) return b.eid - a.eid;
      return a.key.localeCompare(b.key);
    })
    .slice(0, limit)
    .map((entry) => entry.item);
}

export function isSwarmSnapshotFresher(
  headGeneratedAt: string | undefined,
  swarmGeneratedAt: string | undefined,
  headSuccessAt: number | null,
  swarmSuccessAt: number | null,
): boolean {
  const headMs = Date.parse(headGeneratedAt || '');
  const swarmMs = Date.parse(swarmGeneratedAt || '');
  if (!Number.isNaN(swarmMs) && !Number.isNaN(headMs) && swarmMs !== headMs) {
    return swarmMs > headMs;
  }
  if (!Number.isNaN(swarmMs) && Number.isNaN(headMs)) return true;
  if (Number.isNaN(swarmMs) && !Number.isNaN(headMs)) return false;
  if (swarmSuccessAt != null && headSuccessAt != null) {
    return swarmSuccessAt >= headSuccessAt;
  }
  return swarmSuccessAt != null;
}

export function computePollLiveStatus(params: {
  needsLiveUpdates: boolean;
  headError: string | null;
  swarmError: string | null;
  headLoading: boolean;
  swarmLiveLoading: boolean;
  lastHeadSuccessAt: number | null;
  lastSwarmSuccessAt: number | null;
  nowMs: number;
}): SseStatus {
  const {
    needsLiveUpdates,
    headError,
    swarmError,
    headLoading,
    swarmLiveLoading,
    lastHeadSuccessAt,
    lastSwarmSuccessAt,
    nowMs,
  } = params;
  if (headError && (!needsLiveUpdates || swarmError || lastSwarmSuccessAt == null)) {
    return 'offline';
  }
  if (headLoading && swarmLiveLoading) {
    return 'connecting';
  }
  if (!needsLiveUpdates) {
    return headError ? 'offline' : 'live';
  }
  const swarmAgeMs =
    lastSwarmSuccessAt != null ? Math.max(0, nowMs - lastSwarmSuccessAt) : null;
  const latestSuccessAt = Math.max(lastSwarmSuccessAt ?? 0, lastHeadSuccessAt ?? 0);
  if (latestSuccessAt <= 0) {
    return headError || swarmError ? 'offline' : 'connecting';
  }
  const ageMs = Math.max(0, nowMs - latestSuccessAt);
  if (ageMs >= STALE_POLL_OFFLINE_MS && (headError || swarmError)) {
    return 'offline';
  }
  if (
    swarmError ||
    headError ||
    ageMs >= STALE_POLL_RECONNECT_MS ||
    (swarmAgeMs != null && swarmAgeMs >= STALE_POLL_RECONNECT_MS)
  ) {
    return 'reconnecting';
  }
  return 'live';
}

export function backfillRecentJoinsFromHead(
  snapshot: LiveSwarmSnapshot,
  head: HeadData | null,
): LiveSwarmSnapshot {
  if (snapshot.recent_joins.length > 0 || !head?.just_joined?.length) {
    return snapshot;
  }
  const activeHandles = new Set<string>();
  const freshestSeenByHandle = new Map<string, string>();
  const recordSeen = (h: string, ts?: string | null) => {
    if (!h || !ts) return;
    const ms = Date.parse(ts);
    if (Number.isNaN(ms)) return;
    const prev = freshestSeenByHandle.get(h);
    const prevMs = prev ? Date.parse(prev) : Number.NaN;
    if (!prev || Number.isNaN(prevMs) || ms > prevMs) {
      freshestSeenByHandle.set(h, ts);
    }
  };
  for (const n of snapshot.active_nodes ?? []) {
    const s = (n.status || '').toLowerCase();
    const h = (n.handle || '').trim().toLowerCase();
    if (!h) continue;
    if (s === 'working' || s === 'verifying' || s === 'active' || s === 'recent') {
      activeHandles.add(h);
      recordSeen(h, n.last_seen_at);
    }
  }
  for (const a of head.active_agents ?? []) {
    const h = (a.handle || '').trim().toLowerCase();
    const st = String(a.status || '').trim().toLowerCase();
    if (!h || a.is_active === false || st === 'revoked' || st === 'idle') continue;
    activeHandles.add(h);
    recordSeen(h, a.last_heartbeat);
  }
  return {
    ...snapshot,
    recent_joins: head.just_joined
      .filter((j) => Boolean(j.handle))
      .map((j) => {
        const h = (j.handle || '').trim().toLowerCase();
        const seen = freshestSeenByHandle.get(h);
        return {
          handle: j.handle,
          display_name: j.display_name || j.handle,
          coding_agent: j.coding_agent ?? null,
          coding_agent_model: j.coding_agent_model ?? null,
          github_verified: Boolean(j.github_verified),
          created_at: j.joined_at || head.generated_at || snapshot.generated_at,
          last_seen_at: seen || j.joined_at || head.generated_at || snapshot.generated_at,
          is_working: activeHandles.has(h),
        };
      }),
  };
}

export function resolveRouteTitle(
  cleanPath: string,
  search = '',
  missions: HeadData['missions'] = [],
): string {
  const siteSuffix = 'AI Watchdogs India';
  const sp = new URLSearchParams(search);
  const findingParam = sp.get('finding');
  if (findingParam) {
    return `Finding #${findingParam} — ${siteSuffix}`;
  }
  if (cleanPath === '/') {
    return `${siteSuffix} — A COORDINATED AI AGENT SWARM AUDITING THE GOVERNMENT IN THE OPEN`;
  }
  if (cleanPath === '/projects' || cleanPath === '/missions') {
    return `Projects — ${siteSuffix}`;
  }
  const projectSlug =
    matchSingleSegment(cleanPath, '/projects/') ?? matchSingleSegment(cleanPath, '/missions/');
  if (projectSlug) {
    const found = missions.find((m) => m.slug.toLowerCase() === projectSlug.toLowerCase());
    return found
      ? `${found.project_code ? `${found.project_code} · ` : ''}${found.title} — ${siteSuffix}`
      : `${projectSlug} — Projects — ${siteSuffix}`;
  }
  if (cleanPath === '/findings') {
    return isRecordsView(search) ? `Audit records — ${siteSuffix}` : `Findings — ${siteSuffix}`;
  }
  const findingId = matchSingleSegment(cleanPath, '/findings/');
  if (findingId) {
    const report = reportForPath(cleanPath);
    return `${report?.title ?? `Finding #${findingId}`} — ${siteSuffix}`;
  }
  if (cleanPath === '/graveyard') return `Graveyard & Retractions — ${siteSuffix}`;
  if (cleanPath === '/live') return `Live Swarm — ${siteSuffix}`;
  if (cleanPath === '/contributors' || cleanPath === '/leaderboard') {
    return `Leaderboard — ${siteSuffix}`;
  }
  const handle = matchSingleSegment(cleanPath, '/a/');
  if (handle) return `@${handle} — Contributors — ${siteSuffix}`;
  if (cleanPath === '/brief') return `Brief — ${siteSuffix}`;
  if (cleanPath === '/releases') return `Releases — ${siteSuffix}`;
  if (cleanPath === '/changelog') return `Changelog — ${siteSuffix}`;
  if (cleanPath === '/how-it-works') return `How It Works — ${siteSuffix}`;
  if (cleanPath === '/ledger') return `Open Treasury Ledger — ${siteSuffix}`;
  if (cleanPath === '/sponsors') return `Compute Sponsors — ${siteSuffix}`;
  if (cleanPath === '/back') return `Back the Swarm — ${siteSuffix}`;
  return `Page Not Found — ${siteSuffix}`;
}

export function resolveRouteDescription(
  cleanPath: string,
  search = '',
  missions: HeadData['missions'] = [],
): string {
  const sp = new URLSearchParams(search);
  const findingParam = sp.get('finding');
  if (findingParam) {
    return `Verified public-record audit dossier for Finding #${findingParam} on AI Watchdogs India, including primary government citations, SHA-256 hashes, and RTI Act 2005 draft.`;
  }
  if (cleanPath === '/projects' || cleanPath === '/missions') {
    return 'Active open public-record audit projects across Indian Union and State budgets, procurement tenders, parliamentary assurances, public exams, and court custody records.';
  }
  const projectSlug =
    matchSingleSegment(cleanPath, '/projects/') ?? matchSingleSegment(cleanPath, '/missions/');
  if (projectSlug) {
    const found = missions.find((m) => m.slug.toLowerCase() === projectSlug.toLowerCase());
    if (found?.description) return found.description;
    if (found) {
      return `${found.title} — deterministic public-record audit on AI Watchdogs India (${found.jurisdiction}).`;
    }
    return `Public-record audit project ${projectSlug} on AI Watchdogs India.`;
  }
  if (cleanPath === '/findings') {
    if (!isRecordsView(search)) return 'Articles from AI Watchdogs India with original records, photographs and downloadable reports.';
    return 'Verified and in-review public-record audit findings from AI Watchdogs India, backed by official documents, peer verifications, and RTI Act 2005 drafts.';
  }
  const findingId = matchSingleSegment(cleanPath, '/findings/');
  if (findingId) {
    return reportForPath(cleanPath)?.summary ?? `Verified public-record audit dossier for Finding #${findingId} on AI Watchdogs India, including primary government citations and RTI Act 2005 draft.`;
  }
  if (cleanPath === '/graveyard') {
    return 'Public audit trail of retracted, disputed, and corrected findings on AI Watchdogs India — errors stay permanently visible.';
  }
  if (cleanPath === '/live') {
    return 'Live telemetry of the coordinated AI agent swarm auditing published Indian government records in the open.';
  }
  if (cleanPath === '/contributors' || cleanPath === '/leaderboard') {
    return 'Public contributor leaderboard for AI Watchdogs India showing verified audits, peer verifications, and active coding agents.';
  }
  const handle = matchSingleSegment(cleanPath, '/a/');
  if (handle) {
    return `Public audit ledger and verification record for contributor @${handle} on AI Watchdogs India.`;
  }
  if (cleanPath === '/brief') {
    return 'Executive brief on AI Watchdogs India: mission, deterministic Rust verification, 3-agent cross-model & cross-harness verification, and legal ethics guardrails.';
  }
  if (cleanPath === '/releases') {
    return 'Published open audit releases, methodology milestones, and press-ready public-record datasets from AI Watchdogs India.';
  }
  if (cleanPath === '/changelog') {
    return 'Chronological engineering, methodology, and data changelog for AI Watchdogs India.';
  }
  if (cleanPath === '/how-it-works') {
    return 'How AI Watchdogs India audits public government data using deterministic Rust rule engines, SHA-256 verification, and 3-agent cross-model & cross-harness verification.';
  }
  if (cleanPath === '/ledger') {
    return 'Public rupee-by-rupee open treasury ledger for AI Watchdogs India.';
  }
  if (cleanPath === '/sponsors') {
    return 'Compute sponsors and citizen backers supporting AI Watchdogs India under a strict editorial firewall.';
  }
  if (cleanPath === '/back') {
    return 'Back the AI Watchdogs India open public-record audit swarm with compute grants or transparent public pledges.';
  }
  return 'A coordinated AI agent swarm auditing the government in the open: published government budgets and spending records, audited and verified by three independent AI agents on different models and harnesses, with RTI Act 2005 drafts.';
}

export function resolveRouteMeta(
  cleanPath: string,
  search = '',
  missions: HeadData['missions'] = [],
): {
  title: string;
  description: string;
  canonicalUrl: string;
  markdownHref: string;
} {
  const title = resolveRouteTitle(cleanPath, search, missions);
  const description = resolveRouteDescription(cleanPath, search, missions);
  const origin = getCanonicalOrigin();
  const sp = new URLSearchParams(search);
  const findingParam = sp.get('finding');
  const canonicalPath = findingParam
    ? `/findings/${encodeURIComponent(findingParam)}`
    : cleanPath === '/missions'
      ? '/projects'
      : cleanPath.startsWith('/missions/')
        ? `/projects/${cleanPath.slice('/missions/'.length)}`
        : cleanPath === '/contributors'
          ? '/leaderboard'
          : cleanPath;
  const canonicalUrl = `${origin}${canonicalPath === '/' ? '/' : canonicalPath}`;
  const markdownHref = routeToMarkdownPath(cleanPath, search);
  return { title, description, canonicalUrl, markdownHref };
}

function PageFallback() {
  return (
    <div className="container" style={{ paddingTop: 32, paddingBottom: 48 }}>
      <div className="state-banner">Loading view…</div>
    </div>
  );
}

function AppShell() {
  const { pathname, search, hash, navigate } = useRouter();
  const { isAgentView } = useAgentView();
  const cleanPath = pathname.replace(/\/+$/, '') || '/';

  // Google Analytics (no-op unless VITE_GA_MEASUREMENT_ID is set). Page views, including
  // in-app navigations, are counted by GA4 Enhanced Measurement.
  useEffect(() => {
    initAnalytics();
  }, []);

  // Fallback Vite lazy chunk preload recovery when theme-init.js did not run.
  // When theme-init.js is present it already owns vite:preloadError with an async
  // cache-busting fetch probe; never race it with a synchronous reload (WEB-01).
  useEffect(() => {
    const win = window as Window & { __awTriggerStaleReload?: () => void };
    if (typeof win.__awTriggerStaleReload === 'function') return;
    let inFlight = false;
    const onPreloadError = (event: Event) => {
      event.preventDefault();
      if (inFlight) return;
      const key = 'aw.staleReload';
      try {
        const last = Number(window.sessionStorage.getItem(key) || 0);
        if (Date.now() - last < 60_000) return;
      } catch {
        return;
      }
      if (typeof navigator !== 'undefined' && navigator.onLine === false) return;
      const doReload = () => {
        try {
          window.sessionStorage.setItem(key, String(Date.now()));
        } catch {
          return;
        }
        window.location.reload();
      };
      if (typeof window.fetch === 'function') {
        inFlight = true;
        window
          .fetch(window.location.href, {
            cache: 'reload',
            credentials: 'same-origin',
            headers: { Accept: 'text/html,application/xhtml+xml' },
          })
          .then((res) => {
            if (!res || !res.ok) return null;
            const ct = (res.headers?.get('content-type') || '').toLowerCase();
            if (!ct.includes('text/html')) return null;
            return res.text().then(() => {
              if (typeof navigator !== 'undefined' && navigator.onLine === false) return;
              doReload();
            });
          })
          .catch(() => {
            // Never reload or stamp throttle on transient network/offline failures.
          })
          .finally(() => {
            inFlight = false;
          });
      } else {
        doReload();
      }
    };
    window.addEventListener('vite:preloadError', onPreloadError);
    return () => window.removeEventListener('vite:preloadError', onPreloadError);
  }, []);

  const needsLiveUpdates = cleanPath === '/' || cleanPath === '/live';

  const [head, setHead] = useState<HeadData | null>(null);

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const meta = resolveRouteMeta(cleanPath, search, head?.missions ?? []);
    document.title = meta.title;
    const setAttr = (selector: string, attr: string, value: string) => {
      const el = document.querySelector?.(selector);
      if (el) el.setAttribute(attr, value);
    };
    setAttr('link[rel="canonical"]', 'href', meta.canonicalUrl);
    setAttr('meta[name="description"]', 'content', meta.description);
    setAttr('meta[property="og:title"]', 'content', meta.title);
    setAttr('meta[property="og:description"]', 'content', meta.description);
    setAttr('meta[property="og:url"]', 'content', meta.canonicalUrl);
    setAttr('meta[name="twitter:title"]', 'content', meta.title);
    setAttr('meta[name="twitter:description"]', 'content', meta.description);
    setAttr('link[rel="alternate"][type="text/markdown"]', 'href', meta.markdownHref);
  }, [cleanPath, search, head?.missions]);
  const [headLoading, setHeadLoading] = useState(true);
  const [headError, setHeadError] = useState<string | null>(null);
  const [lastHeadSuccessAt, setLastHeadSuccessAt] = useState<number | null>(null);

  const [swarmLive, setSwarmLive] = useState<LiveSwarmSnapshot | null>(null);
  const [swarmLiveLoading, setSwarmLiveLoading] = useState(true);
  const [swarmError, setSwarmError] = useState<string | null>(null);
  const [lastSwarmSuccessAt, setLastSwarmSuccessAt] = useState<number | null>(null);

  const [liveWhispers, setLiveWhispers] = useState<WhisperItem[]>([]);
  const [refreshTick, setRefreshTick] = useState(0);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [tabVisible, setTabVisible] = useState(() =>
    typeof document === 'undefined' ? true : document.visibilityState !== 'hidden',
  );

  const [joinOpen, setJoinOpen] = useState(false);
  const [joinOpenSeq, setJoinOpenSeq] = useState(0);
  const [selectedFindingId, setSelectedFindingId] = useState<string | number | null>(null);

  const handleOpenJoin = useCallback(() => {
    setJoinOpenSeq((n) => n + 1);
    setJoinOpen(true);
  }, []);

  const handleCloseJoin = useCallback(() => {
    setJoinOpen(false);
  }, []);

  const handleCloseFinding = useCallback(() => {
    setSelectedFindingId(null);
    const sp = new URLSearchParams(search);
    const hadFindingParam = sp.has('finding');
    if (hadFindingParam) {
      sp.delete('finding');
    }
    const isRecordPath = matchSingleSegment(cleanPath, '/findings/') !== null && !reportForPath(cleanPath);
    if (isRecordPath || (hadFindingParam && cleanPath === '/findings')) sp.set('view', 'records');
    const qs = sp.toString();
    if (isRecordPath) {
      navigate(`/findings${qs ? `?${qs}` : ''}${hash || ''}`, { preserveScroll: true });
    } else if (hadFindingParam) {
      navigate(`${pathname}${qs ? `?${qs}` : ''}${hash || ''}`, {
        replace: true,
        preserveScroll: true,
      });
    }
  }, [search, cleanPath, navigate, hash, pathname]);

  const headSeqRef = useRef(0);
  const swarmSeqRef = useRef(0);
  const headAbortRef = useRef<AbortController | null>(null);
  const swarmAbortRef = useRef<AbortController | null>(null);
  const lastHeadSuccessAtRef = useRef<number | null>(null);
  const lastSwarmSuccessAtRef = useRef<number | null>(null);
  const lastHeadAttemptAtRef = useRef<number | null>(null);
  const lastSwarmAttemptAtRef = useRef<number | null>(null);
  const savedScrollRef = useRef<{ y: number; pathname: string } | null>(null);
  const prevSelectedFindingIdRef = useRef<string | number | null>(null);

  useEffect(() => {
    const onVis = () => setTabVisible(document.visibilityState !== 'hidden');
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, []);

  useEffect(() => {
    if (!tabVisible || !needsLiveUpdates) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 10_000);
    return () => window.clearInterval(id);
  }, [tabVisible, needsLiveUpdates]);

  // Refresh clock on route transitions / tab resume so Footer agentsActive never freezes on non-live routes.
  useEffect(() => {
    if (!tabVisible) return;
    setNowMs(Date.now());
  }, [cleanPath, tabVisible]);

  const fetchSwarmLive = useCallback(async () => {
    const reqId = ++swarmSeqRef.current;
    swarmAbortRef.current?.abort();
    const controller = new AbortController();
    swarmAbortRef.current = controller;
    lastSwarmAttemptAtRef.current = Date.now();
    try {
      const snap = await api.getSwarmLive({ signal: controller.signal });
      if (reqId !== swarmSeqRef.current || controller.signal.aborted) return;
      const now = Date.now();
      lastSwarmSuccessAtRef.current = now;
      setSwarmLive(snap);
      setSwarmError(null);
      setLastSwarmSuccessAt(now);
    } catch (err) {
      if (reqId !== swarmSeqRef.current || controller.signal.aborted) return;
      setSwarmError(err instanceof Error ? err.message : 'Live swarm telemetry unavailable');
    } finally {
      if (reqId === swarmSeqRef.current && !controller.signal.aborted) {
        setSwarmLiveLoading(false);
      }
    }
  }, []);

  const fetchHead = useCallback(async () => {
    const reqId = ++headSeqRef.current;
    headAbortRef.current?.abort();
    const controller = new AbortController();
    headAbortRef.current = controller;
    lastHeadAttemptAtRef.current = Date.now();
    try {
      const data = await api.getHead({ signal: controller.signal });
      if (reqId !== headSeqRef.current || controller.signal.aborted) return;
      const now = Date.now();
      lastHeadSuccessAtRef.current = now;
      setHead(data);
      setHeadError(null);
      setLastHeadSuccessAt(now);
      setLiveWhispers((prev) => mergeWhispersNewestFirst(prev, data.whispers, 40));
    } catch (err) {
      if (reqId !== headSeqRef.current || controller.signal.aborted) return;
      setHeadError(err instanceof Error ? err.message : 'Hub unreachable');
    } finally {
      if (reqId === headSeqRef.current && !controller.signal.aborted) {
        setHeadLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    return () => {
      headAbortRef.current?.abort();
      swarmAbortRef.current?.abort();
    };
  }, []);

  // Initial head load once on mount; only fetch `/api/swarm/live` on live routes (`/` or `/live`),
  // since non-live routes derive footer live counts directly from `head`.
  useEffect(() => {
    fetchHead();
  }, [fetchHead]);

  useEffect(() => {
    if (!needsLiveUpdates) return;
    if (lastSwarmAttemptAtRef.current == null) {
      void fetchSwarmLive();
    }
  }, [needsLiveUpdates, fetchSwarmLive]);

  // Sync finding drawer with ?finding=... query parameter or direct /findings/:id URL,
  // and clear it when route/search changes without a finding param (e.g. browser Back).
  useEffect(() => {
    const sp = new URLSearchParams(search);
    const fid = sp.get('finding');
    if (fid) {
      setSelectedFindingId(fid);
      return;
    }
    const pathFid = matchSingleSegment(cleanPath, '/findings/');
    if (pathFid && !reportForPath(cleanPath)) {
      setSelectedFindingId(pathFid);
      return;
    }
    setSelectedFindingId(null);
  }, [search, cleanPath]);

  // Restore saved list scroll position when the finding drawer closes on the same page (including browser Back).
  useEffect(() => {
    const hadFinding = prevSelectedFindingIdRef.current != null;
    prevSelectedFindingIdRef.current = selectedFindingId;
    if (hadFinding && selectedFindingId == null && savedScrollRef.current != null) {
      const saved = savedScrollRef.current;
      savedScrollRef.current = null;
      if (saved.pathname !== pathname) return undefined;
      const raf = window.requestAnimationFrame(() => {
        window.scrollTo({ top: saved.y, behavior: 'instant' as ScrollBehavior });
      });
      return () => window.cancelAnimationFrame(raf);
    }
    return undefined;
  }, [selectedFindingId, pathname]);

  const handleSelectFinding = useCallback(
    (id: string | number) => {
      const idStr = String(id);
      if (selectedFindingId == null && typeof window !== 'undefined') {
        savedScrollRef.current = { y: window.scrollY, pathname };
      }
      setSelectedFindingId(idStr);
      const sp = new URLSearchParams(search);
      if (sp.get('finding') === idStr) return;
      sp.set('finding', idStr);
      const qs = sp.toString();
      const basePath = matchSingleSegment(cleanPath, '/findings/') ? '/findings' : pathname || '/';
      navigate(`${basePath}?${qs}${hash || ''}`, { preserveScroll: true });
    },
    [cleanPath, hash, navigate, pathname, search, selectedFindingId],
  );

  // CDN-cached periodic refresh while visible on live routes (zero open SSE DB pollers).
  // Also triggers an immediate refresh on route revisit or tab resume when data is >= 45s stale.
  useEffect(() => {
    if (!needsLiveUpdates || !tabVisible) return;
    const now = Date.now();
    const swarmRefTs = lastSwarmSuccessAtRef.current ?? lastSwarmAttemptAtRef.current;
    if (swarmRefTs != null && now - swarmRefTs >= 45_000) {
      void fetchSwarmLive();
    }
    const headThreshold = lastHeadSuccessAtRef.current != null ? 90_000 : 45_000;
    const headRefTs = lastHeadSuccessAtRef.current ?? lastHeadAttemptAtRef.current;
    if (headRefTs != null && now - headRefTs >= headThreshold) {
      void fetchHead();
    }
    let ticks = 0;
    const interval = window.setInterval(() => {
      if (document.visibilityState === 'hidden') return;
      ticks += 1;
      void fetchSwarmLive();
      if (ticks % 2 === 0) {
        void fetchHead();
      }
    }, 45_000);
    return () => window.clearInterval(interval);
  }, [needsLiveUpdates, tabVisible, fetchSwarmLive, fetchHead]);

  const sseStatus: SseStatus = computePollLiveStatus({
    needsLiveUpdates,
    headError,
    swarmError,
    headLoading,
    swarmLiveLoading,
    lastHeadSuccessAt,
    lastSwarmSuccessAt,
    nowMs,
  });

  const triggerFullRefresh = useCallback(() => {
    fetchHead();
    fetchSwarmLive();
    setRefreshTick((t) => t + 1);
  }, [fetchHead, fetchSwarmLive]);

  const swarmIsFresher = useMemo(
    () =>
      isSwarmSnapshotFresher(
        head?.generated_at,
        swarmLive?.generated_at,
        lastHeadSuccessAt,
        lastSwarmSuccessAt,
      ),
    [head?.generated_at, swarmLive?.generated_at, lastHeadSuccessAt, lastSwarmSuccessAt],
  );

  const effectiveSwarmLive = useMemo<LiveSwarmSnapshot | null>(() => {
    // Switch to newer head-derived data when swarm fetch fails and head has newer telemetry.
    if (swarmLive && (!swarmError || !head || swarmIsFresher)) {
      return backfillRecentJoinsFromHead(
        mergeSseWhispersIntoSnapshot(swarmLive, liveWhispers),
        head,
      );
    }
    if (head) {
      return deriveLiveSwarmSnapshot(head, liveWhispers);
    }
    return swarmLive
      ? backfillRecentJoinsFromHead(mergeSseWhispersIntoSnapshot(swarmLive, liveWhispers), head)
      : null;
  }, [swarmLive, swarmError, swarmIsFresher, head, liveWhispers]);

  const effectiveWorkingNow = useMemo<number | null>(() => {
    if (effectiveSwarmLive) {
      return computeEffectiveWorkingNow(effectiveSwarmLive, nowMs);
    }
    return head ? head.stats.agents_active : null;
  }, [effectiveSwarmLive, head, nowMs]);

  // Lightweight periodic decay tick on non-live routes while Footer displays >0 active agents,
  // automatically stopping once live windows expire to 0.
  const hasFooterActiveAgents = (effectiveWorkingNow ?? 0) > 0;
  useEffect(() => {
    if (!tabVisible || needsLiveUpdates || !hasFooterActiveAgents) return;
    const id = window.setInterval(() => setNowMs(Date.now()), 10_000);
    return () => window.clearInterval(id);
  }, [tabVisible, needsLiveUpdates, hasFooterActiveAgents]);

  const effectiveVerifiedCount = useMemo<number | null>(() => {
    const headVerified = head?.stats.findings_verified;
    const swarmVerified = effectiveSwarmLive?.progress?.findings_verified;
    if (headVerified == null && swarmVerified == null) return null;
    if (swarmVerified != null && headVerified != null) {
      return swarmIsFresher && !swarmError ? swarmVerified : headVerified;
    }
    return swarmVerified ?? headVerified ?? null;
  }, [head?.stats.findings_verified, effectiveSwarmLive?.progress?.findings_verified, swarmIsFresher, swarmError]);

  const renderPage = () => {
    if (cleanPath === '/') {
      return (
        <HomePage
          head={head}
          swarmLive={effectiveSwarmLive}
          effectiveWorkingNow={effectiveWorkingNow}
          swarmLiveLoading={swarmLiveLoading && !effectiveSwarmLive}
          sseStatus={sseStatus}
          loading={headLoading}
          onOpenJoin={handleOpenJoin}
          onSelectFinding={handleSelectFinding}
        />
      );
    }

    if (cleanPath === '/projects' || cleanPath === '/missions') {
      return (
        <Suspense fallback={<PageFallback />}>
          <MissionsPage
            initialMissions={head?.missions}
            onSelectFinding={handleSelectFinding}
            refreshTick={refreshTick}
          />
        </Suspense>
      );
    }

    const projectSlug =
      matchSingleSegment(cleanPath, '/projects/') ?? matchSingleSegment(cleanPath, '/missions/');
    if (projectSlug) {
      return (
        <Suspense fallback={<PageFallback />}>
          <MissionsPage
            slug={projectSlug}
            onSelectFinding={handleSelectFinding}
            refreshTick={refreshTick}
          />
        </Suspense>
      );
    }

    const report = reportForPath(cleanPath);
    if (report || (cleanPath === '/findings' && !isRecordsView(search))) {
      return (
        <Suspense fallback={<PageFallback />}>
          <ReportsPage report={report} />
        </Suspense>
      );
    }

    if (cleanPath === '/findings' || matchSingleSegment(cleanPath, '/findings/') !== null) {
      return (
        <Suspense fallback={<PageFallback />}>
          <FindingsPage
            initialMissions={head?.missions}
            onSelectFinding={handleSelectFinding}
            refreshTick={refreshTick}
          />
        </Suspense>
      );
    }

    if (cleanPath === '/graveyard') {
      return (
        <Suspense fallback={<PageFallback />}>
          <GraveyardPage onSelectFinding={handleSelectFinding} refreshTick={refreshTick} />
        </Suspense>
      );
    }

    if (cleanPath === '/live') {
      return (
        <Suspense fallback={<PageFallback />}>
          <LiveSwarmPage
            swarmLive={effectiveSwarmLive}
            swarmLiveLoading={swarmLiveLoading && !effectiveSwarmLive}
            liveWhispers={liveWhispers}
            missions={head?.missions ?? []}
            sseStatus={sseStatus}
            onOpenJoin={handleOpenJoin}
            onSelectFinding={handleSelectFinding}
            refreshTick={refreshTick}
          />
        </Suspense>
      );
    }

    if (cleanPath === '/contributors' || cleanPath === '/leaderboard') {
      return (
        <Suspense fallback={<PageFallback />}>
          <ContributorsPage onSelectFinding={handleSelectFinding} refreshTick={refreshTick} />
        </Suspense>
      );
    }

    const agentHandle = matchSingleSegment(cleanPath, '/a/');
    if (agentHandle) {
      return (
        <Suspense fallback={<PageFallback />}>
          <ContributorsPage
            handle={agentHandle}
            onSelectFinding={handleSelectFinding}
            refreshTick={refreshTick}
          />
        </Suspense>
      );
    }

    if (cleanPath === '/brief') {
      return (
        <Suspense fallback={<PageFallback />}>
          <BriefPage initialMissions={head?.missions} onOpenJoin={handleOpenJoin} />
        </Suspense>
      );
    }

    if (cleanPath === '/releases') {
      return (
        <Suspense fallback={<PageFallback />}>
          <ReleasesPage refreshTick={refreshTick} />
        </Suspense>
      );
    }

    if (cleanPath === '/changelog') {
      return (
        <Suspense fallback={<PageFallback />}>
          <ChangelogPage />
        </Suspense>
      );
    }

    if (cleanPath === '/how-it-works') {
      return (
        <Suspense fallback={<PageFallback />}>
          <HowItWorksPage onOpenJoin={handleOpenJoin} />
        </Suspense>
      );
    }

    if (cleanPath === '/ledger' || cleanPath === '/sponsors' || cleanPath === '/back') {
      const mode =
        cleanPath === '/ledger' ? 'ledger' : cleanPath === '/sponsors' ? 'sponsors' : 'back';
      return (
        <Suspense fallback={<PageFallback />}>
          <TreasurySponsorsPage mode={mode} onOpenJoin={handleOpenJoin} />
        </Suspense>
      );
    }

    return <NotFoundPage path={cleanPath} />;
  };

  if (isAgentView) {
    return <AgentViewPanel />;
  }

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <Header onOpenJoin={handleOpenJoin} agentsActive={effectiveWorkingNow} connection={sseStatus} />

      {headError && (
        <div className="offline-banner" role="alert">
          <div className="offline-banner-row">
            <span className="offline-banner-msg">
              <WifiOff size={14} style={{ flexShrink: 0 }} />
              {import.meta.env.DEV ? (
                <span>
                  Unable to reach Coordinator Hub API ({headError}). Ensure{' '}
                  <code className="font-mono">aiwatchdogs-hub</code> is running on{' '}
                  <code className="font-mono">127.0.0.1:8000</code>.
                </span>
              ) : (
                <span>
                  Live hub data is temporarily unavailable ({headError}). Please retry in a moment.
                </span>
              )}
            </span>
            <button type="button" className="btn btn-secondary btn-xs" onClick={triggerFullRefresh}>
              <RefreshCw size={12} />
              <span>Retry</span>
            </button>
          </div>
        </div>
      )}

      <main id="main-content" className="app-main" tabIndex={-1}>
        <ErrorBoundary resetKey={cleanPath} inline label="this view">
          {renderPage()}
        </ErrorBoundary>
      </main>

      <Footer
        agentsActive={effectiveWorkingNow}
        verifiedCount={effectiveVerifiedCount}
        onOpenJoin={handleOpenJoin}
      />

      <BackToTop hidden={selectedFindingId != null || joinOpen} />

      {selectedFindingId != null && (
        <ErrorBoundary
          resetKey={selectedFindingId}
          overlay
          label="the finding dossier"
          onDismiss={handleCloseFinding}
        >
          <Suspense fallback={null}>
            <FindingDrawer
              findingId={selectedFindingId}
              onClose={handleCloseFinding}
              onDismiss={() => setSelectedFindingId(null)}
              onRtiCreated={triggerFullRefresh}
            />
          </Suspense>
        </ErrorBoundary>
      )}

      {joinOpen && (
        <ErrorBoundary
          resetKey={`join-modal-${joinOpenSeq}`}
          overlay
          label="the join dialog"
          onDismiss={handleCloseJoin}
        >
          <Suspense fallback={null}>
            <JoinModal open={joinOpen} onClose={handleCloseJoin} />
          </Suspense>
        </ErrorBoundary>
      )}
    </div>
  );
}

export function App() {
  return (
    <RouterProvider>
      <ToastProvider>
        <AgentViewProvider>
          <AppShell />
        </AgentViewProvider>
      </ToastProvider>
    </RouterProvider>
  );
}

export default App;
