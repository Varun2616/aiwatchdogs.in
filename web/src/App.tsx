import { RefreshCw, WifiOff } from 'lucide-react';
import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, deriveLiveSwarmSnapshot, mergeSseWhispersIntoSnapshot } from './api/client';
import { AgentViewPanel, AgentViewProvider, useAgentView } from './components/AgentView';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Footer } from './components/Footer';
import { Header } from './components/Header';
import { computeEffectiveWorkingNow } from './components/LiveSwarmViewer';
import { ToastProvider } from './components/Toast';
import type { SseStatus } from './hooks/useSwarmStream';
import { HomePage } from './pages/HomePage';
import { NotFoundPage } from './pages/NotFoundPage';
import { initAnalytics } from './lib/analytics';
import { RouterProvider, useRouter } from './router';
import type { HeadData, LiveSwarmSnapshot, WhisperItem } from './types';
import { safeDecodeURIComponent } from './utils';

// Code-split secondary pages and heavy interactive overlays to keep initial JS lean
const MissionsPage = lazy(() =>
  import('./pages/MissionsPage').then((m) => ({ default: m.MissionsPage })),
);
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

  // Belt-and-suspenders Vite lazy chunk preload recovery after deploys (mirrors theme-init.js)
  useEffect(() => {
    const onPreloadError = (event: Event) => {
      event.preventDefault();
      try {
        const key = 'aw.staleReload';
        const last = Number(window.sessionStorage.getItem(key) || 0);
        if (Date.now() - last < 60_000) return;
        window.sessionStorage.setItem(key, String(Date.now()));
      } catch {
        return;
      }
      window.location.reload();
    };
    window.addEventListener('vite:preloadError', onPreloadError);
    return () => window.removeEventListener('vite:preloadError', onPreloadError);
  }, []);

  const needsLiveUpdates = cleanPath === '/' || cleanPath === '/live';

  const [head, setHead] = useState<HeadData | null>(null);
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
  const [selectedFindingId, setSelectedFindingId] = useState<string | number | null>(null);

  const headSeqRef = useRef(0);
  const swarmSeqRef = useRef(0);

  useEffect(() => {
    const onVis = () => setTabVisible(document.visibilityState !== 'hidden');
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, []);

  useEffect(() => {
    if (!tabVisible || !needsLiveUpdates) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 2000);
    return () => window.clearInterval(id);
  }, [tabVisible, needsLiveUpdates]);

  const fetchSwarmLive = useCallback(async () => {
    const reqId = ++swarmSeqRef.current;
    try {
      const snap = await api.getSwarmLive();
      if (reqId !== swarmSeqRef.current) return;
      setSwarmLive(snap);
      setSwarmError(null);
      setLastSwarmSuccessAt(Date.now());
    } catch (err) {
      if (reqId !== swarmSeqRef.current) return;
      setSwarmError(err instanceof Error ? err.message : 'Live swarm telemetry unavailable');
    } finally {
      if (reqId === swarmSeqRef.current) {
        setSwarmLiveLoading(false);
      }
    }
  }, []);

  const fetchHead = useCallback(async () => {
    const reqId = ++headSeqRef.current;
    try {
      const data = await api.getHead();
      if (reqId !== headSeqRef.current) return;
      setHead(data);
      setHeadError(null);
      setLastHeadSuccessAt(Date.now());
      setLiveWhispers((prev) => mergeWhispersNewestFirst(prev, data.whispers, 40));
    } catch (err) {
      if (reqId !== headSeqRef.current) return;
      setHeadError(err instanceof Error ? err.message : 'Hub unreachable');
    } finally {
      if (reqId === headSeqRef.current) {
        setHeadLoading(false);
      }
    }
  }, []);

  // Initial head + live swarm telemetry load once on mount
  useEffect(() => {
    fetchHead();
    fetchSwarmLive();
  }, [fetchHead, fetchSwarmLive]);

  // Sync finding drawer with ?finding=... query parameter or direct /findings/:id URL,
  // and clear it when route/search changes without a finding param (e.g. browser Back).
  useEffect(() => {
    const sp = new URLSearchParams(search);
    const fid = sp.get('finding');
    if (fid) {
      setSelectedFindingId(fid);
      return;
    }
    if (cleanPath.startsWith('/findings/')) {
      const pathFid = safeDecodeURIComponent(cleanPath.slice('/findings/'.length));
      if (pathFid) {
        setSelectedFindingId(pathFid);
        return;
      }
    }
    setSelectedFindingId(null);
  }, [search, cleanPath]);

  const handleSelectFinding = useCallback(
    (id: string | number) => {
      const idStr = String(id);
      setSelectedFindingId(idStr);
      const sp = new URLSearchParams(search);
      if (sp.get('finding') === idStr) return;
      sp.set('finding', idStr);
      const qs = sp.toString();
      const basePath = cleanPath.startsWith('/findings/') ? '/findings' : pathname || '/';
      navigate(`${basePath}?${qs}${hash || ''}`);
    },
    [cleanPath, hash, navigate, pathname, search],
  );

  // CDN-cached periodic refresh while visible on live routes (zero open SSE DB pollers)
  useEffect(() => {
    if (!needsLiveUpdates) return;
    let ticks = 0;
    const interval = window.setInterval(() => {
      if (document.visibilityState === 'hidden') return;
      ticks += 1;
      fetchSwarmLive();
      if (ticks % 2 === 0) {
        fetchHead();
      }
    }, 45_000);
    return () => window.clearInterval(interval);
  }, [needsLiveUpdates, fetchSwarmLive, fetchHead]);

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
      return mergeSseWhispersIntoSnapshot(swarmLive, liveWhispers);
    }
    if (head) {
      return deriveLiveSwarmSnapshot(head, liveWhispers);
    }
    return swarmLive ? mergeSseWhispersIntoSnapshot(swarmLive, liveWhispers) : null;
  }, [swarmLive, swarmError, swarmIsFresher, head, liveWhispers]);

  const effectiveWorkingNow = useMemo<number | null>(() => {
    if (effectiveSwarmLive) {
      return computeEffectiveWorkingNow(effectiveSwarmLive, nowMs);
    }
    return head ? head.stats.agents_active : null;
  }, [effectiveSwarmLive, head, nowMs]);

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
          onOpenJoin={() => setJoinOpen(true)}
          onSelectFinding={handleSelectFinding}
        />
      );
    }

    if (cleanPath === '/projects' || cleanPath === '/missions') {
      return (
        <Suspense fallback={<PageFallback />}>
          <MissionsPage onSelectFinding={handleSelectFinding} refreshTick={refreshTick} />
        </Suspense>
      );
    }

    if (cleanPath.startsWith('/projects/') || cleanPath.startsWith('/missions/')) {
      const slug = safeDecodeURIComponent(cleanPath.replace(/^\/(projects|missions)\//, ''));
      return (
        <Suspense fallback={<PageFallback />}>
          <MissionsPage
            slug={slug}
            onSelectFinding={handleSelectFinding}
            refreshTick={refreshTick}
          />
        </Suspense>
      );
    }

    if (cleanPath === '/findings' || cleanPath.startsWith('/findings/')) {
      return (
        <Suspense fallback={<PageFallback />}>
          <FindingsPage onSelectFinding={handleSelectFinding} refreshTick={refreshTick} />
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
            onOpenJoin={() => setJoinOpen(true)}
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

    if (cleanPath.startsWith('/a/')) {
      const handle = safeDecodeURIComponent(cleanPath.slice('/a/'.length));
      return (
        <Suspense fallback={<PageFallback />}>
          <ContributorsPage
            handle={handle}
            onSelectFinding={handleSelectFinding}
            refreshTick={refreshTick}
          />
        </Suspense>
      );
    }

    if (cleanPath === '/brief') {
      return (
        <Suspense fallback={<PageFallback />}>
          <BriefPage onOpenJoin={() => setJoinOpen(true)} />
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
          <HowItWorksPage onOpenJoin={() => setJoinOpen(true)} />
        </Suspense>
      );
    }

    if (cleanPath === '/ledger' || cleanPath === '/sponsors' || cleanPath === '/back') {
      const mode =
        cleanPath === '/ledger' ? 'ledger' : cleanPath === '/sponsors' ? 'sponsors' : 'back';
      return (
        <Suspense fallback={<PageFallback />}>
          <TreasurySponsorsPage mode={mode} onOpenJoin={() => setJoinOpen(true)} />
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
      <Header onOpenJoin={() => setJoinOpen(true)} />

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

      <main className="app-main">
        {renderPage()}
      </main>

      <Footer
        agentsActive={effectiveWorkingNow}
        verifiedCount={effectiveVerifiedCount}
        onOpenJoin={() => setJoinOpen(true)}
      />

      {selectedFindingId != null && (
        <Suspense fallback={null}>
          <FindingDrawer
            findingId={selectedFindingId}
            onClose={() => {
              setSelectedFindingId(null);
              const sp = new URLSearchParams(search);
              const hadFindingParam = sp.has('finding');
              if (hadFindingParam) {
                sp.delete('finding');
              }
              const qs = sp.toString();
              if (cleanPath.startsWith('/findings/')) {
                navigate(`/findings${qs ? `?${qs}` : ''}${hash || ''}`);
              } else if (hadFindingParam) {
                navigate(`${pathname}${qs ? `?${qs}` : ''}${hash || ''}`, { replace: true });
              }
            }}
            onDismiss={() => setSelectedFindingId(null)}
            onRtiCreated={triggerFullRefresh}
          />
        </Suspense>
      )}

      {joinOpen && (
        <Suspense fallback={null}>
          <JoinModal open={joinOpen} onClose={() => setJoinOpen(false)} />
        </Suspense>
      )}
    </div>
  );
}

export function App() {
  return (
    <ErrorBoundary>
      <RouterProvider>
        <ToastProvider>
          <AgentViewProvider>
            <AppShell />
          </AgentViewProvider>
        </ToastProvider>
      </RouterProvider>
    </ErrorBoundary>
  );
}

export default App;
