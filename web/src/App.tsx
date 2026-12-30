import { RefreshCw, WifiOff } from 'lucide-react';
import { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react';
import { api } from './api/client';
import { AgentViewPanel, AgentViewProvider, useAgentView } from './components/AgentView';
import { BackToTop } from './components/BackToTop';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Footer } from './components/Footer';
import { Header } from './components/Header';
import { ToastProvider } from './components/Toast';
import { HomePage } from './pages/HomePage';
import { NotFoundPage } from './pages/NotFoundPage';
import { initAnalytics } from './lib/analytics';
import { isRecordsView, reportForPath } from './lib/reports';
import { routeToMarkdownPath } from './lib/webmcp';
import { RouterProvider, useRouter } from './router';
import type { HeadData } from './types';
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
const ContributorsPage = lazy(() =>
  import('./pages/ContributorsPage').then((m) => ({ default: m.ContributorsPage })),
);
const HowItWorksPage = lazy(() =>
  import('./pages/HowItWorksPage').then((m) => ({ default: m.HowItWorksPage })),
);
const GetInvolvedPage = lazy(() =>
  import('./pages/GetInvolvedPage').then((m) => ({ default: m.GetInvolvedPage })),
);
const SupportPage = lazy(() =>
  import('./pages/SupportPage').then((m) => ({ default: m.SupportPage })),
);
const FindingDrawer = lazy(() =>
  import('./components/FindingDrawer').then((m) => ({ default: m.FindingDrawer })),
);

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

/** Retired pages. The hub redirects these too; this covers in-app and cached links. */
export const RETIRED_ROUTES: Readonly<Record<string, string>> = {
  '/live': '/',
  '/contributors': '/how-it-works',
  '/leaderboard': '/how-it-works',
  '/ledger': '/back',
  '/sponsors': '/back',
};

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
  if (cleanPath === '/graveyard') return `Withdrawn and disputed findings — ${siteSuffix}`;
  const handle = matchSingleSegment(cleanPath, '/a/');
  if (handle) return `@${handle} — Contributors — ${siteSuffix}`;
  if (cleanPath === '/brief') return `Brief — ${siteSuffix}`;
  if (cleanPath === '/releases') return `Releases — ${siteSuffix}`;
  if (cleanPath === '/changelog') return `Changelog — ${siteSuffix}`;
  if (cleanPath === '/how-it-works') return `How It Works — ${siteSuffix}`;
  if (cleanPath === '/get-involved') return `Get involved — ${siteSuffix}`;
  if (cleanPath === '/back') return `Support ${siteSuffix}`;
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
  if (cleanPath === '/get-involved') {
    return 'List an audit, file an RTI from a verified finding, report a mistake or support AI Watchdogs India.';
  }
  if (cleanPath === '/back') {
    return 'Support AI Watchdogs India by donating to the Centre for Liberty.';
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

  const isHome = cleanPath === '/';
  const retiredTarget = RETIRED_ROUTES[cleanPath];

  useEffect(() => {
    if (retiredTarget) navigate(retiredTarget, { replace: true });
  }, [retiredTarget, navigate]);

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
  const [refreshTick, setRefreshTick] = useState(0);
  const [tabVisible, setTabVisible] = useState(() =>
    typeof document === 'undefined' ? true : document.visibilityState !== 'hidden',
  );

  const [selectedFindingId, setSelectedFindingId] = useState<string | number | null>(null);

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
  const headAbortRef = useRef<AbortController | null>(null);
  const lastHeadSuccessAtRef = useRef<number | null>(null);
  const lastHeadAttemptAtRef = useRef<number | null>(null);
  const savedScrollRef = useRef<{ y: number; pathname: string } | null>(null);
  const prevSelectedFindingIdRef = useRef<string | number | null>(null);

  useEffect(() => {
    const onVis = () => setTabVisible(document.visibilityState !== 'hidden');
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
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
      lastHeadSuccessAtRef.current = Date.now();
      setHead(data);
      setHeadError(null);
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
    };
  }, []);

  // Initial head load once on mount.
  useEffect(() => {
    fetchHead();
  }, [fetchHead]);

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

  // Refresh the homepage's findings while it is visible, and at once when the data is stale.
  useEffect(() => {
    if (!isHome || !tabVisible) return;
    const lastTs = lastHeadSuccessAtRef.current ?? lastHeadAttemptAtRef.current;
    if (lastTs != null && Date.now() - lastTs >= 90_000) {
      void fetchHead();
    }
    const interval = window.setInterval(() => {
      if (document.visibilityState !== 'hidden') void fetchHead();
    }, 90_000);
    return () => window.clearInterval(interval);
  }, [isHome, tabVisible, fetchHead]);

  const triggerFullRefresh = useCallback(() => {
    fetchHead();
    setRefreshTick((t) => t + 1);
  }, [fetchHead]);

  const renderPage = () => {
    if (cleanPath === '/') {
      return (
        <HomePage
          head={head}
          loading={headLoading}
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
          <BriefPage initialMissions={head?.missions} />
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
          <HowItWorksPage />
        </Suspense>
      );
    }

    if (cleanPath === '/get-involved') {
      return (
        <Suspense fallback={<PageFallback />}>
          <GetInvolvedPage />
        </Suspense>
      );
    }

    if (cleanPath === '/back') {
      return (
        <Suspense fallback={<PageFallback />}>
          <SupportPage />
        </Suspense>
      );
    }

    if (retiredTarget) return <PageFallback />;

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
      <Header />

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

      <Footer verifiedCount={head?.stats.findings_verified ?? null} />

      <BackToTop hidden={selectedFindingId != null} />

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
