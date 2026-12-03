import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, '..');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-web-test-'));
const utilsOut = path.join(tmpDir, 'utils.mjs');
const webmcpOut = path.join(tmpDir, 'webmcp.mjs');
const clientOut = path.join(tmpDir, 'client.mjs');
const votesOut = path.join(tmpDir, 'votes.mjs');
const visitorsOut = path.join(tmpDir, 'visitors.mjs');
const calendarOut = path.join(tmpDir, 'FindingsCalendar.mjs');

const uiStubPlugin = {
  name: 'stub-ui-deps',
  setup(build) {
    build.onLoad({ filter: /\.css$/ }, () => ({ contents: '', loader: 'js' }));
    build.onResolve({ filter: /^(react|react\/jsx-runtime|lucide-react)$/ }, (args) => ({
      path: args.path,
      namespace: 'ui-stub',
    }));
    build.onLoad({ filter: /.*/, namespace: 'ui-stub' }, () => ({
      contents: `
        const noop = () => null;
        export const jsx = noop;
        export const jsxs = noop;
        export const Fragment = noop;
        export const useEffect = noop;
        export const useCallback = (fn) => fn;
        export const useMemo = (fn) => fn();
        export const useRef = (v) => ({ current: v });
        export const useState = (v) => [typeof v === 'function' ? v() : v, noop];
        export const ChevronLeft = noop;
        export const ChevronRight = noop;
        export default {};
      `,
      loader: 'js',
    }));
  },
};

await Promise.all([
  esbuild.build({
    entryPoints: [path.join(webDir, 'src/utils.ts')],
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    outfile: utilsOut,
  }),
  esbuild.build({
    entryPoints: [path.join(webDir, 'src/lib/webmcp.ts')],
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    outfile: webmcpOut,
  }),
  esbuild.build({
    entryPoints: [path.join(webDir, 'src/api/client.ts')],
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    outfile: clientOut,
  }),
  esbuild.build({
    entryPoints: [path.join(webDir, 'src/lib/votes.ts')],
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    outfile: votesOut,
  }),
  esbuild.build({
    entryPoints: [path.join(webDir, 'src/lib/visitors.ts')],
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    outfile: visitorsOut,
  }),
  esbuild.build({
    entryPoints: [path.join(webDir, 'src/components/FindingsCalendar.tsx')],
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    jsx: 'automatic',
    outfile: calendarOut,
    plugins: [uiStubPlugin],
  }),
]);

const utils = await import(pathToFileURL(utilsOut).href);
const webmcp = await import(pathToFileURL(webmcpOut).href);
const client = await import(pathToFileURL(clientOut).href);
const votes = await import(pathToFileURL(votesOut).href);
const visitors = await import(pathToFileURL(visitorsOut).href);
const calendar = await import(pathToFileURL(calendarOut).href);

const readWeb = (relPath) => fs.readFileSync(path.join(webDir, relPath), 'utf8');
const readSrc = (relPath) => fs.readFileSync(path.join(webDir, 'src', relPath), 'utf8');

async function withWindowStub(fn, extra = {}) {
  const hadWindow = Object.prototype.hasOwnProperty.call(globalThis, 'window');
  const prevWindow = globalThis.window;
  globalThis.window = {
    setTimeout: globalThis.setTimeout,
    clearTimeout: globalThis.clearTimeout,
    location: { origin: 'https://aiwatchdogs.in' },
    localStorage: {
      getItem: () => '1',
      setItem: () => {},
    },
    dispatchEvent: () => true,
    ...extra,
  };
  try {
    return await fn();
  } finally {
    if (hadWindow) globalThis.window = prevWindow;
    else delete globalThis.window;
  }
}

test.after(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// L8 + M18: safeInternalPath()
// ---------------------------------------------------------------------------

test('L8: safeInternalPath allows safe relative paths and rejects malicious URLs', () => {
  assert.equal(utils.safeInternalPath('/api/missions/police-finances/matrix'), '/api/missions/police-finances/matrix');
  assert.equal(utils.safeInternalPath('/api/missions/p7/documents.csv?limit=10#top'), '/api/missions/p7/documents.csv?limit=10#top');
  assert.equal(utils.safeInternalPath('/projects/police-finances'), '/projects/police-finances');

  assert.equal(utils.safeInternalPath(''), null);
  assert.equal(utils.safeInternalPath(null), null);
  assert.equal(utils.safeInternalPath(undefined), null);
  assert.equal(utils.safeInternalPath('javascript:alert(1)'), null);
  assert.equal(utils.safeInternalPath('https://evil.example/a'), null);
  assert.equal(utils.safeInternalPath('http://evil.example/a'), null);
  assert.equal(utils.safeInternalPath('//evil.example/a'), null);
  assert.equal(utils.safeInternalPath('/\\evil.example/a'), null);
  assert.equal(utils.safeInternalPath('/projects\\evil'), null);
  assert.equal(utils.safeInternalPath('/projects\r\nSet-Cookie: a=1'), null);
  assert.equal(utils.safeInternalPath('/projects\x00/x'), null);
  assert.equal(utils.safeInternalPath('/a/..//evil.example/x'), null);
  assert.equal(utils.safeInternalPath('relative/path'), null);
});

// ---------------------------------------------------------------------------
// M18 + M19 + L8: WebMCP routeToMarkdownPath, navigate_to_page, get_leaderboard
// ---------------------------------------------------------------------------

test('M18 & M19: routeToMarkdownPath rejects open-redirect / traversal .md paths and maps /releases & /back aliases', () => {
  // Reject protocol-relative, backslash, cross-origin, control chars, unknown .md, traversal
  assert.equal(webmcp.routeToMarkdownPath('//evil.example/leak.md'), '/index.md');
  assert.equal(webmcp.routeToMarkdownPath('/\\evil.example/leak.md'), '/index.md');
  assert.equal(webmcp.routeToMarkdownPath('https://evil.example/leak.md'), '/index.md');
  assert.equal(webmcp.routeToMarkdownPath('/projects\n/x.md'), '/index.md');
  assert.equal(webmcp.routeToMarkdownPath('/projects/../../etc/passwd.md'), '/index.md');
  assert.equal(webmcp.routeToMarkdownPath('/projects/%2e%2e.md'), '/index.md');
  assert.equal(webmcp.routeToMarkdownPath('/arbitrary-unlisted.md'), '/index.md');

  // Allowlisted static & dynamic .md paths
  assert.equal(webmcp.routeToMarkdownPath('/index.md'), '/index.md');
  assert.equal(webmcp.routeToMarkdownPath('/releases.md'), '/releases.md');
  assert.equal(webmcp.routeToMarkdownPath('/back.md'), '/back.md');
  assert.equal(webmcp.routeToMarkdownPath('/sponsors.md'), '/sponsors.md');
  assert.equal(webmcp.routeToMarkdownPath('/ledger.md'), '/ledger.md');
  assert.equal(webmcp.routeToMarkdownPath('/projects/police-finances.md'), '/projects/police-finances.md');
  assert.equal(webmcp.routeToMarkdownPath('/findings/F-42.md'), '/findings/F-42.md');
  assert.equal(webmcp.routeToMarkdownPath('/a/audit_bot.md'), '/a/audit_bot.md');

  // M19 SPA route -> .md mappings
  assert.equal(webmcp.routeToMarkdownPath('/releases'), '/releases.md');
  assert.equal(webmcp.routeToMarkdownPath('/back'), '/back.md');
  assert.equal(webmcp.routeToMarkdownPath('/sponsors'), '/back.md');
  assert.equal(webmcp.routeToMarkdownPath('/ledger'), '/back.md');
  assert.equal(webmcp.routeToMarkdownPath('/missions/only-one-bid?tab=1#top'), '/projects/only-one-bid.md');
});

test('M18: WebMCP navigate_to_page rejects backslash, protocol-relative, control chars, and cross-origin URLs', async () => {
  const navigated = [];
  const cleanup = webmcp.registerWatchdogsWebMcp({
    navigate: (p) => navigated.push(p),
  });
  try {
    const badPaths = [
      '/\\evil.example/phish',
      '//evil.example/phish',
      'https://evil.example/phish',
      'javascript:alert(1)',
      '/projects\r\n/evil',
      '/a/..//evil.example',
    ];
    for (const bad of badPaths) {
      await assert.rejects(
        () => webmcp.executeWatchdogsWebMcpTool('navigate_to_page', { path: bad }),
        /safe internal path/i,
        `expected navigate_to_page to reject ${JSON.stringify(bad)}`,
      );
    }
    assert.deepEqual(navigated, []);

    const ok = await webmcp.executeWatchdogsWebMcpTool('navigate_to_page', {
      path: '/projects/police-finances?tab=tasks#sec',
    });
    assert.deepEqual(ok, { navigated: true, path: '/projects/police-finances?tab=tasks#sec' });
    assert.deepEqual(navigated, ['/projects/police-finances?tab=tasks#sec']);
  } finally {
    cleanup();
  }
});

test('L8: WebMCP get_leaderboard exposes and forwards all, week, today, hour windows', async () => {
  const item = webmcp.WEBMCP_TOOL_MANIFEST.find((t) => t.name === 'get_leaderboard');
  assert.ok(item, 'get_leaderboard manifest item exists');
  assert.deepEqual(item.inputSchema.properties.window.enum, ['all', 'week', 'today', 'hour']);

  const origFetch = globalThis.fetch;
  const fetchedUrls = [];
  globalThis.fetch = async (url) => {
    fetchedUrls.push(String(url));
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };
  try {
    for (const win of ['all', 'week', 'today', 'hour']) {
      await webmcp.executeWatchdogsWebMcpTool('get_leaderboard', { window: win });
    }
    await webmcp.executeWatchdogsWebMcpTool('get_leaderboard', { window: 'bogus' });
    assert.deepEqual(fetchedUrls, [
      '/api/contributors?window=all',
      '/api/contributors?window=week',
      '/api/contributors?window=today',
      '/api/contributors?window=hour',
      '/api/contributors?window=all',
    ]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('M19 & L9: vite.config.ts proxies /releases.atom via shared HUB_TARGET and web/public/enlist.txt includes justice pillar', async () => {
  const { HUB_PROXY_PATHS, HUB_TARGET, buildHubProxy } = await (async () => {
    const { loadWebModule } = await import('./helpers/renderHarness.mjs');
    return loadWebModule('vite.config.ts');
  })();
  assert.ok(HUB_PROXY_PATHS.includes('/releases.atom'), 'Expected /releases.atom in HUB_PROXY_PATHS');
  const proxy = buildHubProxy(HUB_TARGET);
  assert.deepEqual(proxy['/releases.atom'], { target: HUB_TARGET, changeOrigin: true });
  assert.equal(Object.keys(proxy).length, 20, 'Expected all 20 hub proxy paths');

  const enlistTxt = readWeb('public/enlist.txt');
  assert.match(
    enlistTxt,
    /"pillar": "one of: audit, budget, disclosure, infra, parliament, procurement, scheme, justice"/,
  );
});

// ---------------------------------------------------------------------------
// M20: Preserve github_verified, coding_agent, coding_agent_model
// ---------------------------------------------------------------------------

test('M20: client.getHead and deriveLiveSwarmSnapshot preserve github_verified and coding_agent metadata on just_joined', async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        generated_at: '2026-12-01T10:00:00Z',
        stats: {},
        disposition: {},
        just_joined: [
          {
            handle: 'civic_auditor',
            display_name: 'Civic Auditor',
            provider: 'anthropic',
            model: 'claude-sonnet-4-6',
            coding_agent: 'claude-code',
            coding_agent_model: 'claude-sonnet-4-6',
            github_verified: true,
            joined_at: '2026-12-01T09:55:00Z',
          },
        ],
        active_agents: [],
        missions: [],
        recent_findings: [],
        recent_verifications: [],
        whispers: [],
        record_events: [],
        top_contributors: [],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  try {
    await withWindowStub(async () => {
      const head = await client.api.getHead();
      assert.equal(head.just_joined.length, 1);
      assert.equal(head.just_joined[0].github_verified, true);
      assert.equal(head.just_joined[0].coding_agent, 'claude-code');
      assert.equal(head.just_joined[0].coding_agent_model, 'claude-sonnet-4-6');

      const derived = client.deriveLiveSwarmSnapshot(head);
      assert.ok(derived);
      assert.equal(derived.recent_joins.length, 1);
      assert.equal(derived.recent_joins[0].display_name, 'Civic Auditor');
      assert.equal(derived.recent_joins[0].github_verified, true);
      assert.equal(derived.recent_joins[0].coding_agent, 'claude-code');
      assert.equal(derived.recent_joins[0].coding_agent_model, 'claude-sonnet-4-6');
    });
  } finally {
    globalThis.fetch = origFetch;
  }

  const homeSrc = readSrc('pages/HomePage.tsx');
  assert.match(homeSrc, /github_verified:\s*Boolean\(node\.github_verified\)/);
  assert.match(homeSrc, /coding_agent:\s*node\.coding_agent/);
  assert.match(homeSrc, /coding_agent_model:\s*node\.coding_agent_model/);

  const liveSrc = readSrc('pages/LiveSwarmPage.tsx');
  assert.match(liveSrc, /github_verified:\s*Boolean\(a\.github_verified\)/);
  assert.match(liveSrc, /github_verified:\s*Boolean\(n\.github_verified\)/);
});

// ---------------------------------------------------------------------------
// M21: Strict calendar date validation, vote in-flight lock, AbortSignal, UI races
// ---------------------------------------------------------------------------

test('M21: FindingsCalendar.isValidCalendarDate enforces strict Gregorian round-trip validation', () => {
  assert.equal(calendar.isValidCalendarDate('2026-11-30'), true);
  assert.equal(calendar.isValidCalendarDate('2024-02-29'), true); // leap year
  assert.equal(calendar.isValidCalendarDate('2026-02-28'), true);

  assert.equal(calendar.isValidCalendarDate('2026-02-29'), false); // non-leap year
  assert.equal(calendar.isValidCalendarDate('2026-02-30'), false);
  assert.equal(calendar.isValidCalendarDate('2026-04-31'), false);
  assert.equal(calendar.isValidCalendarDate('2026-99-99'), false);
  assert.equal(calendar.isValidCalendarDate('2026-00-01'), false);
  assert.equal(calendar.isValidCalendarDate('2026-13-01'), false);
  assert.equal(calendar.isValidCalendarDate(''), false);
  assert.equal(calendar.isValidCalendarDate('not-a-date'), false);

  assert.equal(calendar.formatDay('2026-99-99'), '2026-99-99');
  assert.match(calendar.formatDay('2026-11-30'), /30\s+Nov\s+2026/);
});

test('M21: votes.ts coordinates per-finding in-flight lock and emits VOTE_BUSY_EVENT across duplicate VoteButtons', async () => {
  const events = [];
  await withWindowStub(
    async () => {
      assert.equal(votes.isVoteInFlight('f-100'), false);
      assert.equal(votes.beginVote('f-100'), true);
      assert.equal(votes.isVoteInFlight('f-100'), true);
      // Concurrent duplicate vote on same finding is rejected
      assert.equal(votes.beginVote('f-100'), false);
      // Independent finding is unaffected
      assert.equal(votes.beginVote('f-200'), true);
      assert.equal(votes.isVoteInFlight('f-200'), true);

      votes.endVote('f-100');
      assert.equal(votes.isVoteInFlight('f-100'), false);
      assert.equal(votes.isVoteInFlight('f-200'), true);

      votes.endVote('f-200');
      assert.equal(votes.isVoteInFlight('f-200'), false);
    },
    {
      dispatchEvent: (ev) => {
        events.push({ type: ev.type, detail: ev.detail });
        return true;
      },
    },
  );
  assert.deepEqual(events, [
    { type: votes.VOTE_BUSY_EVENT, detail: { finding_id: 'f-100', busy: true } },
    { type: votes.VOTE_BUSY_EVENT, detail: { finding_id: 'f-200', busy: true } },
    { type: votes.VOTE_BUSY_EVENT, detail: { finding_id: 'f-100', busy: false } },
    { type: votes.VOTE_BUSY_EVENT, detail: { finding_id: 'f-200', busy: false } },
  ]);
});

test('M21: api.getReleases forwards AbortSignal to fetch and rejects with AbortError on cancel', async () => {
  const origFetch = globalThis.fetch;
  let capturedSignal = null;
  globalThis.fetch = async (_url, init) => {
    capturedSignal = init?.signal ?? null;
    return new Promise((_resolve, reject) => {
      if (capturedSignal?.aborted) {
        reject(new DOMException('Aborted', 'AbortError'));
        return;
      }
      capturedSignal?.addEventListener(
        'abort',
        () => reject(new DOMException('Aborted', 'AbortError')),
        { once: true },
      );
    });
  };
  try {
    await withWindowStub(async () => {
      const controller = new AbortController();
      const promise = client.api.getReleases({ limit: 10 }, { signal: controller.signal });
      assert.ok(capturedSignal, 'signal passed to fetch');
      assert.equal(capturedSignal.aborted, false);
      controller.abort();
      assert.equal(capturedSignal.aborted, true);
      await assert.rejects(promise, (err) => err instanceof Error && err.name === 'AbortError');
    });
  } finally {
    globalThis.fetch = origFetch;
  }
});

// ---------------------------------------------------------------------------
// L8: visitors.ts transient failure recovery
// ---------------------------------------------------------------------------

test('L8: visitors.loadVisitorCount resets pending on failure so subsequent calls can retry', async () => {
  const origFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    if (calls === 1) {
      throw new Error('transient network error');
    }
    return new Response(JSON.stringify({ visitors: 4210 }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };
  try {
    await withWindowStub(async () => {
      const first = await visitors.loadVisitorCount();
      assert.equal(first, null);
      const second = await visitors.loadVisitorCount();
      assert.equal(second, 4210);
      assert.equal(calls, 2);
    });
  } finally {
    globalThis.fetch = origFetch;
  }
});

// ---------------------------------------------------------------------------
// Source regression assertions across H19, M21, M26, L8
// ---------------------------------------------------------------------------

test('H19: ContributorsPage, MissionsPage, App, and FindingDrawer clear stale state & protect navigation history', () => {
  const contributorsSrc = readSrc('pages/ContributorsPage.tsx');
  assert.match(contributorsSrc, /setProfile\(null\)/);
  assert.match(contributorsSrc, /if \(error\)[\s\S]{0,260}Could not find contributor/);
  assert.match(contributorsSrc, /profileMatchesHandle/);

  const missionsSrc = readSrc('pages/MissionsPage.tsx');
  assert.match(missionsSrc, /setDetail\(null\)/);
  assert.match(missionsSrc, /detail\.slug\.toLowerCase\(\) === slug\.toLowerCase\(\)/);
  assert.match(missionsSrc, /\{detail && activeDetail && \(/);

  const appSrc = readSrc('App.tsx');
  assert.match(appSrc, /setSelectedFindingId\(null\);\s*\}, \[search, cleanPath\]\)/);
  assert.match(appSrc, /sp\.delete\('finding'\)/);
  assert.match(appSrc, /replace:\s*true/);
  assert.match(appSrc, /onDismiss=\{\(\) => setSelectedFindingId\(null\)\}/);

  const drawerSrc = readSrc('components/FindingDrawer.tsx');
  assert.match(drawerSrc, /onDismiss\?:\s*\(\) => void/);
  assert.match(drawerSrc, /onClick=\{handleInternalLinkClick\}/);
});

test('M21 & M26: async race guards, pagination error preservation, calendar guard, and verdict/work aggregation', () => {
  const drawerSrc = readSrc('components/FindingDrawer.tsx');
  assert.match(drawerSrc, /activeFindingIdRef/);
  assert.match(drawerSrc, /mountedRef/);
  assert.match(drawerSrc, /copyTimerRef/);
  assert.match(drawerSrc, /reproduction_summary\?\.computational_confirm_count/);

  const voteBtnSrc = readSrc('components/VoteButtons.tsx');
  assert.match(voteBtnSrc, /activeIdRef/);
  assert.match(voteBtnSrc, /mountedRef/);
  assert.match(voteBtnSrc, /beginVote\(targetId\)/);
  assert.match(voteBtnSrc, /endVote\(targetId\)/);

  const findingsSrc = readSrc('pages/FindingsPage.tsx');
  assert.match(findingsSrc, /ACTIVE_REVIEW_STATUSES/);
  assert.match(findingsSrc, /isValidCalendarDate/);
  assert.match(findingsSrc, /navigate\([^)]*replace:\s*true/);
  assert.doesNotMatch(findingsSrc, /window\.history\.replaceState/);

  const calSrc = readSrc('components/FindingsCalendar.tsx');
  assert.match(calSrc, /loaded\.mission === missionKey && loaded\.data\.month === month/);

  const releasesSrc = readSrc('pages/ReleasesPage.tsx');
  assert.match(releasesSrc, /AbortController/);
  assert.match(releasesSrc, /loadMoreError/);
  assert.match(releasesSrc, /new Set\(prev\.map\(\(x\) => x\.id\)\)/);
  assert.match(releasesSrc, /setNextOffset\(offset \+ res\.items\.length\)/);
  assert.match(releasesSrc, /!exhausted && nextOffset < total/);
  assert.match(releasesSrc, /hasMore && !loading && !error/);
  assert.match(releasesSrc, /load\(nextOffset, true\)/);

  const graveyardSrc = readSrc('pages/GraveyardPage.tsx');
  assert.match(graveyardSrc, /loadMoreError/);
  assert.match(graveyardSrc, /new Set\(prev\.map\(\(x\) => x\.id\)\)/);
  assert.match(graveyardSrc, /setNextOffset\(offset \+ res\.entries\.length\)/);
  assert.match(graveyardSrc, /hasMore && !loading && !error/);
  assert.match(graveyardSrc, /loadPage\(nextOffset, true\)/);

  const profileViewSrc = readSrc('components/ContributorProfileView.tsx');
  assert.match(profileViewSrc, /getVerdictTag\(v\.verdict\)/);
  assert.match(profileViewSrc, /workByLabel/);
});

test('L8: safeInternalPath href wrapping, AgentView hash preservation, dialog stack, visibilitycheck, header active routes, nowMs gate, and SSE 503 stop', () => {
  const missionsSrc = readSrc('pages/MissionsPage.tsx');
  assert.match(missionsSrc, /safeInternalPath\(detail\.visual_summary\?\.website_audit\?\.matrix_endpoint\)/);
  assert.match(missionsSrc, /safeInternalPath\(detail\.visual_summary\?\.only_one_bid\?\.documents_url\)/);
  assert.match(missionsSrc, /safeInternalPath\(detail\.visual_summary\?\.innocent_but_locked_up\?\.coverage_url\)/);
  assert.match(missionsSrc, /\{retrievalUrl && <span aria-hidden="true">·<\/span>\}/);

  const websiteVisSrc = readSrc('components/visuals/WebsiteAuditVisualizer.tsx');
  const unionBudgetVisSrc = readSrc('components/visuals/UnionBudgetVisualizer.tsx');
  const p10VisSrc = readSrc('components/visuals/InnocentButLockedUpVisualiser.tsx');
  assert.match(websiteVisSrc, /safeInternalPath\(web\?\.matrix_endpoint\)/);
  assert.match(unionBudgetVisSrc, /safeInternalPath\(ub\?\.documents_url\)/);
  assert.match(p10VisSrc, /safeInternalPath\(p10\?\.coverage_url\)/);

  const agentViewSrc = readSrc('components/AgentView.tsx');
  assert.match(agentViewSrc, /new URL\(path, origin\)/);
  assert.match(agentViewSrc, /parsed\.pathname\}\$\{parsed\.search\}\$\{parsed\.hash\}/);

  const dialogSrc = readSrc('hooks/useDialogFocus.ts');
  assert.match(dialogSrc, /const dialogStack:\s*symbol\[\]/);
  assert.match(dialogSrc, /e\.stopImmediatePropagation\(\)/);

  const statusSrc = readSrc('components/SystemStatus.tsx');
  assert.match(statusSrc, /addEventListener\('visibilitychange'/);
  assert.match(statusSrc, /new AbortController\(\)/);
  assert.match(statusSrc, /reqId > appliedSeq/);
  assert.match(statusSrc, /window\.setTimeout\(/);
  assert.doesNotMatch(statusSrc, /window\.setInterval\(/);

  const headerSrc = readSrc('components/Header.tsx');
  assert.match(headerSrc, /cleanPath === '\/missions'/);
  assert.match(headerSrc, /cleanPath === '\/leaderboard'/);

  const appSrc = readSrc('App.tsx');
  assert.match(appSrc, /if \(!tabVisible \|\| !needsLiveUpdates\) return;/);

  // C-L5: dead unwired SSE hook removed cleanly
  assert.equal(fs.existsSync(path.join(webDir, 'src/hooks/useSwarmStream.ts')), false);
});
