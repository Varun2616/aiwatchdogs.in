/**
 * Wave 2 Frontend Audit Remediation Regression Suite
 *
 * Covers real execution, DOM behavior, ARIA/accessibility, WCAG contrast,
 * CSS cascade invariants, and network/timeout guarantees for all 14 verified
 * Wave 2 Web findings:
 * - High:   VF-W2-H01, VF-W2-H02, VF-W2-H03
 * - Medium: VF-W2-M01, VF-W2-M02, VF-W2-M03, VF-W2-M04, VF-W2-M05, VF-W2-M06, VF-W2-M07
 * - Low:    VF-W2-L01, VF-W2-L02, VF-W2-L03, VF-W2-L04
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import React from 'react';
import { createMiniDom } from './helpers/miniDom.mjs';
import {
  assertRenderedA11y,
  assertWcagContrast,
  loadWebModules,
  mountDom,
  parseCssThemeVars,
  renderHtml,
  resolveCssColor,
  webDir,
} from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/utils.ts',
  'src/api/client.ts',
  'src/router.tsx',
  'src/lib/webmcp.ts',
  'src/components/Toast.tsx',
  'src/components/ErrorBoundary.tsx',
  'src/components/FindingCard.tsx',
  'src/components/FindingDrawer.tsx',
  'src/components/ContributorProfileView.tsx',
  'src/components/visuals/AuditingGovernmentExamsVisualiser.tsx',
  'src/pages/MissionsPage.tsx',
  'src/pages/ReleasesPage.tsx',
  'src/pages/FindingsPage.tsx',
  'src/pages/HomePage.tsx',
  'src/pages/TreasurySponsorsPage.tsx',
]);

const utils = mods['src/utils.ts'];
const { api } = mods['src/api/client.ts'];
const { RouterProvider } = mods['src/router.tsx'];
const webmcp = mods['src/lib/webmcp.ts'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { ErrorBoundary } = mods['src/components/ErrorBoundary.tsx'];
const { FindingCard } = mods['src/components/FindingCard.tsx'];
const { FindingDrawer } = mods['src/components/FindingDrawer.tsx'];
const {
  ContributorProfileView,
  buildHeatmap,
  buildLast30Points,
  istTodayUtcMs,
} = mods['src/components/ContributorProfileView.tsx'];
const {
  AuditingGovernmentExamsVisualiser,
  resolveP9LeadsPreviewState,
} = mods['src/components/visuals/AuditingGovernmentExamsVisualiser.tsx'];
const {
  MissionsPage,
  MIN_SERVER_TASK_SEARCH_CHARS,
  normalizeServerTaskSearchQuery,
} = mods['src/pages/MissionsPage.tsx'];
const {
  ReleasesPage,
  resolveReleaseAuditStage,
  resolveReleaseProjectSlug,
} = mods['src/pages/ReleasesPage.tsx'];
const { FindingsPage } = mods['src/pages/FindingsPage.tsx'];
const { HomePage } = mods['src/pages/HomePage.tsx'];
const { TreasurySponsorsPage } = mods['src/pages/TreasurySponsorsPage.tsx'];

const wrapProviders = (el) =>
  React.createElement(RouterProvider, null, React.createElement(ToastProvider, null, el));

const readWeb = (rel) => fs.readFileSync(path.join(webDir, rel), 'utf8');

async function flushTicks(ms = 30) {
  await new Promise((r) => setTimeout(r, ms));
}

async function setInputValue(mounted, input, val) {
  await mounted.act(async () => {
    input.value = val;
    const propsKey = Object.keys(input).find((k) => k.startsWith('__reactProps$'));
    if (propsKey && typeof input[propsKey]?.onChange === 'function') {
      input[propsKey].onChange({ target: input, currentTarget: input });
    } else {
      input.dispatchEvent(new mounted.window.Event('input', { bubbles: true }));
      input.dispatchEvent(new mounted.window.Event('change', { bubbles: true }));
    }
  });
}

async function mountedClick(mounted, el) {
  await mounted.act(async () => {
    el.click();
  });
}

function makeJsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

/* ============================================================================
   1. VF-W2-H01: 1-character task search must never trigger HTTP 422 on Hub
   ============================================================================ */

test('VF-W2-H01: normalizeServerTaskSearchQuery gates 1-character queries cleanly', () => {
  assert.equal(MIN_SERVER_TASK_SEARCH_CHARS, 2);
  assert.equal(normalizeServerTaskSearchQuery(''), '');
  assert.equal(normalizeServerTaskSearchQuery('   '), '');
  assert.equal(normalizeServerTaskSearchQuery('a'), null);
  assert.equal(normalizeServerTaskSearchQuery('  z  '), null);
  assert.equal(normalizeServerTaskSearchQuery('🔥'), null, 'Single Unicode codepoint must count as 1 char');
  assert.equal(normalizeServerTaskSearchQuery('ab'), 'ab');
  assert.equal(normalizeServerTaskSearchQuery('  cag  '), 'cag');
});

test('VF-W2-H01 (live DOM): ServerPagedTasks blocks 1-char q requests, shows hint, and searches on >=2 chars', async () => {
  const seenTaskUrls = [];
  const origFetch = globalThis.fetch;
  const origGetMissionDetail = api.getMissionDetail;
  const origGetContributors = api.getContributors;

  api.getMissionDetail = async () => ({
    slug: 'big-proj',
    project_code: 'P30',
    title: 'Large Audit Project',
    methodology_code: 'M5',
    pillar: 'budget',
    jurisdiction: 'Union',
    statutory_anchors: [],
    status: 'active',
    total_tasks: 400,
    queued_tasks: 250,
    claimed_tasks: 50,
    completed_tasks: 100,
    verified_findings_count: 0,
    cleared_count: 0,
    tasks_truncated: true,
    tasks: [{ id: 'tsk-1', title: 'Initial open task', status: 'queued', work_type: 'audit' }],
    findings: [],
  });
  api.getContributors = async () => [];

  globalThis.fetch = async (input) => {
    const url = typeof input === 'string' ? input : input.url;
    if (url.includes('/api/missions/big-proj/tasks')) {
      seenTaskUrls.push(url);
      const parsed = new URL(url, 'https://aiwatchdogs.in');
      const q = (parsed.searchParams.get('q') || '').trim();
      if (q.length === 1) {
        return makeJsonResponse({ detail: "Search query 'q' must be at least 2 characters when provided." }, 422);
      }
      return makeJsonResponse({
        tasks: [
          {
            id: 'tsk-1',
            title: q ? `Matched ${q}` : 'Initial open task',
            status: 'queued',
            work_type: 'audit',
          },
        ],
        total: 1,
        offset: 0,
        limit: 25,
        counts: { all: 400, open: 250, claimed: 50, completed: 100 },
      });
    }
    if (url.includes('/api/missions/big-proj/findings')) {
      return makeJsonResponse({ findings: [], total: 0, offset: 0, limit: 6 });
    }
    return makeJsonResponse({});
  };

  const mounted = await mountDom(
    () =>
      wrapProviders(
        React.createElement(MissionsPage, {
          slug: 'big-proj',
          onSelectFinding: () => {},
          refreshTick: 0,
        }),
      ),
    { url: 'https://aiwatchdogs.in/projects/big-proj' },
  );

  try {
    await mounted.act(async () => {
      await flushTicks(80);
    });
    const searchInput = mounted.container.querySelector('.task-search');
    const pickerInput = mounted.container.querySelector('.project-task-picker-filter');
    assert.ok(searchInput, 'Server-paged task table search input must render');
    assert.ok(pickerInput, 'Server-paged task picker search input must render');

    // 1. Type 1 char in main task table search & submit form
    await setInputValue(mounted, searchInput, 'a');
    const searchForm = searchInput.closest('form');
    assert.ok(searchForm);
    await mounted.act(async () => {
      searchForm.dispatchEvent(new mounted.window.Event('submit', { bubbles: true, cancelable: true }));
      await flushTicks(360);
    });

    assert.match(
      mounted.container.textContent,
      /Type at least 2 characters/i,
      '1-character table search must show inline 2-char hint',
    );
    assert.equal(
      seenTaskUrls.some((u) => new URL(u, 'https://aiwatchdogs.in').searchParams.get('q') === 'a'),
      false,
      'Must never fire GET /tasks?q=a (1 character)',
    );
    assert.doesNotMatch(mounted.container.textContent, /Could not load tasks/, 'No 422 error banner allowed');

    // 2. Type 1 char in picker search
    await setInputValue(mounted, pickerInput, 'z');
    await mounted.act(async () => {
      await flushTicks(360);
    });
    assert.match(
      mounted.container.textContent,
      /Type at least 2 characters to search open tasks/i,
      '1-character picker search must show inline 2-char hint',
    );
    assert.equal(
      seenTaskUrls.some((u) => new URL(u, 'https://aiwatchdogs.in').searchParams.get('q') === 'z'),
      false,
      'Must never fire picker GET /tasks?q=z (1 character)',
    );

    // 3. Type 2 chars in main task table search & submit -> MUST fire cleanly
    await setInputValue(mounted, searchInput, 'ab');
    await mounted.act(async () => {
      searchForm.dispatchEvent(new mounted.window.Event('submit', { bubbles: true, cancelable: true }));
      await flushTicks(80);
    });
    assert.equal(
      seenTaskUrls.some((u) => new URL(u, 'https://aiwatchdogs.in').searchParams.get('q') === 'ab'),
      true,
      '2-character search must fire GET /tasks?q=ab',
    );
    assert.equal(
      mounted.container.querySelector('#project-task-search-hint'),
      null,
      '2-char hint must clear once >=2 characters are entered',
    );
  } finally {
    api.getMissionDetail = origGetMissionDetail;
    api.getContributors = origGetContributors;
    globalThis.fetch = origFetch;
    await mounted.cleanup();
  }
});

/* ============================================================================
   2. VF-W2-H02: ContributorProfileView IST (+05:30) anchoring & (IST days)
   ============================================================================ */

test('VF-W2-H02: ContributorProfileView anchors heatmap and 30-day chart to IST during 18:30-23:59 UTC', () => {
  // 2026-12-07 20:00:00 UTC === 2026-12-08 01:30:00 IST (the exact 5.5h nightly window)
  const nightUtcMs = Date.parse('2026-12-07T20:00:00Z');
  const istToday = istTodayUtcMs(nightUtcMs);
  assert.equal(new Date(istToday).toISOString().slice(0, 10), '2026-12-08');

  const activity = {
    checks_total: 5,
    daily: [{ date: '2026-12-08', checks: 5, points: 40 }],
    by_project: [],
    by_work: [],
    findings_by_status: {},
  };

  const heat = buildHeatmap(activity, istToday);
  assert.equal(heat.total, 5, 'Same-day IST checks must be included in heatmap total');
  assert.equal(heat.activeDays, 1, 'Same-day IST checks must count toward activeDays');
  const todayCell = heat.weeks.flat().find((c) => c.date === '2026-12-08');
  assert.ok(todayCell, '2026-12-08 cell must exist in heatmap');
  assert.equal(todayCell.future, false, '2026-12-08 must NOT be flagged future during 01:30 IST');
  assert.equal(todayCell.checks, 5);

  const last30 = buildLast30Points(activity, istToday);
  assert.equal(last30.length, 30);
  assert.deepEqual(last30[29], { date: '2026-12-08', points: 40 });

  const html = renderHtml(
    wrapProviders(
      React.createElement(ContributorProfileView, {
        handle: 'ist-watcher',
        live: false,
        nowMs: nightUtcMs,
        onSelectFinding: () => {},
        profile: {
          agent: {
            handle: 'ist-watcher',
            score: 40,
            tasks_completed: 5,
            findings_verified: 0,
            verifications_completed: 0,
          },
          activity,
          submitted_findings: [],
          verifications: [],
          active_instances: [],
        },
      }),
    ),
  );
  assert.match(html, /5 checks in the last year/);
  assert.match(html, /1 active day/);
  assert.match(html, /40 pts/);
  assert.match(html, /\(IST days\)/, 'Heatmap subtitle must read (IST days)');
  assert.doesNotMatch(html, /\(UTC days\)/, 'Stale (UTC days) label must be removed');
  assertRenderedA11y(html, 'ContributorProfileView IST');
});

/* ============================================================================
   3. VF-W2-H03: ReleasesPage preserves auto_project_slug & handles statuses
   ============================================================================ */

test('VF-W2-H03: api.getReleases preserves auto_project_slug, resolveReleaseAuditStage handles quarantined/manual_only, and ReleasesPage deep-links correctly', async () => {
  const payload = {
    total: 4,
    limit: 50,
    offset: 0,
    categories: [{ id: 'audit', label: 'Audit', count: 4 }],
    feeds: [
      {
        id: 'union-cag-reports',
        name: 'CAG Audit Reports',
        publisher: 'CAG of India',
        category: 'audit',
        source_url: 'https://cag.gov.in/',
        auto_project_slug: 'cag-audit-reports-watch',
        enabled: true,
        last_checked_at: '2026-12-07T10:00:00Z',
        last_ok_at: '2026-12-07T10:00:00Z',
        last_error: null,
        last_new_count: 1,
        total_items: 12,
      },
      {
        id: 'pib',
        name: 'PIB Releases',
        publisher: 'Press Information Bureau',
        category: 'audit',
        source_url: 'https://pib.gov.in/',
        auto_project_slug: null,
        enabled: true,
        last_checked_at: '2026-12-07T10:00:00Z',
        last_ok_at: '2026-12-07T10:00:00Z',
        last_error: null,
        last_new_count: 1,
        total_items: 20,
      },
    ],
    items: [
      {
        id: 'rel-wave1',
        feed_id: 'union-cag-reports',
        category: 'audit',
        title: 'CAG Union Audit Report No. 12',
        url: 'https://cag.gov.in/report-12.pdf',
        publisher: 'CAG of India',
        first_seen_at: '2026-12-07T10:00:00Z',
        status: 'queued',
        task_id: 'tsk-wave1',
        task_status: 'queued',
      },
      {
        id: 'rel-legacy',
        feed_id: 'pib',
        category: 'audit',
        title: 'PIB Legacy Release',
        url: 'https://static.pib.gov.in/doc.pdf',
        publisher: 'PIB',
        first_seen_at: '2026-12-07T09:00:00Z',
        status: 'queued',
        task_id: 'tsk-legacy',
        task_status: 'completed',
      },
      {
        id: 'rel-quarantined',
        feed_id: 'union-cag-reports',
        category: 'audit',
        title: 'Quarantined Report',
        url: 'https://cag.gov.in/q.pdf',
        publisher: 'CAG of India',
        first_seen_at: '2026-12-07T08:00:00Z',
        status: 'queued',
        task_id: 'tsk-q',
        task_status: 'quarantined',
      },
      {
        id: 'rel-manual',
        feed_id: 'pib',
        category: 'audit',
        title: 'Manual Only Portal Notice',
        url: 'https://pib.gov.in/notice',
        publisher: 'PIB',
        first_seen_at: '2026-12-07T07:00:00Z',
        status: 'manual_only',
        task_id: null,
        task_status: null,
      },
    ],
  };

  // Unit assertions on resolveReleaseAuditStage & resolveReleaseProjectSlug
  const feedMap = new Map(payload.feeds.map((f) => [f.id, f]));
  assert.equal(resolveReleaseProjectSlug('union-cag-reports', feedMap), 'cag-audit-reports-watch');
  assert.equal(resolveReleaseProjectSlug('pib', feedMap), 'just-released');
  assert.equal(resolveReleaseProjectSlug('unknown-feed', feedMap), 'just-released');

  const qStage = resolveReleaseAuditStage(
    { task_id: 't-q', task_status: 'quarantined' },
    'cag-audit-reports-watch',
  );
  assert.equal(qStage.label, 'Quarantined');
  assert.match(qStage.title, /cag-audit-reports-watch/);

  const mStage = resolveReleaseAuditStage({ task_id: 't-m', task_status: 'manual_only' });
  assert.equal(mStage.label, 'Manual review');
  const mReleaseOnly = resolveReleaseAuditStage({ task_id: null, task_status: null, status: 'manual_only' });
  assert.equal(mReleaseOnly.label, 'Manual review');

  const unknownStage = resolveReleaseAuditStage({ task_id: 't-u', task_status: 'paused_by_desk' });
  assert.notEqual(unknownStage.label, 'Queued for audit', 'Unrecognized task_status must not claim Queued for audit');
  assert.equal(unknownStage.label, 'Tracked');

  // Verify api.getReleases preserves auto_project_slug + live DOM deep links
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    const url = typeof input === 'string' ? input : input.url;
    if (url.includes('/api/releases')) return makeJsonResponse(payload);
    return makeJsonResponse({});
  };
  try {
    const res = await api.getReleases();
    assert.equal(res.feeds[0].auto_project_slug, 'cag-audit-reports-watch');
    assert.equal(res.feeds[1].auto_project_slug, null);

    const mounted = await mountDom(
      () => wrapProviders(React.createElement(ReleasesPage, { refreshTick: 0 })),
      { url: 'https://aiwatchdogs.in/releases' },
    );
    try {
      await flushTicks(60);
      const links = Array.from(mounted.container.querySelectorAll('a.pulse-source')).map((a) => ({
        href: a.getAttribute('href'),
        text: a.textContent.trim(),
        title: a.getAttribute('title') || '',
      }));
      assert.ok(
        links.some((l) => l.href === '/projects/cag-audit-reports-watch' && l.text === 'Queued for audit'),
        'Wave-1 feed release must link to /projects/<auto_project_slug>',
      );
      assert.ok(
        links.some((l) => l.href === '/projects/just-released' && l.text === 'Audited'),
        'Legacy feed release must link to /projects/just-released',
      );
      assert.ok(
        links.some((l) => l.href === '/projects/cag-audit-reports-watch' && l.text === 'Quarantined'),
        'Quarantined task must show Quarantined badge linking to its auto project',
      );
      assert.match(mounted.container.textContent, /Manual review/);
      assertRenderedA11y(mounted.container.innerHTML, 'ReleasesPage Wave 2');
    } finally {
      await mounted.cleanup();
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});

/* ============================================================================
   4. VF-W2-M01, VF-W2-M02, VF-W2-M04, VF-W2-M05, VF-W2-L01: CSS invariants & AA
   ============================================================================ */

function extractTopLevelCssProps(text) {
  const clean = text.replace(/\/\*[\s\S]*?\*\//g, '');
  let out = '';
  let i = 0;
  while (i < clean.length) {
    if (clean[i] === '@') {
      const semi = clean.indexOf(';', i);
      const brace = clean.indexOf('{', i);
      if (brace === -1 || (semi !== -1 && semi < brace)) {
        i = semi === -1 ? clean.length : semi + 1;
        continue;
      }
      let depth = 0;
      let j = brace;
      while (j < clean.length) {
        if (clean[j] === '{') depth += 1;
        else if (clean[j] === '}') {
          depth -= 1;
          if (depth === 0) {
            j += 1;
            break;
          }
        }
        j += 1;
      }
      i = j;
      continue;
    }
    out += clean[i];
    i += 1;
  }
  const map = new Map();
  const re = /([^{}]+)\{([^{}]+)\}/g;
  let m;
  while ((m = re.exec(out))) {
    const props = {};
    for (const decl of m[2].split(';')) {
      const idx = decl.indexOf(':');
      if (idx === -1) continue;
      const k = decl.slice(0, idx).trim();
      const v = decl.slice(idx + 1).trim();
      if (k) props[k] = v;
    }
    for (const sel of m[1]
      .split(',')
      .map((s) => s.trim().replace(/\s+/g, ' '))
      .filter(Boolean)) {
      if (!map.has(sel)) map.set(sel, {});
      Object.assign(map.get(sel), props);
    }
  }
  return map;
}

test('VF-W2-M01: zero eager-vs-lazy CSS cascade inversions across projects, finding-badges, and live-swarm-viewer', () => {
  const eagerFiles = ['tokens.css', 'global.css', 'tags-home.css', 'agent-view.css', 'system.css', 'shell.css', 'pages.css'];
  const lazyFiles = ['avatar-strip.css', 'finding-badges.css', 'live-swarm-viewer.css', 'profile.css', 'projects.css'];
  const eagerProps = new Map();
  for (const f of eagerFiles) {
    for (const [sel, props] of extractTopLevelCssProps(readWeb(`src/styles/${f}`))) {
      if (!eagerProps.has(sel)) eagerProps.set(sel, {});
      for (const [k, v] of Object.entries(props)) eagerProps.get(sel)[k] = { v, f };
    }
  }
  const conflicts = [];
  for (const f of lazyFiles) {
    for (const [sel, props] of extractTopLevelCssProps(readWeb(`src/styles/${f}`))) {
      if (!eagerProps.has(sel)) continue;
      const ep = eagerProps.get(sel);
      for (const [k, v] of Object.entries(props)) {
        if (ep[k] && ep[k].v !== v) {
          conflicts.push(`${sel} -> ${k}: eager(${ep[k].f})="${ep[k].v}" vs lazy(${f})="${v}"`);
        }
      }
    }
  }
  assert.deepEqual(conflicts, [], `Lazy stylesheets must not invert eager rules:\n${conflicts.join('\n')}`);

  const projectsProps = extractTopLevelCssProps(readWeb('src/styles/projects.css'));
  assert.equal(projectsProps.get('.project-index-title')?.['font-weight'], 'var(--display-weight)');
  assert.equal(projectsProps.get('.pv-p7-cohort-num')?.['font-weight'], 'var(--display-weight)');
  assert.equal(projectsProps.get('.pv-p6-anchor-title')?.['font-weight'], 'var(--display-weight)');
  assert.equal(projectsProps.get('.project-detail-back')?.['margin-bottom'], '18px');

  const badgesProps = extractTopLevelCssProps(readWeb('src/styles/finding-badges.css'));
  assert.equal(badgesProps.get('.drawer-p7-value-num')?.['font-weight'], 'var(--display-weight)');

  const lsvProps = extractTopLevelCssProps(readWeb('src/styles/live-swarm-viewer.css'));
  assert.equal(lsvProps.get('.container.lsv-page')?.['padding-bottom'], '0');
});

test('VF-W2-M02: .lsv-instance-badge base styles live in avatar-strip.css so direct /a/:handle loads them', () => {
  const avatarProps = extractTopLevelCssProps(readWeb('src/styles/avatar-strip.css'));
  const badgeRule = avatarProps.get('.lsv-instance-badge');
  assert.ok(badgeRule, '.lsv-instance-badge must be defined in avatar-strip.css');
  assert.equal(badgeRule.padding, '0 5px');
  assert.equal(badgeRule.background, 'var(--sunk)');
  assert.equal(badgeRule.border, '1px solid var(--rule-strong)');
  assert.equal(badgeRule['font-size'], '11.5px');

  const lsvProps = extractTopLevelCssProps(readWeb('src/styles/live-swarm-viewer.css'));
  assert.equal(
    lsvProps.get('.lsv-instance-badge'),
    undefined,
    'live-swarm-viewer.css should not duplicate unscoped .lsv-instance-badge',
  );
  assert.match(readWeb('src/components/GitHubAvatar.tsx'), /avatar-strip\.css/);
  assert.match(readWeb('src/components/ContributorProfileView.tsx'), /GitHubAvatar/);
});

test('VF-W2-M04 & VF-W2-L01: P9 reason badges wrap on mobile (0px overflow) and P7-P10 mobile wraps collapse border', () => {
  const badgesCss = readWeb('src/styles/finding-badges.css');
  const badgesProps = extractTopLevelCssProps(badgesCss);
  assert.equal(badgesProps.get('.p9-reason')?.['white-space'], 'normal');
  assert.equal(badgesProps.get('.p9-reason')?.['overflow-wrap'], 'anywhere');
  assert.equal(badgesProps.get('.p9-reason')?.['max-width'], '100%');
  assert.match(
    badgesCss,
    /@media\s*\(max-width:\s*640px\)[\s\S]*?\.p9-reason[\s\S]*?white-space:\s*normal;[\s\S]*?overflow-wrap:\s*anywhere;/,
    'Mobile media query must wrap P9 chips cleanly',
  );

  const projectsCss = readWeb('src/styles/projects.css');
  assert.match(
    projectsCss,
    /@media\s*\(max-width:\s*640px\)[\s\S]*?\.pv-ub-leads-wrap[\s\S]*?overflow-x:\s*visible;[\s\S]*?border:\s*none;/,
    'Mobile media query must strip outer scroll/border box on all .pv-ub-leads-wrap tables',
  );
});

test('VF-W2-M05: .pv-donut-sub--reviews meets WCAG 2.1 AA (>= 4.5:1) in both light and dark themes', () => {
  const projectsProps = extractTopLevelCssProps(readWeb('src/styles/projects.css'));
  const colorDecl = projectsProps.get('.pv-donut-sub--reviews')?.color;
  assert.equal(colorDecl, 'var(--in-work-ink)', '.pv-donut-sub--reviews must use AA ink token --in-work-ink');

  const themes = parseCssThemeVars(readWeb('src/styles/tokens.css'));
  assertWcagContrast(
    themes.light,
    [
      ['--in-work-ink', '--sheet', '.pv-donut-sub--reviews on --sheet'],
      ['--in-work-ink', '--paper', '.pv-donut-sub--reviews on --paper'],
    ],
    4.5,
    'light',
  );
  assertWcagContrast(
    themes.dark,
    [
      ['--in-work-ink', '--sheet', '.pv-donut-sub--reviews on --sheet'],
      ['--in-work-ink', '--paper', '.pv-donut-sub--reviews on --paper'],
    ],
    4.5,
    'dark',
    themes.light,
  );
});

/* ============================================================================
   5. VF-W2-M03: P9 visualiser never mislabels live findings as corpus preview
   ============================================================================ */

test('VF-W2-M03: AuditingGovernmentExamsVisualiser checks leads_source/preview_capped/sample_leads_total', async () => {
  // Pure helper assertions
  assert.deepEqual(
    resolveP9LeadsPreviewState(
      { total_tasks: 885, verified: 2, peer_review: 8, cleared_tasks: 0, leads_source: 'live', sample_leads_total: 10, preview_capped: false },
      10,
      623,
      false,
    ),
    { isTruncated: false, totalCount: 10 },
  );
  assert.deepEqual(
    resolveP9LeadsPreviewState(
      { total_tasks: 885, verified: 2, peer_review: 8, cleared_tasks: 0, leads_source: 'live' },
      10,
      623,
      false,
    ),
    { isTruncated: false, totalCount: 10 },
  );
  assert.deepEqual(
    resolveP9LeadsPreviewState(
      { total_tasks: 885, verified: 30, peer_review: 50, cleared_tasks: 0, leads_source: 'live', sample_leads_total: 80, preview_capped: true },
      50,
      623,
      false,
    ),
    { isTruncated: true, totalCount: 80 },
  );
  assert.deepEqual(
    resolveP9LeadsPreviewState(
      { total_tasks: 885, verified: 0, peer_review: 0, cleared_tasks: 0, leads_source: 'corpus_fallback', sample_leads_total: 623, preview_capped: true },
      50,
      623,
      true,
    ),
    { isTruncated: true, totalCount: 623 },
  );

  // Rendered output for live findings must NOT say "preview of 623 disrupted" or "preview slice"
  const liveProps = {
    mission: { slug: 'auditing-government-exams', title: 'P9', methodology_code: 'P9', total_tasks: 885 },
    visualSummary: {
      methodology_code: 'P9',
      auditing_government_exams: {
        total_tasks: 885,
        published_leads: 2,
        verified: 1,
        peer_review: 1,
        cleared_tasks: 0,
        leads_source: 'live',
        sample_leads_total: 2,
        preview_capped: false,
        headline_counts: { total_audited: 885, not_flawless_count: 623, flawless_count: 262 },
        leads: [
          {
            finding_id: 'f-live-1',
            task_id: 'p9-live-1',
            exam_name: 'UGC NET June 2024',
            exam_year: 2024,
            jurisdiction: 'Union of India',
            jurisdiction_level: 'union',
            disruption_type: 'cancelled_after_conduct',
            status: 'verified',
          },
          {
            finding_id: 'f-live-2',
            task_id: 'p9-live-2',
            exam_name: 'NEET PG 2024',
            exam_year: 2024,
            jurisdiction: 'Union of India',
            jurisdiction_level: 'union',
            disruption_type: 'postponed',
            status: 'peer_review',
          },
        ],
      },
    },
  };

  const html = renderHtml(React.createElement(AuditingGovernmentExamsVisualiser, liveProps));
  assert.match(html, /Exam Audit Ledger \(2\)/);
  assert.doesNotMatch(html, /preview of 623 disrupted/i);
  assert.doesNotMatch(html, /preview slice/i);
  assertRenderedA11y(html, 'P9 live non-truncated');

  // Interactive filter yielding 0 rows on live findings must NOT mention "preview slice"
  const mounted = await mountDom(() => React.createElement(AuditingGovernmentExamsVisualiser, liveProps));
  try {
    const ledgerSearch = mounted.container.querySelector('input[aria-label="Search exam audit ledger"]');
    assert.ok(ledgerSearch);
    await setInputValue(mounted, ledgerSearch, 'zzzz-nonexistent-exam');
    assert.match(mounted.container.textContent, /No audited exams match your active filter combination/);
    assert.doesNotMatch(mounted.container.textContent, /preview slice/i);
  } finally {
    await mounted.cleanup();
  }
});

/* ============================================================================
   6. VF-W2-M06: ErrorBoundary copy, overlay mode, onDismiss, dynamic resetKey
   ============================================================================ */

test('VF-W2-M06: ErrorBoundary eliminates "this This view", renders dismissible overlay fallback, and App uses dynamic resetKey', async () => {
  const origErr = console.error;
  console.error = () => {};
  function Crasher() {
    throw new Error('Simulated crash');
  }

  try {
    // 1. Inline fallback grammar
    const inlineMounted = await mountDom(() =>
      React.createElement(
        ErrorBoundary,
        { inline: true, label: 'this view', resetKey: '/projects' },
        React.createElement(Crasher),
      ),
    );
    try {
      const txt = inlineMounted.container.textContent;
      assert.match(txt, /Something went wrong while rendering this view/);
      assert.doesNotMatch(txt, /\bthis\s+this\b/i, 'Must never duplicate "this"');
      assertRenderedA11y(inlineMounted.container.innerHTML, 'ErrorBoundary inline');
    } finally {
      await inlineMounted.cleanup();
    }

    // 2. Overlay fallback for crashed modal/drawer with onDismiss callback
    let dismissed = false;
    const overlayMounted = await mountDom(() =>
      React.createElement(
        ErrorBoundary,
        {
          overlay: true,
          label: 'the join dialog',
          resetKey: 'join-modal-1',
          onDismiss: () => {
            dismissed = true;
          },
        },
        React.createElement(Crasher),
      ),
    );
    try {
      const backdrop = overlayMounted.container.querySelector('.overlay-backdrop.centered');
      const dialog = overlayMounted.container.querySelector('[role="alertdialog"]');
      assert.ok(backdrop, 'Overlay ErrorBoundary must render inside .overlay-backdrop.centered');
      assert.ok(dialog, 'Overlay ErrorBoundary must use role="alertdialog"');
      assert.match(dialog.textContent, /Something went wrong while rendering the join dialog/);
      assertRenderedA11y(overlayMounted.container.innerHTML, 'ErrorBoundary overlay');

      const closeBtn = Array.from(dialog.querySelectorAll('button')).find(
        (b) => b.textContent.trim() === 'Close',
      );
      assert.ok(closeBtn, 'Overlay ErrorBoundary must render a Close button when onDismiss is provided');
      await mountedClick(overlayMounted, closeBtn);
      assert.equal(dismissed, true, 'Clicking Close must invoke onDismiss');
    } finally {
      await overlayMounted.cleanup();
    }

    // 3. App.tsx wires overlay + onDismiss + dynamic resetKey on JoinModal & FindingDrawer
    const appSrc = readWeb('src/App.tsx');
    assert.doesNotMatch(appSrc, /resetKey="join-modal"/, 'JoinModal ErrorBoundary must not use static resetKey');
    assert.match(appSrc, /label="this view"/);
    assert.match(appSrc, /label="the finding dossier"[\s\S]*?onDismiss=\{handleCloseFinding\}/);
    assert.match(appSrc, /label="the join dialog"[\s\S]*?onDismiss=\{handleCloseJoin\}/);
  } finally {
    console.error = origErr;
  }
});

/* ============================================================================
   7. VF-W2-M07: Demo / sample findings and ledger entries visibly disclosed
   ============================================================================ */

test('VF-W2-M07: is_demo_sample findings and is_demo_entry ledger rows render visible Demo / sample badges with WCAG AA contrast', async () => {
  const baseFinding = {
    id: 'fnd-demo-1',
    mission_slug: 'police-finances',
    methodology_code: 'P1',
    title: 'Sample Police Budget Variance',
    headline: 'Sample Police Budget Variance',
    summary: 'Synthetic demonstration record for testing.',
    entity_name: 'Sample Police Department',
    jurisdiction: 'State:Demo',
    fiscal_year: '2024-25',
    monetary_exposure_inr: 10_000_000,
    severity: 'medium',
    status: 'verified',
    confirm_count: 3,
    required_quorum: 3,
    created_at: '2026-12-01T00:00:00Z',
    is_demo_sample: true,
  };

  // 1. FindingCard: true vs false
  const demoCardHtml = renderHtml(
    wrapProviders(React.createElement(FindingCard, { finding: baseFinding, onSelect: () => {} })),
  );
  assert.match(demoCardHtml, /badge-demo-sample/);
  assert.match(demoCardHtml, /Demo \/ sample/);
  assert.match(demoCardHtml, /\[SAMPLE DEMO DATA\]/);
  assertRenderedA11y(demoCardHtml, 'FindingCard demo');

  const liveCardHtml = renderHtml(
    wrapProviders(
      React.createElement(FindingCard, {
        finding: { ...baseFinding, is_demo_sample: false },
        onSelect: () => {},
      }),
    ),
  );
  assert.doesNotMatch(liveCardHtml, /badge-demo-sample|\[SAMPLE DEMO DATA\]/);

  // 2. FindingDrawer with mocked detail fetch
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    const url = typeof input === 'string' ? input : input.url;
    if (url.includes('/api/findings/fnd-demo-1/view')) return makeJsonResponse({ ok: true });
    if (url.includes('/api/findings/fnd-demo-1')) return makeJsonResponse(baseFinding);
    if (url.includes('/api/findings')) {
      return makeJsonResponse({ findings: [baseFinding], total: 1, offset: 0, limit: 25 });
    }
    if (url.includes('/api/treasury')) {
      return makeJsonResponse({
        independence_pledge: 'Independent.',
        summary: {
          pledged_inr: 0,
          received_cash_inr: 0,
          in_kind_compute_inr: 0,
          committed_compute_inr: 0,
          fulfilled_compute_inr: 0,
          total_outflow_inr: 0,
          net_cash_balance_inr: 0,
          entry_count: 1,
        },
        entries: [
          {
            id: 'led-demo-1',
            entry_date: '2026-12-01',
            entry_type: 'pledge',
            direction: 'inflow',
            settlement_status: 'recorded',
            category: 'compute',
            counterparty: 'Demo Compute Backer',
            description: 'Sample demo ledger row',
            amount_inr: 50000,
            signed_amount_inr: 50000,
            is_demo_entry: true,
          },
        ],
        total: 1,
        limit: 25,
        offset: 0,
      });
    }
    if (url.includes('/api/sponsors')) {
      return makeJsonResponse({ sponsors: [], independence_pledge: 'Independent.' });
    }
    return makeJsonResponse({});
  };

  try {
    const drawerMounted = await mountDom(() =>
      wrapProviders(
        React.createElement(FindingDrawer, {
          findingId: 'fnd-demo-1',
          onClose: () => {},
        }),
      ),
    );
    try {
      await flushTicks(60);
      assert.ok(drawerMounted.container.querySelector('.dossier-demo-notice'), 'FindingDrawer must render .dossier-demo-notice');
      assert.match(drawerMounted.container.textContent, /Demo \/ sample record/);
      assert.match(drawerMounted.container.textContent, /\[SAMPLE DEMO DATA\]/);
      assertRenderedA11y(drawerMounted.container.innerHTML, 'FindingDrawer demo');
    } finally {
      await drawerMounted.cleanup();
    }

    // 3. FindingsPage PulseItem
    const findingsMounted = await mountDom(
      () =>
        wrapProviders(
          React.createElement(FindingsPage, {
            onSelectFinding: () => {},
            refreshTick: 0,
          }),
        ),
      { url: 'https://aiwatchdogs.in/findings' },
    );
    try {
      await flushTicks(60);
      assert.match(findingsMounted.container.innerHTML, /badge-demo-sample/);
      assert.match(findingsMounted.container.textContent, /Demo \/ sample/);
    } finally {
      await findingsMounted.cleanup();
    }

    // 4. HomePage finding wire
    const homeHtml = renderHtml(
      wrapProviders(
        React.createElement(HomePage, {
          head: {
            verified_count: 1,
            findings_total: 1,
            missions: [],
            recent_findings: [baseFinding],
            contributors: [],
          },
          swarmLive: null,
          effectiveWorkingNow: 0,
          swarmLiveLoading: false,
          sseStatus: 'connecting',
          loading: false,
          onOpenJoin: () => {},
          onSelectFinding: () => {},
        }),
      ),
    );
    assert.match(homeHtml, /badge-demo-sample/);
    assert.match(homeHtml, /Demo \/ sample/);

    // 5. TreasurySponsorsPage demo ledger entry
    const treasuryMounted = await mountDom(
      () =>
        wrapProviders(
          React.createElement(TreasurySponsorsPage, {
            mode: 'ledger',
            onOpenJoin: () => {},
          }),
        ),
      { url: 'https://aiwatchdogs.in/ledger' },
    );
    try {
      await treasuryMounted.act(async () => {
        await flushTicks(60);
      });
      assert.match(treasuryMounted.container.innerHTML, /badge-demo-sample/);
      assert.match(treasuryMounted.container.textContent, /Demo \/ sample/);
    } finally {
      await treasuryMounted.cleanup();
    }
  } finally {
    globalThis.fetch = origFetch;
  }

  // 6. WCAG AA contrast for .badge-demo-sample & .dossier-demo-notice in both themes
  const themes = parseCssThemeVars(readWeb('src/styles/tokens.css'));
  assertWcagContrast(
    themes.light,
    [
      ['--in-work-ink', '--saffron-wash', '.badge-demo-sample'],
      ['--ink', '--saffron-wash', '.dossier-demo-notice body'],
    ],
    4.5,
    'light',
  );
  assertWcagContrast(
    themes.dark,
    [
      ['--in-work-ink', '--saffron-wash', '.badge-demo-sample'],
      ['--ink', '--saffron-wash', '.dossier-demo-notice body'],
    ],
    4.5,
    'dark',
    themes.light,
  );
});

/* ============================================================================
   8. VF-W2-L02: theme-init.js stamps stale-reload throttle only on real reload
   ============================================================================ */

test('VF-W2-L02: theme-init.js does not stamp 60s throttle on offline/5xx blips and deduplicates in-flight probes', async () => {
  const scriptSrc = readWeb('public/theme-init.js');

  function makeSandbox({ onLine = true, fetchImpl }) {
    const dom = createMiniDom('https://aiwatchdogs.in/projects');
    let reloadCount = 0;
    let fetchCount = 0;
    let onlineFlag = onLine;
    let currentFetch = fetchImpl;
    const ssMap = new Map();
    const sessionStorage = {
      getItem: (k) => (ssMap.has(String(k)) ? ssMap.get(String(k)) : null),
      setItem: (k, v) => ssMap.set(String(k), String(v)),
    };
    const navObj = {
      get onLine() {
        return onlineFlag;
      },
    };
    dom.window.sessionStorage = sessionStorage;
    Object.defineProperty(dom.window, 'navigator', { value: navObj, configurable: true });
    dom.window.location.reload = () => {
      reloadCount += 1;
    };
    dom.window.fetch = (...args) => {
      fetchCount += 1;
      return currentFetch(...args);
    };
    const sandbox = {
      window: dom.window,
      document: dom.document,
      navigator: navObj,
      localStorage: dom.window.localStorage,
      sessionStorage,
      fetch: dom.window.fetch,
      Date,
      Number,
      String,
      RegExp,
      Promise,
      setTimeout,
      clearTimeout,
    };
    vm.runInNewContext(scriptSrc, sandbox);
    return {
      trigger: () => dom.window.dispatchEvent(new dom.window.CustomEvent('vite:preloadError')),
      setOnline: (v) => { onlineFlag = v; },
      setFetch: (fn) => { currentFetch = fn; },
      getReloads: () => reloadCount,
      getFetches: () => fetchCount,
      getStamp: () => sessionStorage.getItem('aw.staleReload'),
    };
  }

  // Scenario A: Offline blip -> no throttle stamped -> online recovery reloads immediately
  const sbA = makeSandbox({
    onLine: false,
    fetchImpl: async () =>
      new Response('<!doctype html><html></html>', {
        status: 200,
        headers: { 'content-type': 'text/html' },
      }),
  });
  sbA.trigger();
  await flushTicks(20);
  assert.equal(sbA.getReloads(), 0);
  assert.equal(sbA.getFetches(), 0);
  assert.equal(sbA.getStamp(), null, 'Offline skip must NOT stamp sessionStorage throttle');

  sbA.setOnline(true);
  sbA.trigger();
  await flushTicks(20);
  assert.equal(sbA.getReloads(), 1, 'Online recovery immediately after offline skip must reload');
  assert.ok(sbA.getStamp(), 'Throttle must be stamped when actually reloading');

  // Scenario B: HTTP 503 blip -> no throttle stamped -> subsequent 200 text/html reloads
  const sbB = makeSandbox({
    onLine: true,
    fetchImpl: async () =>
      new Response('Service unavailable', { status: 503, headers: { 'content-type': 'text/html' } }),
  });
  sbB.trigger();
  await flushTicks(20);
  assert.equal(sbB.getReloads(), 0);
  assert.equal(sbB.getStamp(), null, 'HTTP 503 skip must NOT stamp sessionStorage throttle');

  sbB.setFetch(async () =>
    new Response('<!doctype html><html></html>', {
      status: 200,
      headers: { 'content-type': 'text/html; charset=utf-8' },
    }),
  );
  sbB.trigger();
  await flushTicks(20);
  assert.equal(sbB.getReloads(), 1, 'Recovery after 503 must succeed without waiting 60s');

  // Scenario C: Concurrent chunk errors while fetch is in flight deduplicate to 1 fetch
  let resolveFetch;
  const sbC = makeSandbox({
    onLine: true,
    fetchImpl: () =>
      new Promise((resolve) => {
        resolveFetch = resolve;
      }),
  });
  sbC.trigger();
  sbC.trigger();
  sbC.trigger();
  assert.equal(sbC.getFetches(), 1, 'Concurrent chunk errors must deduplicate via inFlight flag');
  resolveFetch(
    new Response('<!doctype html><html></html>', {
      status: 200,
      headers: { 'content-type': 'text/html' },
    }),
  );
  await flushTicks(20);
  assert.equal(sbC.getReloads(), 1);
});

/* ============================================================================
   9. VF-W2-L03: webmcp.ts keeps abort timer active across response body reads
   ============================================================================ */

test('VF-W2-L03: webmcp fetchWithTimeout aborts stalled response bodies after headers resolve', async () => {
  const origFetch = globalThis.fetch;
  let capturedSignal = null;
  globalThis.fetch = async (_url, init) => {
    capturedSignal = init?.signal ?? null;
    return {
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: () =>
        new Promise((_resolve, reject) => {
          if (capturedSignal) {
            capturedSignal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
          }
        }),
    };
  };

  try {
    await assert.rejects(
      () => webmcp.fetchWithTimeout('/api/stalled-body', {}, async (res) => res.text(), 40),
      /Request timed out after 40ms fetching \/api\/stalled-body/,
      'Stalled response body must time out cleanly after headers resolve',
    );
    assert.equal(capturedSignal?.aborted, true, 'AbortController signal must remain active and fire during body read');
  } finally {
    globalThis.fetch = origFetch;
  }
});

/* ============================================================================
   10. VF-W2-L04: METHODOLOGY_DESCRIPTIONS includes M5 and all registered codes
   ============================================================================ */

test('VF-W2-L04: METHODOLOGY_DESCRIPTIONS registers M5 and every active engine methodology code', () => {
  const requiredCodes = [
    'M1', 'M2', 'M3', 'M4', 'M5', 'M6', 'M7', 'M8',
    'P1', 'UB1', 'OR1', 'P5', 'P6', 'P7', 'P8', 'P9', 'P10',
    'W1', 'R1', 'S1', 'X1',
  ];
  for (const code of requiredCodes) {
    const entry = utils.METHODOLOGY_DESCRIPTIONS[code];
    assert.ok(entry?.name && entry.name.length > 5, `METHODOLOGY_DESCRIPTIONS.${code}.name must exist`);
    assert.ok(entry?.rule && entry.rule.length > 20, `METHODOLOGY_DESCRIPTIONS.${code}.rule must exist`);
  }
  assert.match(utils.METHODOLOGY_DESCRIPTIONS.M5.name, /March Rush|Expenditure Pacing|Budget Variance/i);
  assert.match(utils.METHODOLOGY_DESCRIPTIONS.M5.rule, /GFR 2017 Rule 62\(3\)/);
  assert.match(utils.METHODOLOGY_DESCRIPTIONS.M5.rule, /25%/);
});
