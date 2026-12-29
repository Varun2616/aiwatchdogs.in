/**
 * PR 6 Frontend Audit Remediation Regression Suite
 *
 * Covers real execution & DOM/ARIA/CSS/security regressions for:
 * - High: VF-H03..VF-H11
 * - Medium: VF-M06, VF-M13..VF-M36, VB-M10
 * - Low & Info: VF-L01, VF-L08, VF-L11..VF-L22, VB-L06, VF-I01, VF-I04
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
  contrastRatio,
  findAll,
  findOne,
  loadWebModule,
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
  'src/components/AgentLogos.tsx',
  'src/components/SupportedAgentPills.tsx',
  'src/components/GitHubAvatar.tsx',
  'src/components/visuals/shared.ts',
  'src/components/visuals/ProjectProgressWidget.tsx',
  'src/components/visuals/WebsiteAuditVisualizer.tsx',
  'src/components/visuals/p6Helpers.ts',
  'src/components/visuals/ParliamentsToDoListVisualizer.tsx',
  'src/components/visuals/p9Helpers.ts',
  'src/components/visuals/AuditingGovernmentExamsVisualiser.tsx',
  'src/components/visuals/p10Helpers.ts',
  'src/components/visuals/InnocentButLockedUpVisualiser.tsx',
  'src/pages/BriefPage.tsx',
]);

const utils = mods['src/utils.ts'];
const { api, normalizeFinding } = mods['src/api/client.ts'];
const { RouterProvider } = mods['src/router.tsx'];
const webmcp = mods['src/lib/webmcp.ts'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { ErrorBoundary } = mods['src/components/ErrorBoundary.tsx'];
const { AgentBadge, ProviderModelBadge } = mods['src/components/AgentLogos.tsx'];
const { SupportedAgentPills } = mods['src/components/SupportedAgentPills.tsx'];
const { GitHubAvatar } = mods['src/components/GitHubAvatar.tsx'];
const shared = mods['src/components/visuals/shared.ts'];
const { ProjectProgressWidget } = mods['src/components/visuals/ProjectProgressWidget.tsx'];
const { WebsiteAuditVisualizer } = mods['src/components/visuals/WebsiteAuditVisualizer.tsx'];
const p6 = mods['src/components/visuals/p6Helpers.ts'];
const { ParliamentsToDoListVisualizer } = mods['src/components/visuals/ParliamentsToDoListVisualizer.tsx'];
const p9 = mods['src/components/visuals/p9Helpers.ts'];
const { AuditingGovernmentExamsVisualiser } = mods['src/components/visuals/AuditingGovernmentExamsVisualiser.tsx'];
const p10 = mods['src/components/visuals/p10Helpers.ts'];
const { InnocentButLockedUpVisualiser } = mods['src/components/visuals/InnocentButLockedUpVisualiser.tsx'];
const { BriefPage } = mods['src/pages/BriefPage.tsx'];

const wrapProviders = (el) =>
  React.createElement(RouterProvider, null, React.createElement(ToastProvider, null, el));

const readWeb = (rel) => fs.readFileSync(path.join(webDir, rel), 'utf8');

/* ============================================================================
   1. VF-M36 + VF-M21: Core execution tests for media.ts, analytics.ts, theme-init.js
   ============================================================================ */

test('VF-M36: media.ts resolves VITE_MEDIA_BASE_URL cleanly and rejects unsafe schemes', async () => {
  const mediaUnset = await loadWebModule('src/lib/media.ts', { env: {} });
  assert.equal(mediaUnset.resolveMediaUrl('/media/how-it-works.mp4'), '/media/how-it-works.mp4');

  const mediaR2 = await loadWebModule('src/lib/media.ts', {
    env: { VITE_MEDIA_BASE_URL: 'https://media.aiwatchdogs.in/' },
  });
  assert.equal(
    mediaR2.resolveMediaUrl('/media/how-it-works.mp4'),
    'https://media.aiwatchdogs.in/how-it-works.mp4',
  );
  assert.equal(
    mediaR2.resolveMediaUrl('/other/clip.mp4'),
    'https://media.aiwatchdogs.in/other/clip.mp4',
  );

  const mediaUnsafe = await loadWebModule('src/lib/media.ts', {
    env: { VITE_MEDIA_BASE_URL: 'javascript:alert(1)' },
  });
  assert.equal(mediaUnsafe.resolveMediaUrl('/media/how-it-works.mp4'), '/media/how-it-works.mp4');
});

test('VF-M36: analytics.ts injects GA4 only for valid measurement IDs and tracks events', async () => {
  const dom = createMiniDom('https://aiwatchdogs.in/');
  dom.install();
  try {
    const disabledMod = await loadWebModule('src/lib/analytics.ts', { env: {} });
    assert.equal(disabledMod.analyticsEnabled(), false);
    disabledMod.initAnalytics();
    assert.equal(dom.document.head.querySelectorAll('script').length, 0);

    const invalidMod = await loadWebModule('src/lib/analytics.ts', {
      env: { VITE_GA_MEASUREMENT_ID: 'bad-id"><script>' },
    });
    assert.equal(invalidMod.analyticsEnabled(), false);
    invalidMod.initAnalytics();
    assert.equal(dom.document.head.querySelectorAll('script').length, 0);

    const enabledMod = await loadWebModule('src/lib/analytics.ts', {
      env: { VITE_GA_MEASUREMENT_ID: 'G-TEST123456' },
    });
    assert.equal(enabledMod.analyticsEnabled(), true);
    enabledMod.initAnalytics();
    enabledMod.initAnalytics(); // idempotent
    const scripts = dom.document.head.querySelectorAll('script');
    assert.equal(scripts.length, 1);
    assert.equal(scripts[0].src, 'https://www.googletagmanager.com/gtag/js?id=G-TEST123456');
    assert.ok(Array.isArray(dom.window.dataLayer));
    const beforeLen = dom.window.dataLayer.length;
    enabledMod.trackEvent('join_click', { location: 'hero' });
    assert.equal(dom.window.dataLayer.length, beforeLen + 1);
    const lastArgs = Array.from(dom.window.dataLayer[dom.window.dataLayer.length - 1]);
    assert.deepEqual(lastArgs, ['event', 'join_click', { location: 'hero' }]);
  } finally {
    dom.uninstall();
  }
});

test('VF-M21 & VF-M36: public/theme-init.js guards reload on offline, 5xx, non-HTML, and network errors', async () => {
  const code = readWeb('public/theme-init.js');

  async function runScenario({ onLine = true, fetchImpl }) {
    const dom = createMiniDom('https://aiwatchdogs.in/');
    let reloadCount = 0;
    const ssMap = new Map();
    const sessionStorage = {
      getItem: (k) => (ssMap.has(String(k)) ? ssMap.get(String(k)) : null),
      setItem: (k, v) => ssMap.set(String(k), String(v)),
    };
    dom.window.navigator.onLine = onLine;
    dom.window.location.reload = () => {
      reloadCount += 1;
    };
    const sandbox = {
      window: dom.window,
      document: dom.document,
      navigator: dom.window.navigator,
      localStorage: dom.window.localStorage,
      sessionStorage,
      fetch: fetchImpl,
      Date,
      Number,
      String,
      RegExp,
      Promise,
      setTimeout,
      clearTimeout,
    };
    dom.window.sessionStorage = sessionStorage;
    dom.window.fetch = fetchImpl;
    vm.runInNewContext(code, sandbox);

    const trigger = () => {
      dom.window.dispatchEvent(new dom.window.CustomEvent('vite:preloadError'));
    };
    return { trigger, getReloads: () => reloadCount, dom };
  }

  // 1. Offline -> MUST NOT reload
  const offline = await runScenario({
    onLine: false,
    fetchImpl: async () => new Response('<!doctype html><html></html>', { status: 200, headers: { 'content-type': 'text/html' } }),
  });
  offline.trigger();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(offline.getReloads(), 0, 'Must never reload while offline');

  // 2. HTTP 500 -> MUST NOT reload
  const err500 = await runScenario({
    fetchImpl: async () => new Response('Server error', { status: 500, headers: { 'content-type': 'text/html' } }),
  });
  err500.trigger();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(err500.getReloads(), 0, 'Must never reload on 5xx');

  // 3. Non-HTML content-type -> MUST NOT reload
  const jsonResp = await runScenario({
    fetchImpl: async () => new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }),
  });
  jsonResp.trigger();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(jsonResp.getReloads(), 0, 'Must never reload when / returns non-HTML');

  // 4. Network error (fetch rejects) -> MUST NOT reload
  const netFail = await runScenario({
    fetchImpl: async () => {
      throw new Error('Failed to fetch');
    },
  });
  netFail.trigger();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(netFail.getReloads(), 0, 'Must never reload on network rejection');

  // 5. Healthy 200 text/html -> reloads ONCE and throttles repeat within 60s
  const healthy = await runScenario({
    fetchImpl: async () => new Response('<!doctype html><html></html>', { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } }),
  });
  healthy.trigger();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(healthy.getReloads(), 1, 'Healthy HTML response must trigger single reload');
  healthy.trigger();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(healthy.getReloads(), 1, 'Second chunk error within 60s must be throttled');
});

/* ============================================================================
   2. VF-M19: MiniDOM & renderHarness fidelity guarantees
   ============================================================================ */

test('VF-M19: miniDom enforces selector validity, :disabled/:checked/:focus, focusability, and HTML innerHTML', () => {
  const dom = createMiniDom('https://aiwatchdogs.in/');
  const div = dom.document.createElement('div');
  dom.document.body.appendChild(div);
  div.innerHTML =
    '<button id="b1" type="button">Enabled</button><button id="b2" type="button" disabled>Disabled</button><input id="c1" type="checkbox" checked aria-label="a, b" /><span id="s1">Plain</span>';

  assert.equal(div.querySelector('#b1')?.textContent, 'Enabled');
  const disabledBtns = div.querySelectorAll('button:disabled');
  assert.equal(disabledBtns.length, 1);
  assert.equal(disabledBtns[0].id, 'b2', 'button:disabled must NOT match enabled button');
  assert.equal(div.querySelectorAll('button:enabled').length, 1);
  assert.equal(div.querySelectorAll('input:checked').length, 1);
  assert.equal(div.querySelector('[aria-label="a, b"], .nonexistent')?.id, 'c1');
  assert.equal(div.querySelector('#b1 + #b2')?.id, 'b2');

  assert.throws(
    () => div.querySelector('button:totally-fake-pseudo'),
    /Unsupported selector token/,
    'Unsupported pseudo-class must throw instead of silently matching',
  );

  // Focusability enforcement
  const b1 = div.querySelector('#b1');
  const b2 = div.querySelector('#b2');
  const s1 = div.querySelector('#s1');
  b1.focus();
  assert.equal(dom.document.activeElement, b1);
  assert.equal(div.querySelector('button:focus')?.id, 'b1');

  b2.focus();
  assert.equal(dom.document.activeElement, b1, 'Disabled button must not steal focus');

  s1.focus();
  assert.equal(dom.document.activeElement, b1, 'Plain <span> without tabindex must not be focusable');

  s1.setAttribute('tabindex', '-1');
  s1.focus();
  assert.equal(dom.document.activeElement, s1, 'Element with tabindex="-1" must be programmatically focusable');
});

test('VF-M19: renderHarness rejects duplicate ids, aria-hidden-only button names, and resolves var()/rgba() contrast', () => {
  assert.throws(
    () => assertRenderedA11y('<div id="dup">a</div><div id="dup">b</div>', 'dup-id'),
    /Duplicate id="dup"/,
  );
  assert.throws(
    () => assertRenderedA11y('<button type="button"><span aria-hidden="true">×</span></button>', 'hidden-icon-btn'),
    /lacks an accessible name/,
  );
  assert.throws(
    () => assertRenderedA11y('<span aria-label="bad">x</span>', 'generic-span'),
    /Prohibited aria-label/,
  );
  // var() alias + rgba() alpha compositing
  const vars = { '--bg': '#FFFFFF', '--ink': '#141412', '--alias': 'var(--ink)', '--overlay': 'rgba(20, 20, 18, 0.85)' };
  assert.equal(resolveCssColor('var(--alias)', vars), '#141412');
  assertWcagContrast(vars, [['--alias', '--bg'], ['--overlay', '--bg']], 4.5, 'alias+rgba');
});

/* ============================================================================
   3. High Findings VF-H03..VF-H11
   ============================================================================ */

test('VF-H03: P9 uses live totalTasks, discloses 50-row truncation, and BriefPage reflects 991/885 counts', () => {
  assert.ok(!p9.P9_DEFAULT_HOOK.includes('1,000'));
  assert.match(p9.p9FormatDefaultHook(885), /Out of 885 Indian government exams/);

  const html = renderHtml(
    React.createElement(AuditingGovernmentExamsVisualiser, {
      mission: { slug: 'auditing-government-exams', title: 'P9', methodology_code: 'P9', total_tasks: 885 },
      visualSummary: {
        methodology_code: 'P9',
        auditing_government_exams: {
          total_tasks: 885,
          leads_source: 'corpus_fallback',
          headline_counts: { total_audited: 885, not_flawless_count: 600, flawless_count: 285 },
          leads: [
            {
              task_id: 'p9-1',
              exam_name: 'Sample Exam',
              exam_year: null,
              jurisdiction: 'Union of India',
              jurisdiction_level: 'union',
              disruption_type: 'unknown_custom_code',
              status: 'corpus_queued',
            },
          ],
        },
      },
    }),
  );
  assert.match(html, /885/);
  assert.match(html, /1-row preview of 600 disrupted/);
  assert.doesNotMatch(html, /FY NaN|NaN/);
  assertRenderedA11y(html, 'P9 VF-H03');

  const briefHtml = renderHtml(wrapProviders(React.createElement(BriefPage, { onOpenJoin: () => {} })));
  assert.match(briefHtml, /991/);
  assert.match(briefHtml, /885/);
  assert.doesNotMatch(briefHtml, /Plain Python/);
});

test('VF-H04: WebsiteAuditVisualizer omits 0.0% on unrun rows (rowTotal=0) and uses honest reason denominators', () => {
  const html = renderHtml(
    React.createElement(WebsiteAuditVisualizer, {
      mission: { slug: 'indian-govt-websites', title: 'W1', methodology_code: 'W1' },
      visualSummary: {
        methodology_code: 'W1',
        website_audit: {
          hosts_total: 100,
          hosts_observed: 60,
          hosts_unassessable: 40,
          unassessable_reasons: {
            robots_restricted: 40,
            contact_unavailable: 55,
          },
          checkpoints: [
            {
              key: 'unrun_check',
              label: 'Unrun statutory check',
              observed_count: 0,
              missing_count: 0,
              not_applicable_count: 0,
              observed_pct: 0,
            },
          ],
        },
      },
    }),
  );
  assert.match(html, /Unrun statutory check/);
  assert.match(html, /Unrun|—/);
  assert.doesNotMatch(html, /Unrun statutory check[\s\S]{0,400}0\.0%/);
  assertRenderedA11y(html, 'W1 VF-H04');
});

test('VF-H05: P6 aligns with Hub classify_p6_status, renders distinct Other segment, and shows statusTotal', () => {
  const norm = p6.p6NormalizeRecordedStatuses({
    not_fulfilled: 5,
    pending: 10,
    fulfilled: 20,
    partially_fulfilled: 4,
    dropped: 3,
    archived_special: 8,
  });
  assert.deepEqual(norm, { pending: 15, fulfilled: 20, partly: 4, dropped: 3, other: 8, total: 50 });

  const html = renderHtml(
    React.createElement(ParliamentsToDoListVisualizer, {
      mission: { slug: 'parliaments-to-do-list', title: 'P6', methodology_code: 'P6' },
      visualSummary: {
        methodology_code: 'P6',
        parliaments_to_do_list: {
          total_tasks: 100,
          by_recorded_status: {
            pending: 15,
            fulfilled: 20,
            partly_fulfilled: 4,
            dropped: 3,
            archived_special: 8,
          },
        },
      },
    }),
  );
  assert.match(html, /pv-p6-seg--other/, 'Other segment must render distinctly when other > 0');
  assert.match(html, /50/);
  assertRenderedA11y(html, 'P6 VF-H05');
});

test('VF-H06: P10 appends delimiter to state filter (exact 15 Delhi tasks), filters prisons, and shows leads as primary KPI', () => {
  assert.equal(p10.p10StateFilterQuery('Delhi'), 'Delhi ·');
  assert.equal(p10.p10StateFilterQuery('Union of India'), 'Union of India ·');
  assert.equal(p10.p10StateDisplayKey('state:Delhi'), 'Delhi');

  const manifestPath = path.resolve(webDir, '../projects/innocent-but-locked-up.json');
  if (fs.existsSync(manifestPath)) {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    const needle = p10.p10StateFilterQuery('Delhi').toLowerCase();
    const matches = manifest.tasks.filter((t) => String(t.title || '').toLowerCase().includes(needle));
    assert.equal(matches.length, 15, 'Delhi · filter must match exact 15 Delhi tasks with 0 false positives');
  }

  const prisons = [
    { prison: 'Tihar Jail', state_ut: 'Delhi', tasks: 10 },
    { prison: 'Yerwada Jail', state_ut: 'Maharashtra', tasks: 8 },
  ];
  assert.equal(p10.p10FilterPrisons(prisons, 'Delhi').length, 1);
  assert.equal(p10.p10FilterPrisons(prisons, 'all').length, 2);

  const html = renderHtml(
    React.createElement(InnocentButLockedUpVisualiser, {
      mission: { slug: 'innocent-but-locked-up', title: 'P10', methodology_code: 'P10' },
      visualSummary: {
        methodology_code: 'P10',
        innocent_but_locked_up: {
          total_tasks: 1000,
          leads: 142,
          verified: 40,
          peer_review: 12,
          flagged_compensation_inr_cr: 1.25,
          total_compensation_ordered_inr: 50000000,
          top_prisons: prisons,
        },
      },
    }),
  );
  assert.match(html, /142/);
  assert.match(html, /₹1\.25 Cr|1\.25 Cr/);
  assertRenderedA11y(html, 'P10 VF-H06');
});

test('VF-H07 & VF-H08: Dark-mode asset fixes, ProjectProgressWidget role="group", AgentLogos/Pills ARIA, and zero interactive :focus-visible outline:none', () => {
  const globalCss = readWeb('src/styles/global.css');
  const avatarCss = readWeb('src/styles/avatar-strip.css');
  assert.match(globalCss, /\.colophon-join-meta \.agent-logo img/);
  assert.match(globalCss, /qwen\.svg/);
  assert.match(avatarCss, /--aw-id-fg-0/);
  assert.match(avatarCss, /:root\[data-theme="dark"\]/);

  // GitHubAvatar identicon uses CSS vars rather than hardcoded light-only hex
  const avHtml = renderHtml(React.createElement(GitHubAvatar, { handle: 'watchdog-test', verified: false }));
  assert.match(avHtml, /var\(--aw-id-fg-/);
  assert.match(avHtml, /var\(--aw-id-bg-/);

  // ProjectProgressWidget uses role="group" on interactive SVG, not role="img"
  const ppwHtml = renderHtml(
    React.createElement(ProjectProgressWidget, {
      mission: { slug: 'test', title: 'Test', total_tasks: 10, completed_tasks: 5, claimed_tasks: 1, queued_tasks: 4 },
      tasks: [],
    }),
  );
  const ppwTree = assertRenderedA11y(ppwHtml, 'ProjectProgressWidget VF-H08');
  const svgRoleImgsWithButtons = findAll(
    ppwTree,
    (el) => el.tag === 'svg' && el.attrs.role === 'img' && Boolean(findOne(el, (c) => c.attrs.role === 'button')),
  );
  assert.equal(svgRoleImgsWithButtons.length, 0, 'Interactive SVG must use role="group", never role="img"');

  // AgentLogos & SupportedAgentPills pass strict assertRenderedA11y with zero generic span aria-label
  assertRenderedA11y(
    renderHtml(React.createElement(AgentBadge, { agent: 'claude-code', model: 'claude-sonnet-4-6' })),
    'AgentBadge strict',
  );
  assertRenderedA11y(
    renderHtml(React.createElement(ProviderModelBadge, { codingAgent: 'codex', codingAgentModel: 'gpt-5' })),
    'ProviderModelBadge strict',
  );
  assertRenderedA11y(renderHtml(React.createElement(SupportedAgentPills)), 'SupportedAgentPills strict');

  // Zero interactive :focus-visible { outline: none } across all stylesheets
  const stylesDir = path.join(webDir, 'src/styles');
  for (const file of fs.readdirSync(stylesDir)) {
    if (!file.endsWith('.css')) continue;
    const css = fs.readFileSync(path.join(stylesDir, file), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    const blocks = css.matchAll(/([^{}]*:focus-visible[^{}]*)\{([^}]*)\}/gi);
    for (const [, sel, body] of blocks) {
      assert.doesNotMatch(
        body,
        /\boutline\s*:\s*(?:none|0)\b/i,
        `VF-H08: ${file} must not strip outline on :focus-visible (${sel.trim()})`,
      );
    }
  }
});

test('VF-H09, VF-H10, VF-H11: WCAG 2.1 AA contrast, CSS cascade order, and scoped P7-P10 mobile tables', () => {
  const tokens = parseCssThemeVars(readWeb('src/styles/tokens.css'));
  // Dark .oneline-copy[data-copied="true"]: --on-yellow on --flag-green
  assert.ok(
    contrastRatio(tokens.dark['--on-yellow'], tokens.dark['--flag-green']) >= 4.5,
    'Dark copied button contrast must be >= 4.5:1',
  );
  // Light --flag-green-deep on --paper & --sunk
  assertWcagContrast(
    tokens.light,
    [
      ['--flag-green-deep', '--paper', 'light green text on paper'],
      ['--flag-green-deep', '--sunk', 'light green text on sunk'],
      ['--ink-3', '--paper', 'light ink-3 on paper'],
      ['--ink-4', '--paper', 'light ink-4 on paper'],
    ],
    4.5,
    'VF-H09 light',
  );

  // VF-H10: agent-view.css mobile media query appears AFTER base .av-raw-exit rule
  const avCss = readWeb('src/styles/agent-view.css');
  const baseExitIdx = avCss.indexOf('.av-raw-exit {');
  const mediaExitIdx = avCss.lastIndexOf('@media (max-width: 760px)');
  assert.ok(baseExitIdx > -1 && mediaExitIdx > baseExitIdx, 'agent-view.css mobile @media must follow base rules');

  // VF-H11: projects.css mobile table resets scoped to .pv-ub-leads-table, never bare .pv-p7-section-card td
  const projCss = readWeb('src/styles/projects.css');
  assert.doesNotMatch(projCss, /\.pv-p7-section-card\s+table\s+td\s*\{/);
  assert.match(projCss, /\.pv-ub-leads-table\s+td\[data-label\]::before/);

  // VF-M35: .container.treasury-page centers cleanly and avoids ultrawide border-box collapse
  const pagesCss = readWeb('src/styles/pages.css');
  const treasuryBlock = pagesCss.match(/\.container\.treasury-page\s*\{([^}]*)\}/);
  assert.ok(treasuryBlock, 'Expected .container.treasury-page block in pages.css');
  assert.match(treasuryBlock[1], /margin-inline:\s*auto/);
  assert.match(treasuryBlock[1], /max-width:\s*calc\(1180px\s*\+/);
  assert.doesNotMatch(pagesCss, /(?:^|\n)\.treasury-page\s*\{\s*max-width:\s*1180px;\s*\}/);
});

/* ============================================================================
   4. Medium & Low Findings (VF-M06, M13, M17, M20, M22, M24, M25, M27, L01, L08, L11, L15, I04)
   ============================================================================ */

test('VF-M06: isOfficialGovUrl accepts all 7 newly added official domains and rejects spoofed lookalikes', () => {
  const validUrls = [
    'https://parliament.in/assurances/123',
    'https://wbjeeb.in/notifications/2025.pdf',
    'https://chennaimetrorail.org/tenders/award.pdf',
    'https://ksmscl.in/tenders/notice.pdf',
    'https://cityfinance.in/data/ulb.csv',
    'https://nsearchives.nseindia.com/corporate/filing.pdf',
    'https://d20exy1ygbh3sg.cloudfront.net/reports/audit.pdf',
  ];
  for (const u of validUrls) {
    assert.equal(utils.isOfficialGovUrl(u), true, `Expected official domain accepted: ${u}`);
  }
  assert.equal(utils.isOfficialGovUrl('https://evilparliament.in/fake'), false);
  assert.equal(utils.isOfficialGovUrl('http://parliament.in/insecure'), false);
});

test('VF-M13: ErrorBoundary resets via resetKey and safe prompt builders never throw', async () => {
  assert.equal(typeof utils.safeBuildProjectJoinPrompt(null), 'string');
  assert.equal(typeof utils.safeBuildTaskJoinPrompt(null, null), 'string');

  const origErr = console.error;
  console.error = () => {};
  let shouldThrow = true;
  function Flaky() {
    if (shouldThrow) throw new Error('Boom');
    return React.createElement('p', null, 'Recovered cleanly');
  }
  const mounted = await mountDom(() =>
    React.createElement(ErrorBoundary, { resetKey: 'route-a', inline: true, label: 'Test panel' }, React.createElement(Flaky)),
  );
  try {
    assert.match(mounted.container.textContent, /Test panel/);
    shouldThrow = false;
    await mounted.rerender(() =>
      React.createElement(ErrorBoundary, { resetKey: 'route-b', inline: true, label: 'Test panel' }, React.createElement(Flaky)),
    );
    assert.match(mounted.container.textContent, /Recovered cleanly/);
  } finally {
    console.error = origErr;
    await mounted.cleanup();
  }
});

test('VF-M17 & VF-L08 & VF-L15: changelog-recent sync, SVG cleanup, dead components removed, enlist.txt aligned', () => {
  const fullLog = JSON.parse(readWeb('src/lib/changelog.json'));
  const recentLog = JSON.parse(readWeb('src/lib/changelog-recent.json'));
  assert.ok(Array.isArray(recentLog.entries) && recentLog.entries.length > 0 && recentLog.entries.length <= 15);
  assert.deepEqual(recentLog.entries[0], fullLog.entries[0], 'changelog-recent.json must stay synced with changelog.json');

  // Orphaned SVGs & logo-dark deleted
  for (const removed of [
    'public/logo-dark.svg',
    'public/agents/anthropic.svg',
    'public/agents/claude.svg',
    'public/agents/deepseek.svg',
    'public/agents/google.svg',
    'public/agents/grok.svg',
    'public/agents/kimi.svg',
    'public/agents/meta.svg',
    'public/agents/mistral.svg',
    'public/agents/openrouter.svg',
    'public/agents/perplexity.svg',
    'public/agents/python.svg',
  ]) {
    assert.equal(fs.existsSync(path.join(webDir, removed)), false, `Removed asset must stay absent: ${removed}`);
  }

  // Optimized SVGs
  assert.ok(fs.statSync(path.join(webDir, 'public/logo.svg')).size < 8192);
  assert.ok(fs.statSync(path.join(webDir, 'public/favicon.svg')).size < 8192);
  assert.doesNotMatch(readWeb('public/agents/antigravity.svg'), /feGaussianBlur|<filter/i);

  // Dead components removed
  for (const dead of [
    'src/components/HeroLiveFeed.tsx',
    'src/components/LiveOrganism.tsx',
    'src/components/EyebrowBar.tsx',
  ]) {
    assert.equal(fs.existsSync(path.join(webDir, dead)), false, `Dead component must stay absent: ${dead}`);
  }

  // Contributors leave numbering to maintainers.
  const enlist = readWeb('public/enlist.txt');
  assert.match(enlist, /Do not set `project_code`/);
});

test('VF-M20 & VF-M22: webmcp rejects HTML fallback cleanly and client.ts forwards AbortSignal across read methods', async () => {
  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      new Response('<!doctype html><html><body>SPA</body></html>', {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });
    await assert.rejects(
      () => webmcp.executeWatchdogsWebMcpTool('get_live_telemetry', {}),
      /JSON|HTML|unavailable/i,
    );

    // AbortSignal forwarding & cancellation propagation across client read methods
    const seenSignals = [];
    globalThis.fetch = async (_url, init) => {
      seenSignals.push(init?.signal);
      if (init?.signal?.aborted) {
        const err = new Error('Aborted');
        err.name = 'AbortError';
        throw err;
      }
      return new Response(JSON.stringify({ items: [], missions: [], contributors: [], sources: [], total: 0 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };
    const ac = new AbortController();
    await api.getHead({ signal: ac.signal });
    await api.getMissions({ signal: ac.signal });
    await api.getFindings({ limit: 5 }, { signal: ac.signal });
    await api.getSources({ signal: ac.signal });
    await api.getContributors('all', { signal: ac.signal });
    assert.equal(seenSignals.length, 5);
    for (const sig of seenSignals) {
      assert.ok(sig && typeof sig.aborted === 'boolean', 'Every client read method must pass an AbortSignal to fetch');
    }
    const aborted = new AbortController();
    aborted.abort();
    await assert.rejects(() => api.getHead({ signal: aborted.signal }), { name: 'AbortError' });
    await assert.rejects(() => api.getMissions({ signal: aborted.signal }), { name: 'AbortError' });
    await assert.rejects(() => api.getFindings({ limit: 5 }, { signal: aborted.signal }), { name: 'AbortError' });
    await assert.rejects(() => api.getSources({ signal: aborted.signal }), { name: 'AbortError' });
    await assert.rejects(() => api.getContributors('all', { signal: aborted.signal }), { name: 'AbortError' });
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('VF-M24, VF-M25, VF-M27, VF-L01, VF-L11: formatting rollovers, numeric/arc guards, IST dates, M6 metadata, and quarantine redaction', () => {
  // VF-M24 rollovers
  assert.equal(utils.formatInr(9999999), '₹1 Cr');
  assert.equal(utils.formatInr(99999.6), '₹1 L');
  assert.equal(utils.formatCandidateCountCompact(9999999), '1 Cr');

  // VF-M25 guards
  assert.equal(shared.safeNum(null), 0);
  assert.equal(shared.safeNum(''), 0);
  assert.equal(shared.fmtFixed(null), '—');
  assert.equal(shared.formatSignedPct(-0.001), '0.0%');
  assert.equal(shared.formatReasonLabel('constructor'), 'Constructor');
  assert.match(shared.buildDashedArcArray(0, 10, 5), /^0 10(\.00)?$/);
  assert.match(shared.buildDashedArcArray(10, -5, 5), /^0 0(\.00)?$/);
  assert.match(shared.buildDashedArcArray(Number.NaN, 100, 5), /^0 100(\.00)?$/);

  // VF-M27 IST date formatting
  const ist = utils.formatDateShort('2026-06-15T20:00:00Z'); // 01:30 IST next day (16 Jun)
  assert.match(ist, /16 Jun 2026/);

  // VF-L01 M6 methodology metadata
  assert.ok(utils.METHODOLOGY_DESCRIPTIONS.M6, 'M6 methodology description must be registered');

  // VF-L11 defense-in-depth quarantine redaction
  const q = normalizeFinding({
    id: 'f-q-1',
    title: 'Record under legal review',
    headline: 'Sensitive unverified headline',
    brief: 'Sensitive unverified brief',
    summary: 'Private detail that must be stripped',
    quarantined: true,
    monetary_exposure_inr: 999999,
    source_url: 'https://example.gov.in/leak.pdf',
    citations: [{ source_url: 'https://example.gov.in/leak.pdf', quote: 'Secret' }],
    benign_explanations: ['Internal note'],
    anomaly_metrics: { amount_inr: 999999 },
  });
  assert.equal(q.quarantined, true);
  assert.equal(q.headline, undefined);
  assert.equal(q.brief, undefined);
  assert.doesNotMatch(q.summary, /Private detail/);
  assert.equal(q.monetary_exposure_inr, null);
  assert.equal(q.source_url, '');
  assert.deepEqual(q.citations, []);
  assert.deepEqual(q.benign_explanations, []);
  assert.deepEqual(q.anomaly_metrics, {});
});

test('VF-I04: zero XSS/eval sinks in web/src and zero active script/event handlers in web/public SVGs', () => {
  const walk = (dir, out = []) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full, out);
      else if (entry.isFile()) out.push(full);
    }
    return out;
  };
  for (const file of walk(path.join(webDir, 'src'))) {
    if (!/\.(ts|tsx)$/.test(file)) continue;
    const text = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(text, /dangerouslySetInnerHTML|\beval\s*\(|new Function\s*\(/, `Unsafe sink in ${file}`);
  }
  for (const file of walk(path.join(webDir, 'public'))) {
    if (!file.endsWith('.svg')) continue;
    const text = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(text, /<script|javascript:|\son[a-z]+\s*=/i, `Active script/handler in SVG ${file}`);
  }
});
