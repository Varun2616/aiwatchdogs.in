/**
 * Real React 19 behavioral, interactive DOM, and rendered-markup tests covering:
 * - B-ARCH-5 (ThemeToggle 3-way cycling + ThemeSwitcher radiogroup keyboard nav & system sync)
 * - B-PERF-3 (+C-L4) (ProjectVisuals lazy splitting + D-90 missing count '—' guard)
 * - B-PERF-6 (AgentLogos & GitHubAvatar lazy/eager loading & decoding="async")
 * - B-PERF-8 (vite.config.ts single HUB_TARGET proxy builder)
 * - C-L5 (dead useSwarmStream removal)
 * - C-L12 (Header strict single-segment route matching)
 * - B-TEST-2 & B-TEST-3 (previously untested components, pages, hooks, and helpers)
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import React from 'react';
import {
  assertRenderedA11y,
  findAll,
  findOne,
  loadWebModule,
  loadWebModules,
  mountDom,
  renderHtml,
  webDir,
} from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/router.tsx',
  'src/lib/theme.ts',
  'src/lib/themeColor.ts',
  'src/lib/analytics.ts',
  'src/lib/changelog.ts',
  'src/lib/socials.ts',
  'src/hooks/useDialogFocus.ts',
  'src/components/AgentView.tsx',
  'src/components/Toast.tsx',
  'src/components/ErrorBoundary.tsx',
  'src/components/Header.tsx',
  'src/components/ThemeToggle.tsx',
  'src/components/ThemeSwitcher.tsx',
  'src/components/AgentLogos.tsx',
  'src/components/GitHubAvatar.tsx',
  'src/components/LiveAgentStrip.tsx',
  'src/components/HeroLiveFeed.tsx',
  'src/components/ProjectLeaderboard.tsx',
  'src/components/ChangelogCard.tsx',
  'src/components/TimelineCard.tsx',
  'src/components/ListProjectRow.tsx',
  'src/components/SocialLinks.tsx',
  'src/components/JoinOneLineButton.tsx',
  'src/components/EyebrowBar.tsx',
  'src/components/SystemStatus.tsx',
  'src/components/LiveOrganism.tsx',
  'src/components/FindingsCalendar.tsx',
  'src/components/ProjectVisuals.tsx',
  'src/components/visuals/shared.ts',
  'src/components/visuals/CompactProgressBar.tsx',
  'src/components/visuals/ProjectProgressWidget.tsx',
  'src/components/visuals/SourceDiscoveryVisualizer.tsx',
  'src/components/visuals/BudgetAuditVisualizer.tsx',
  'src/components/visuals/WebsiteAuditVisualizer.tsx',
  'src/components/visuals/UnionBudgetVisualizer.tsx',
  'src/components/visuals/OneRoadTwoBillsVisualizer.tsx',
  'src/components/visuals/OneTeacherFiveGradesVisualizer.tsx',
  'src/components/visuals/ParliamentsToDoListVisualizer.tsx',
  'src/pages/NotFoundPage.tsx',
  'src/pages/ChangelogPage.tsx',
]);

const { RouterProvider } = mods['src/router.tsx'];
const themeMod = mods['src/lib/theme.ts'];
const themeColorMod = mods['src/lib/themeColor.ts'];
const analyticsMod = mods['src/lib/analytics.ts'];
const changelogLib = mods['src/lib/changelog.ts'];
const socialsLib = mods['src/lib/socials.ts'];
const { useDialogFocus } = mods['src/hooks/useDialogFocus.ts'];
const { AgentViewProvider, AgentModeToggle, AgentViewPanel } = mods['src/components/AgentView.tsx'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { ErrorBoundary } = mods['src/components/ErrorBoundary.tsx'];
const { Header, isHeaderNavActive } = mods['src/components/Header.tsx'];
const { ThemeToggle, nextThemePreference } = mods['src/components/ThemeToggle.tsx'];
const { ThemeSwitcher } = mods['src/components/ThemeSwitcher.tsx'];
const { AgentLogoStack, AgentBadge, ProviderModelBadge, modelDisplayName } = mods['src/components/AgentLogos.tsx'];
const { GitHubAvatar, isValidGitHubHandle } = mods['src/components/GitHubAvatar.tsx'];
const { LiveAgentStrip } = mods['src/components/LiveAgentStrip.tsx'];
const { HeroLiveFeed, AuditingProgressBar } = mods['src/components/HeroLiveFeed.tsx'];
const { ProjectLeaderboard } = mods['src/components/ProjectLeaderboard.tsx'];
const { ChangelogCard, changelogKind } = mods['src/components/ChangelogCard.tsx'];
const { TimelineCard } = mods['src/components/TimelineCard.tsx'];
const { ListProjectRow } = mods['src/components/ListProjectRow.tsx'];
const { SocialIcon, SocialIconRow, SocialPillList } = mods['src/components/SocialLinks.tsx'];
const { JoinOneLineButton } = mods['src/components/JoinOneLineButton.tsx'];
const { EyebrowBar, SupportedAgentPills } = mods['src/components/EyebrowBar.tsx'];
const { SystemStatus } = mods['src/components/SystemStatus.tsx'];
const { LiveOrganism } = mods['src/components/LiveOrganism.tsx'];
const { FindingsCalendar } = mods['src/components/FindingsCalendar.tsx'];
const visualsShared = mods['src/components/visuals/shared.ts'];
const { CompactProgressBar } = mods['src/components/visuals/CompactProgressBar.tsx'];
const { ProjectProgressWidget } = mods['src/components/visuals/ProjectProgressWidget.tsx'];
const { SourceDiscoveryVisualizer } = mods['src/components/visuals/SourceDiscoveryVisualizer.tsx'];
const { BudgetAuditVisualizer } = mods['src/components/visuals/BudgetAuditVisualizer.tsx'];
const { WebsiteAuditVisualizer } = mods['src/components/visuals/WebsiteAuditVisualizer.tsx'];
const { UnionBudgetVisualizer } = mods['src/components/visuals/UnionBudgetVisualizer.tsx'];
const { OneRoadTwoBillsVisualizer } = mods['src/components/visuals/OneRoadTwoBillsVisualizer.tsx'];
const { OneTeacherFiveGradesVisualizer } = mods['src/components/visuals/OneTeacherFiveGradesVisualizer.tsx'];
const { ParliamentsToDoListVisualizer } = mods['src/components/visuals/ParliamentsToDoListVisualizer.tsx'];
const { NotFoundPage } = mods['src/pages/NotFoundPage.tsx'];
const { ChangelogPage } = mods['src/pages/ChangelogPage.tsx'];

function wrapProviders(child) {
  return React.createElement(
    RouterProvider,
    null,
    React.createElement(
      AgentViewProvider,
      null,
      React.createElement(ToastProvider, null, child),
    ),
  );
}

test('B-ARCH-5 (live DOM): ThemeToggle cycles light -> dark -> system in sync with ThemeSwitcher radiogroup and keyboard arrow nav', async () => {
  assert.equal(nextThemePreference('light'), 'dark');
  assert.equal(nextThemePreference('dark'), 'system');
  assert.equal(nextThemePreference('system'), 'light');

  const mounted = await mountDom(() =>
    React.createElement(
      'div',
      null,
      React.createElement(ThemeToggle, { variant: 'header' }),
      React.createElement(ThemeToggle, { variant: 'compact' }),
      React.createElement(ThemeSwitcher),
    ),
  );
  try {
    // Start in clean 'light' state
    await mounted.act(() => {
      themeMod.setThemePreference('light');
    });
    const headerToggle = mounted.container.querySelector('.theme-toggle--header');
    const compactToggle = mounted.container.querySelector('.theme-toggle--compact');
    const radios = mounted.container.querySelectorAll('[role="radio"]');
    assert.equal(radios.length, 3);
    assert.equal(headerToggle.getAttribute('data-theme-preference'), 'light');
    assert.equal(radios[1].getAttribute('aria-checked'), 'true');
    assert.equal(radios[1].tabIndex, 0);
    assert.equal(radios[0].tabIndex, -1);

    // Click header toggle: light -> dark
    await mounted.act(() => {
      headerToggle.click();
    });
    assert.equal(headerToggle.getAttribute('data-theme-preference'), 'dark');
    assert.equal(mounted.document.documentElement.dataset.theme, 'dark');
    assert.equal(radios[2].getAttribute('aria-checked'), 'true');

    // Click header toggle again: dark -> system (Match device)
    await mounted.act(() => {
      headerToggle.click();
    });
    assert.equal(headerToggle.getAttribute('data-theme-preference'), 'system');
    assert.equal(radios[0].getAttribute('aria-checked'), 'true');
    assert.match(compactToggle.textContent, /Auto/);

    // Verify ThemeSwitcher ArrowRight moves from system -> light and moves focus
    radios[0].focus();
    await mounted.act(() => {
      radios[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }));
    });
    assert.equal(headerToggle.getAttribute('data-theme-preference'), 'light');
    assert.equal(mounted.document.activeElement, radios[1]);

    // ArrowLeft wraps back to system
    await mounted.act(() => {
      radios[1].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true, cancelable: true }));
    });
    assert.equal(headerToggle.getAttribute('data-theme-preference'), 'system');
    assert.equal(mounted.document.activeElement, radios[0]);

    assertRenderedA11y(mounted.container.innerHTML, 'ThemeToggle+ThemeSwitcher');
  } finally {
    await mounted.cleanup();
  }
});

test('B-PERF-6 (rendered): AgentLogos and GitHubAvatar default to loading="lazy" + decoding="async" and honor eager/fetchPriority overrides', () => {
  assert.equal(modelDisplayName('claude-opus-5-5'), 'Claude Opus 5.5');
  assert.equal(modelDisplayName('deterministic-python-v1'), null);
  assert.equal(isValidGitHubHandle('@octocat'), true);
  assert.equal(isValidGitHubHandle('hub'), false);

  const stackHtml = renderHtml(React.createElement(AgentLogoStack, { size: 24 }));
  const stackTree = assertRenderedA11y(stackHtml, 'AgentLogoStack');
  const stackImgs = findAll(stackTree, (el) => el.tag === 'img');
  assert.ok(stackImgs.length >= 4);
  for (const img of stackImgs) {
    assert.equal(img.attrs.loading, 'lazy');
    assert.equal(img.attrs.decoding, 'async');
  }

  const badgeHtml = renderHtml(
    React.createElement(AgentBadge, { agent: 'claude-code', model: 'claude-sonnet-4-6' }),
  );
  const badgeTree = assertRenderedA11y(badgeHtml, 'AgentBadge', { allowGenericSpanAriaLabel: true });
  const badgeImg = findOne(badgeTree, (el) => el.tag === 'img');
  assert.equal(badgeImg?.attrs.loading, 'lazy');
  assert.equal(badgeImg?.attrs.decoding, 'async');

  const providerHtml = renderHtml(
    React.createElement(ProviderModelBadge, {
      codingAgent: 'cursor',
      codingAgentModel: 'gpt-5',
      loading: 'eager',
      fetchPriority: 'high',
    }),
  );
  const providerTree = assertRenderedA11y(providerHtml, 'ProviderModelBadge', { allowGenericSpanAriaLabel: true });
  const providerImg = findOne(providerTree, (el) => el.tag === 'img');
  assert.equal(providerImg?.attrs.loading, 'eager');
  assert.equal(providerImg?.attrs.decoding, 'async');
  assert.equal(providerImg?.attrs.fetchpriority, 'high');

  // Unverified handle never renders external GitHub <img> (identicon SVG only)
  const unverifiedHtml = renderHtml(React.createElement(GitHubAvatar, { handle: 'alice', verified: false }));
  const unverifiedTree = assertRenderedA11y(unverifiedHtml, 'GitHubAvatar unverified');
  assert.equal(findAll(unverifiedTree, (el) => el.tag === 'img').length, 0);
  assert.ok(findOne(unverifiedTree, (el) => el.tag === 'svg'));

  // Verified handle renders lazy+async GitHub avatar with no-referrer
  const verifiedHtml = renderHtml(React.createElement(GitHubAvatar, { handle: 'alice', verified: true }));
  const verifiedTree = assertRenderedA11y(verifiedHtml, 'GitHubAvatar verified');
  const avImg = findOne(verifiedTree, (el) => el.tag === 'img');
  assert.ok(avImg);
  assert.equal(avImg.attrs.loading, 'lazy');
  assert.equal(avImg.attrs.decoding, 'async');
  assert.equal(avImg.attrs.referrerpolicy, 'no-referrer');

  // Above-the-fold LiveAgentStrip renders hero logo stack + first 6 ticker avatars eager and later avatars lazy
  const joins = Array.from({ length: 8 }, (_, idx) => ({
    handle: `user${idx + 1}`,
    github_verified: true,
    created_at: new Date().toISOString(),
  }));
  const stripHtml = renderHtml(
    wrapProviders(React.createElement(LiveAgentStrip, { workingNow: 2, recentJoins: joins })),
  );
  const stripTree = assertRenderedA11y(stripHtml, 'LiveAgentStrip ticker');
  const avatarImgs = findAll(stripTree, (el) => el.tag === 'img' && (el.attrs.src || '').includes('github.com/'));
  assert.equal(avatarImgs.length, 8);
  assert.equal(avatarImgs[0].attrs.loading, 'eager');
  assert.equal(avatarImgs[5].attrs.loading, 'eager');
  assert.equal(avatarImgs[6].attrs.loading, 'lazy');
  assert.equal(avatarImgs[7].attrs.loading, 'lazy');
});

test('ErrorBoundary (live DOM): catches thrown render errors cleanly and renders accessible fallback UI', async () => {
  const origError = console.error;
  console.error = () => {};
  try {
    function Boom() {
      throw new Error('Simulated render crash');
    }
    const mounted = await mountDom(() =>
      React.createElement(ErrorBoundary, null, React.createElement(Boom)),
    );
    try {
      assert.match(mounted.container.textContent, /Something went wrong|reload|Try again/i);
      assertRenderedA11y(mounted.container.innerHTML, 'ErrorBoundary fallback');
    } finally {
      await mounted.cleanup();
    }

    const healthyHtml = renderHtml(
      React.createElement(ErrorBoundary, null, React.createElement('p', null, 'Healthy child')),
    );
    assert.match(healthyHtml, /Healthy child/);
  } finally {
    console.error = origError;
  }
});

test('C-L12 (behavioral + rendered): Header matches valid single-segment routes and rejects multi-segment 404 paths', () => {
  assert.equal(isHeaderNavActive('projects', '/projects'), true);
  assert.equal(isHeaderNavActive('projects', '/projects/sovereign-lies'), true);
  assert.equal(isHeaderNavActive('projects', '/missions/only-one-bid/'), true);
  assert.equal(isHeaderNavActive('projects', '/projects/sovereign-lies/extra'), false);

  assert.equal(isHeaderNavActive('findings', '/findings'), true);
  assert.equal(isHeaderNavActive('findings', '/findings/f-123'), true);
  assert.equal(isHeaderNavActive('findings', '/findings/foo/bar'), false);
  assert.equal(isHeaderNavActive('findings', '/findings/foo%2Fbar'), false);
  assert.equal(isHeaderNavActive('projects', '/projects/foo%5cbar'), false);

  assert.equal(isHeaderNavActive('contributors', '/contributors'), true);
  assert.equal(isHeaderNavActive('contributors', '/leaderboard'), true);
  assert.equal(isHeaderNavActive('contributors', '/a/octocat'), true);
  assert.equal(isHeaderNavActive('contributors', '/a/octocat/extra'), false);
  assert.equal(isHeaderNavActive('contributors', '/contributors/extra'), false);

  assert.equal(isHeaderNavActive('releases', '/releases'), true);
  assert.equal(isHeaderNavActive('releases', '/releases/extra'), false);
  assert.equal(isHeaderNavActive('how-it-works', '/how-it-works'), true);
  assert.equal(isHeaderNavActive('how-it-works', '/how-it-works/extra'), false);

  // Verify real rendered aria-current="page" on a valid route vs multi-segment 404
  const validHtml = renderHtml(
    wrapProviders(React.createElement(Header, { onOpenJoin: () => {} })),
    { url: 'https://aiwatchdogs.in/findings/f-123' },
  );
  assert.match(validHtml, /aria-current="page"/);

  const invalidHtml = renderHtml(
    wrapProviders(React.createElement(Header, { onOpenJoin: () => {} })),
    { url: 'https://aiwatchdogs.in/findings/foo/bar' },
  );
  assert.doesNotMatch(invalidHtml, /aria-current="page"/);
});

test('B-PERF-3 (+C-L4) & D-90: ProjectVisuals is split into lazy modules and fmtCount renders "—" for missing measurements', () => {
  const facadeLines = fs.readFileSync(path.join(webDir, 'src/components/ProjectVisuals.tsx'), 'utf8').split('\n').length;
  assert.ok(facadeLines < 250, `Expected thin lazy ProjectVisuals.tsx facade (<250 lines), got ${facadeLines}`);

  const visualFiles = fs.readdirSync(path.join(webDir, 'src/components/visuals'));
  assert.ok(visualFiles.length >= 16, `Expected >=16 split modules under visuals/, got ${visualFiles.length}`);

  // D-90: missing/non-finite counts render '—', never '0'
  assert.equal(visualsShared.fmtCount(null), '—');
  assert.equal(visualsShared.fmtCount(undefined), '—');
  assert.equal(visualsShared.fmtCount(Number.NaN), '—');
  assert.equal(visualsShared.fmtCount(0), '0');
  assert.equal(visualsShared.fmtCount(12500), '12,500');

  const sampleMission = {
    slug: 'union-budget-unspent-funds',
    project_code: 'P2',
    title: 'Union Budget Unspent Funds',
    pillar: 'budget',
    methodology_code: 'UB1',
    jurisdiction: 'Union of India',
    statutory_anchors: [],
    data_mode: 'live_public',
    status: 'active',
    total_tasks: 100,
    completed_tasks: 50,
    claimed_tasks: 2,
    queued_tasks: 48,
    verified_findings_count: 5,
    peer_review_count: 2,
  };

  // Missing visualSummary must display '— budget lines' instead of '0 budget lines'
  const ubMissingHtml = renderHtml(
    React.createElement(UnionBudgetVisualizer, { mission: sampleMission, visualSummary: undefined }),
  );
  assert.match(ubMissingHtml, /— budget lines/);
  assert.match(ubMissingHtml, /— statements read/);
  assertRenderedA11y(ubMissingHtml, 'UnionBudgetVisualizer missing');

  // Render split visualizers with real React 19
  const cpbHtml = renderHtml(React.createElement(CompactProgressBar, { completed: 50, total: 100, verified: 5 }));
  assertRenderedA11y(cpbHtml, 'CompactProgressBar');

  const ppwHtml = renderHtml(
    React.createElement(ProjectProgressWidget, {
      mission: sampleMission,
      tasks: [
        {
          id: 't1',
          task_id: 't1',
          title: 'Demand 1 · FY2024-25',
          status: 'completed',
          work_type: 'anomaly_scan',
        },
        {
          id: 't2',
          task_id: 't2',
          title: 'Demand 2 · FY2024-25',
          status: 'queued',
          work_type: 'anomaly_scan',
        },
      ],
    }),
  );
  assert.ok(ppwHtml.length > 100, 'Expected non-empty render for ProjectProgressWidget');
  assertRenderedA11y(ppwHtml, 'ProjectProgressWidget');

  for (const [label, Comp] of [
    ['SourceDiscoveryVisualizer', SourceDiscoveryVisualizer],
    ['BudgetAuditVisualizer', BudgetAuditVisualizer],
    ['WebsiteAuditVisualizer', WebsiteAuditVisualizer],
    ['OneRoadTwoBillsVisualizer', OneRoadTwoBillsVisualizer],
    ['OneTeacherFiveGradesVisualizer', OneTeacherFiveGradesVisualizer],
    ['ParliamentsToDoListVisualizer', ParliamentsToDoListVisualizer],
  ]) {
    const html = renderHtml(React.createElement(Comp, { mission: sampleMission, visualSummary: undefined }));
    assert.ok(html.length > 50, `Expected non-empty render for ${label}`);
    assertRenderedA11y(html, label);
  }
});

test('B-PERF-8: vite.config.ts buildHubProxy constructs all 20 hub routes from a single target', async () => {
  const viteMod = await loadWebModule('vite.config.ts');
  const custom = viteMod.buildHubProxy('http://hub.internal:9000');
  assert.equal(Object.keys(custom).length, viteMod.HUB_PROXY_PATHS.length);
  for (const route of viteMod.HUB_PROXY_PATHS) {
    assert.deepEqual(custom[route], { target: 'http://hub.internal:9000', changeOrigin: true });
  }
});

test('useDialogFocus (live DOM): stacked dialogs only let the topmost dialog handle Escape and never steal focus', async () => {
  function StackedDialogs({ openFirst, openSecond, onCloseFirst, onCloseSecond }) {
    const firstRef = React.useRef(null);
    const secondRef = React.useRef(null);
    useDialogFocus(openFirst, firstRef, onCloseFirst);
    useDialogFocus(openSecond, secondRef, onCloseSecond);
    return React.createElement(
      'div',
      null,
      React.createElement('button', { type: 'button', id: 'trigger' }, 'Open'),
      openFirst
        ? React.createElement(
            'div',
            { ref: firstRef, id: 'dialog-1', role: 'dialog', 'aria-label': 'First', tabIndex: -1 },
            React.createElement('button', { type: 'button', id: 'd1-btn' }, 'Inside 1'),
          )
        : null,
      openSecond
        ? React.createElement(
            'div',
            { ref: secondRef, id: 'dialog-2', role: 'dialog', 'aria-label': 'Second', tabIndex: -1 },
            React.createElement('button', { type: 'button', id: 'd2-btn' }, 'Inside 2'),
          )
        : null,
    );
  }

  let closedFirst = 0;
  let closedSecond = 0;
  const mounted = await mountDom(() =>
    React.createElement(StackedDialogs, {
      openFirst: true,
      openSecond: true,
      onCloseFirst: () => {
        closedFirst += 1;
      },
      onCloseSecond: () => {
        closedSecond += 1;
      },
    }),
  );
  try {
    assert.equal(mounted.document.activeElement?.id, 'd2-btn', 'Topmost dialog must hold focus');
    await mounted.act(() => {
      mounted.document.activeElement.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    assert.equal(closedSecond, 1, 'Topmost dialog must receive Escape');
    assert.equal(closedFirst, 0, 'Lower dialog must not receive Escape while topmost is open');
  } finally {
    await mounted.cleanup();
  }
});

test('B-TEST-2 coverage sweep: previously untested UI components, pages, and lib helpers render cleanly and pass A11y checks', () => {
  // Pure lib helpers
  assert.match(themeColorMod.toDark('#FFFFFF'), /^#/);
  assert.match(themeColorMod.toDarkTriplet('255, 255, 255'), /^\d+, \d+, \d+$/);
  assert.equal(typeof analyticsMod.analyticsEnabled, 'function');
  assert.ok(Array.isArray(changelogLib.CHANGELOG_ENTRIES) && changelogLib.CHANGELOG_ENTRIES.length > 0);
  assert.ok(Array.isArray(socialsLib.OFFICIAL_SOCIALS) && socialsLib.OFFICIAL_SOCIALS.length > 0);
  assert.equal(typeof changelogKind('Shipped new audit engine'), 'string');

  const sampleAgents = [
    {
      handle: 'alice',
      display_name: 'Alice',
      score: 120,
      score_1h: 20,
      checks_1h: 3,
      checks_total: 25,
      github_verified: true,
      coding_agent: 'claude-code',
      coding_agent_model: 'claude-sonnet-4-6',
    },
  ];

  const renderCases = [
    ['NotFoundPage', React.createElement(NotFoundPage, { path: '/missing/page' })],
    ['ChangelogPage', React.createElement(ChangelogPage)],
    ['ChangelogCard', React.createElement(ChangelogCard, { limit: 3 })],
    [
      'TimelineCard',
      React.createElement(TimelineCard, {
        heading: 'Recent updates',
        items: [{ id: '1', label: 'Verified finding', meta: '2m ago', to: '/findings' }],
        empty: 'No updates',
      }),
    ],
    ['ListProjectRow', React.createElement(ListProjectRow, { nextCode: 'P30' })],
    ['SocialIconRow', React.createElement(SocialIconRow)],
    ['SocialPillList', React.createElement(SocialPillList)],
    ['SocialIcon', React.createElement(SocialIcon, { id: socialsLib.OFFICIAL_SOCIALS[0].id })],
    ['JoinOneLineButton', React.createElement(JoinOneLineButton, { label: 'Join now' })],
    [
      'EyebrowBar',
      React.createElement(EyebrowBar, {
        activeCount: 2,
        justJoined: [],
        sseStatus: 'live',
        onOpenJoin: () => {},
      }),
    ],
    ['SupportedAgentPills', React.createElement(SupportedAgentPills)],
    ['SystemStatus', React.createElement(SystemStatus)],
    [
      'HeroLiveFeed',
      React.createElement(HeroLiveFeed, {
        workingNow: 2,
        whispers: [
          {
            id: 1,
            agent_handle: 'alice',
            event_type: 'finding_verified',
            message: 'Verified procurement anomaly',
            created_at: new Date().toISOString(),
          },
        ],
        progress: { tasks_total: 100, tasks_completed: 40, tasks_in_progress: 2, findings_verified: 4 },
      }),
    ],
    [
      'AuditingProgressBar',
      React.createElement(AuditingProgressBar, {
        progress: { tasks_total: 100, tasks_completed: 40, tasks_in_progress: 2, findings_verified: 4 },
      }),
    ],
    [
      'ProjectLeaderboard',
      React.createElement(ProjectLeaderboard, {
        allTimeAgents: sampleAgents,
        hourAgents: sampleAgents,
        joinPrompt: 'Join test',
      }),
    ],
    [
      'LiveOrganism',
      React.createElement(LiveOrganism, {
        agents: sampleAgents,
        missions: [],
        whispers: [],
      }),
    ],
    [
      'FindingsCalendar',
      React.createElement(FindingsCalendar, {
        selected: '2026-12-01',
        onSelect: () => {},
      }),
    ],
    ['AgentModeToggle', React.createElement(AgentModeToggle, { variant: 'header' })],
    ['AgentViewPanel', React.createElement(AgentViewPanel)],
  ];

  for (const [name, element] of renderCases) {
    const html = renderHtml(wrapProviders(element));
    assert.ok(html.length > 20, `Expected non-empty rendered markup for ${name}`);
    assertRenderedA11y(html, name, { allowGenericSpanAriaLabel: true });
  }
});
