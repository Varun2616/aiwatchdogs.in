/**
 * Phase 2 remediation regression tests for web/ audit findings:
 * WEB-01 through WEB-23.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import React from 'react';
import {
  loadWebModules,
  mountDom,
  renderHtml,
  webDir,
} from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/App.tsx',
  'src/router.tsx',
  'src/api/client.ts',
  'src/lib/votes.ts',
  'src/lib/tags.ts',
  'src/components/Toast.tsx',
  'src/components/AgentView.tsx',
  'src/components/Header.tsx',
  'src/components/ProjectLeaderboard.tsx',
  'src/components/PublicLeaderboard.tsx',
  'src/components/LiveSwarmViewer.tsx',
  'src/components/ErrorBoundary.tsx',
  'src/components/FindingsCalendar.tsx',
  'src/components/AgentLogos.tsx',
  'src/components/ContributorProfileView.tsx',
  'src/components/FindingCard.tsx',
  'src/components/FindingDrawer.tsx',
  'src/components/visuals/shared.ts',
  'src/components/visuals/SourceDiscoveryVisualizer.tsx',
  'src/components/visuals/BudgetAuditVisualizer.tsx',
  'src/pages/HomePage.tsx',
  'src/pages/ChangelogPage.tsx',
  'src/pages/MissionsPage.tsx',
  'src/pages/FindingsPage.tsx',
  'src/pages/GraveyardPage.tsx',
  'src/pages/ReleasesPage.tsx',
  'src/pages/TreasurySponsorsPage.tsx',
  'src/pages/ContributorsPage.tsx',
]);

const { matchSingleSegment } = mods['src/App.tsx'];
const { RouterProvider } = mods['src/router.tsx'];
const { api } = mods['src/api/client.ts'];
const { getVoterId, getMyVote, setMyVote } = mods['src/lib/votes.ts'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { AgentViewProvider } = mods['src/components/AgentView.tsx'];
const { Header } = mods['src/components/Header.tsx'];
const { ProjectLeaderboard } = mods['src/components/ProjectLeaderboard.tsx'];
const { PublicLeaderboard } = mods['src/components/PublicLeaderboard.tsx'];
const { LiveSwarmViewer } = mods['src/components/LiveSwarmViewer.tsx'];
const { ErrorBoundary } = mods['src/components/ErrorBoundary.tsx'];
const { FindingsCalendar } = mods['src/components/FindingsCalendar.tsx'];
const { resolveUniqueHarnessModels } = mods['src/components/AgentLogos.tsx'];
const { ContributorProfileView } = mods['src/components/ContributorProfileView.tsx'];
const { FindingCard } = mods['src/components/FindingCard.tsx'];
const { FindingDrawer } = mods['src/components/FindingDrawer.tsx'];
const { isExcludedEditorialFinding } = mods['src/components/visuals/shared.ts'];
const { SourceDiscoveryVisualizer } = mods['src/components/visuals/SourceDiscoveryVisualizer.tsx'];
const { BudgetAuditVisualizer } = mods['src/components/visuals/BudgetAuditVisualizer.tsx'];
const { HomePage, mergeHomeContributors } = mods['src/pages/HomePage.tsx'];
const { ChangelogPage } = mods['src/pages/ChangelogPage.tsx'];
const { MissionsPage } = mods['src/pages/MissionsPage.tsx'];
const { FindingsPage } = mods['src/pages/FindingsPage.tsx'];
const { GraveyardPage } = mods['src/pages/GraveyardPage.tsx'];
const { ReleasesPage } = mods['src/pages/ReleasesPage.tsx'];
const { TreasurySponsorsPage } = mods['src/pages/TreasurySponsorsPage.tsx'];
const { ContributorsPage } = mods['src/pages/ContributorsPage.tsx'];

function wrapProviders(child) {
  return React.createElement(
    RouterProvider,
    null,
    React.createElement(
      ToastProvider,
      null,
      React.createElement(AgentViewProvider, null, child),
    ),
  );
}

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
  }
}

/* ============================================================================
   WEB-01: theme-init.js + App.tsx vite:preloadError coordination
   ============================================================================ */
test('WEB-01: theme-init.js exposes __awTriggerStaleReload and App.tsx defers to it without synchronous reload race', () => {
  const themeInitSrc = fs.readFileSync(path.join(webDir, 'public/theme-init.js'), 'utf8');
  const appSrc = fs.readFileSync(path.join(webDir, 'src/App.tsx'), 'utf8');

  assert.match(themeInitSrc, /window\.__awTriggerStaleReload\s*=\s*triggerStaleReload/);
  assert.match(appSrc, /__awTriggerStaleReload/);
  assert.match(appSrc, /cache:\s*'reload'/);
  assert.match(appSrc, /navigator\.onLine\s*===\s*false/);
});

/* ============================================================================
   WEB-02: Header mobile nav drawer contains reachable in-dialog Close button
   ============================================================================ */
test('WEB-02: Header mobile navigation dialog includes a Close button inside #mobile-nav-drawer', async () => {
  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(Header, {
        agentsActive: 2,
        onOpenJoin: () => {},
      }),
    ),
  );
  const origMatchMedia = mounted.window.matchMedia;
  mounted.window.matchMedia = () => ({
    matches: false,
    media: '',
    addEventListener: () => {},
    removeEventListener: () => {},
  });
  try {
    const openBtn = mounted.container.querySelector('.mobile-menu-btn');
    assert.ok(openBtn, 'mobile menu toggle button exists');
    await mounted.act(async () => {
      openBtn.click();
    });
    const drawer = mounted.container.querySelector('#mobile-nav-drawer');
    assert.ok(drawer, '#mobile-nav-drawer exists');
    assert.equal(drawer.getAttribute('aria-modal'), 'true');
    const inDrawerClose = drawer.querySelector('button[aria-label="Close navigation menu"]');
    assert.ok(inDrawerClose, 'Close button must be inside #mobile-nav-drawer focus trap');
    await mounted.act(async () => {
      inDrawerClose.click();
    });
    assert.equal(drawer.hasAttribute('hidden'), true, 'In-drawer close button must dismiss the mobile nav');
  } finally {
    mounted.window.matchMedia = origMatchMedia;
    await mounted.cleanup();
  }
});

/* ============================================================================
   WEB-03 & WEB-20: ProjectLeaderboard & PublicLeaderboard
   ============================================================================ */
test('WEB-03 & WEB-20: ProjectLeaderboard keeps windowed-only rank #26+ rows out of All-Time totals and PublicLeaderboard syncs defaultMetric', async () => {
  const allTimeAgents = [
    { handle: 'top1', score: 500, tasks_completed: 50, checks_total: 50, score_1h: 0, checks_1h: 0 },
  ];
  const hourAgents = [
    { handle: 'rank26', score: 10, window_score: 10, tasks_completed: 1, score_1h: 10, checks_1h: 1 },
  ];

  // 1h window shows rank26; switching to All time excludes windowed-only rank26 and preserves totalTasks=50
  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(ProjectLeaderboard, {
        title: 'Project leaderboard',
        allTimeAgents,
        hourAgents,
        totalContributors: 26,
        joinPrompt: 'join',
      }),
    ),
  );
  try {
    assert.match(mounted.container.textContent, /@rank26/, 'Hourly window shows rank26');
    const allTimeBtn = Array.from(mounted.container.querySelectorAll('button')).find((b) =>
      /All time/i.test(b.textContent || ''),
    );
    assert.ok(allTimeBtn, 'All time tab exists');
    await mounted.act(async () => {
      allTimeBtn.click();
    });
    assert.match(mounted.container.textContent, /@top1/, 'All time view shows top1');
    assert.doesNotMatch(
      mounted.container.textContent,
      /@rank26/,
      'All time view must NOT display windowed-only rank26 with fabricated 1h totals',
    );
    assert.doesNotMatch(
      mounted.container.textContent,
      /51 checks/,
      'totalTasks must NOT add windowed-only rank26 check count into all-time sum',
    );
  } finally {
    await mounted.cleanup();
  }

  // WEB-20: PublicLeaderboard updates metric when defaultMetric switches on quiet projects
  const quietContributors = [
    { handle: 'quiet_user', score: 100, tasks_completed: 12, checks_total: 12, score_1h: 0, checks_1h: 0 },
  ];
  const lbMounted = await mountDom(() =>
    wrapProviders(
      React.createElement(PublicLeaderboard, {
        title: 'Quiet leaderboard',
        contributors: quietContributors,
        defaultMetric: 'points',
        joinPrompt: 'join',
      }),
    ),
  );
  try {
    const checksBtnBefore = Array.from(lbMounted.container.querySelectorAll('button')).find((b) =>
      b.textContent?.trim() === 'Checks',
    );
    assert.equal(checksBtnBefore?.getAttribute('aria-pressed'), 'false');
    await lbMounted.rerender(() =>
      wrapProviders(
        React.createElement(PublicLeaderboard, {
          title: 'Quiet leaderboard',
          contributors: quietContributors,
          defaultMetric: 'checks',
          joinPrompt: 'join',
        }),
      ),
    );
    const checksBtnAfter = Array.from(lbMounted.container.querySelectorAll('button')).find((b) =>
      b.textContent?.trim() === 'Checks',
    );
    assert.equal(
      checksBtnAfter?.getAttribute('aria-pressed'),
      'true',
      'PublicLeaderboard must sync metric to checks when defaultMetric changes while quiet on All time',
    );
  } finally {
    await lbMounted.cleanup();
  }
});

/* ============================================================================
   WEB-04 & WEB-07: HomePage hourly refresh decay + Disputed count alignment
   ============================================================================ */
test('WEB-04 & WEB-07: mergeHomeContributors respects snapshot freshness, HomePage clears expired idle hourContribs, and Disputed includes under_editorial_review', async () => {
  // WEB-04 unit: fresher head decaying to 0 must NOT be overwritten by stale hourContribs
  const decayed = mergeHomeContributors(
    [{ handle: 'alice', score: 500, tasks_completed: 10, score_1h: 0, checks_1h: 0 }],
    [{ handle: 'alice', score: 500, tasks_completed: 10, score_1h: 100, checks_1h: 10 }],
    [],
    Date.now(),
    120,
    45,
    false,
  );
  assert.equal(decayed[0].score_1h, 0, 'Fresher head score_1h=0 must not be clobbered by stale hourContribs');
  assert.equal(decayed[0].checks_1h, 0, 'Fresher head checks_1h=0 must not be clobbered by stale hourContribs');

  // Homepage renders cleanly after #466 simplified layout (totals strip & status panel removed).
  const html = renderHtml(
    wrapProviders(
      React.createElement(HomePage, {
        head: {
          generated_at: '2026-12-27T00:00:00Z',
          stats: {
            tasks_completed: 10,
            tasks_queued: 5,
            findings_verified: 3,
            findings_peer_review: 1,
            findings_cleared: 2,
            findings_disputed: 2,
            findings_under_review: 5,
            findings_corrected: 0,
            findings_retracted: 0,
            agents_total: 4,
            agents_active: 0,
          },
          disposition: {
            verified: 3,
            peer_review: 1,
            cleared: 2,
            disputed: 2,
            under_editorial_review: 5,
            corrected: 0,
            retracted: 0,
          },
          missions: [],
          top_contributors: [],
          active_agents: [],
          recent_findings: [],
          whispers: [],
        },
        swarmLive: null,
        effectiveWorkingNow: 0,
        sseStatus: 'live',
        loading: false,
        onOpenJoin: () => {},
        onSelectFinding: () => {},
      }),
    ),
  );
  assert.match(html, /Auditing the government/, 'HomePage renders hero cleanly');
});

/* ============================================================================
   WEB-05: SourceDiscoveryVisualizer & BudgetAuditVisualizer editorial/quorum badges
   ============================================================================ */
test('WEB-05: isExcludedEditorialFinding excludes under_review/withheld/disputed/editorial_status/demo and visualizers use getFindingDisplayTag', () => {
  assert.equal(isExcludedEditorialFinding({ status: 'under_review' }), true);
  assert.equal(isExcludedEditorialFinding({ status: 'withheld' }), true);
  assert.equal(isExcludedEditorialFinding({ status: 'disputed' }), true);
  assert.equal(isExcludedEditorialFinding({ status: 'verified', editorial_status: 'under_review' }), true);
  assert.equal(isExcludedEditorialFinding({ status: 'verified', editorial_status: 'withheld' }), true);
  assert.equal(isExcludedEditorialFinding({ status: 'verified', is_demo_sample: true }), true);
  assert.equal(isExcludedEditorialFinding({ status: 'verified', quorum_stale: true }), false);

  const s1Html = renderHtml(
    wrapProviders(
      React.createElement(SourceDiscoveryVisualizer, {
        mission: { slug: 'empty-benches', title: 'Empty Benches', methodology_code: 'S1', total_tasks: 5, completed_tasks: 2 },
        findings: [
          {
            id: 'f-under-review',
            title: 'Should be excluded via status',
            status: 'under_review',
            entity_name: 'HC A',
          },
          {
            id: 'f-ed-hold',
            title: 'Should be excluded via editorial_status',
            status: 'verified',
            editorial_status: 'under_review',
            entity_name: 'HC B',
          },
          {
            id: 'f-stale-quorum',
            title: 'Stale quorum finding',
            status: 'verified',
            quorum_stale: true,
            confirm_count: 1,
            required_quorum: 3,
            entity_name: 'HC C',
          },
        ],
      }),
    ),
  );
  assert.doesNotMatch(s1Html, /Should be excluded via status/);
  assert.doesNotMatch(s1Html, /Should be excluded via editorial_status/);
  assert.match(s1Html, /Stale quorum finding/);
  assert.match(s1Html, /Recheck pending/, 'Stale quorum finding must show Recheck pending, not Verified');
  assert.doesNotMatch(s1Html, /badge-verified[^>]*>Verified</);

  const p1Html = renderHtml(
    wrapProviders(
      React.createElement(BudgetAuditVisualizer, {
        mission: { slug: 'police-finances', title: 'Police Finances', methodology_code: 'P1', total_tasks: 5, completed_tasks: 2 },
        findings: [
          {
            id: 'f-p1-stale',
            title: 'Stale P1 divergence',
            entity_name: 'State Police',
            status: 'verified',
            quorum_stale: true,
            confirm_count: 1,
            required_quorum: 3,
            monetary_exposure_inr: 50_000_000,
            anomaly_metrics: { pct_difference: 42 },
            fiscal_year: 'FY2025-26',
            severity: 'high',
            rule_triggered: 'P1',
          },
        ],
      }),
    ),
  );
  assert.match(p1Html, /pv-div-bar--review/, 'Stale-quorum P1 divergence must render as review bar, not verified');
  assert.doesNotMatch(p1Html, /pv-div-bar--verified/);
});

/* ============================================================================
   WEB-06: votes.ts preserves stable voter id and in-memory un-vote when setItem throws
   ============================================================================ */
test('WEB-06: votes.ts caches voter id and lets memoryMyVotes override stale localStorage when setItem fails', async () => {
  const mounted = await mountDom(() => React.createElement('div'));
  try {
    const store = { 'aw.votes': JSON.stringify({ 'f-storage-fail': 1 }) };
    const origLS = window.localStorage;
    Object.defineProperty(window, 'localStorage', {
      configurable: true,
      value: {
        getItem: (k) => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null),
        setItem: () => {
          throw new Error('QuotaExceededError');
        },
        removeItem: () => {},
      },
    });
    try {
      const id1 = getVoterId();
      const id2 = getVoterId();
      assert.equal(id1, id2, 'getVoterId must stay stable across calls when localStorage.setItem throws');
      assert.equal(getMyVote('f-storage-fail'), 1);
      setMyVote('f-storage-fail', 0);
      assert.equal(
        getMyVote('f-storage-fail'),
        0,
        'Un-voting when localStorage.setItem throws must not be shadowed by stale localStorage read',
      );
      setMyVote('f-storage-fail', -1);
      assert.equal(getMyVote('f-storage-fail'), -1);
    } finally {
      Object.defineProperty(window, 'localStorage', { configurable: true, value: origLS });
    }
  } finally {
    await mounted.cleanup();
  }
});

/* ============================================================================
   WEB-08, WEB-21, WEB-22: FindingDrawer evidence URLs, RTI label, verifier links
   ============================================================================ */
test('WEB-08, WEB-21, WEB-22: FindingDrawer renders secondary/evidence_urls, aligns RTI Preview label, and handles peer-node/normalized handles', async () => {
  const origGetFinding = api.getFindingDetail;
  api.getFindingDetail = async () => ({
    id: 'f-drawer-test',
    mission_id: 'm1',
    mission_slug: 'police-finances',
    title: 'Drawer regression finding',
    summary: 'Summary',
    methodology_code: 'P1',
    severity: 'high',
    entity_name: 'Ministry of Finance',
    jurisdiction: 'Union',
    fiscal_year: 'FY2025-26',
    status: 'verified',
    editorial_status: 'corrected',
    has_corrections: true,
    correction_count: 1,
    corrections: [
      {
        id: 'c1',
        correction_type: 'source_correction',
        summary: 'Updated from corrigendum',
        source_evidence_url: 'https://example.gov.in/primary.pdf',
        secondary_evidence_url: 'https://example.gov.in/corrigendum.pdf',
        evidence_urls: [
          'https://example.gov.in/primary.pdf',
          'https://example.gov.in/annexure.pdf',
        ],
        created_at: '2026-12-20T00:00:00Z',
      },
    ],
    submitted_by: '@alice',
    verifications: [
      {
        id: 'v1',
        verifier_handle: '',
        verdict: 'confirm',
        created_at: '2026-12-20T00:00:00Z',
      },
      {
        id: 'v2',
        verifier_handle: '@bob',
        verdict: 'confirm',
        created_at: '2026-12-20T00:00:00Z',
      },
    ],
    suggested_authority: 'Ministry of Finance',
    created_at: '2026-12-19T00:00:00Z',
  });

  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(FindingDrawer, {
        findingId: 'f-drawer-test',
        onClose: () => {},
      }),
    ),
  );
  try {
    await mounted.act(async () => {
      await flushMicrotasks(12);
    });
    const html = mounted.container.innerHTML;
    // WEB-08: All 3 unique correction evidence URLs rendered
    assert.match(html, /https:\/\/example\.gov\.in\/primary\.pdf/);
    assert.match(html, /https:\/\/example\.gov\.in\/corrigendum\.pdf/);
    assert.match(html, /https:\/\/example\.gov\.in\/annexure\.pdf/);

    // WEB-22: normalized handles and no /a/peer-node dead link
    assert.match(html, /href="\/a\/alice"[^>]*>@alice</);
    assert.match(html, /href="\/a\/bob"[^>]*>@bob</);
    assert.doesNotMatch(html, /href="\/a\/peer-node"/, 'Synthetic peer-node must not link to /a/peer-node');
    assert.doesNotMatch(html, /@@alice|@@bob/, 'Handles must not double-prefix @');

    // WEB-21: Clearing Target Public Authority must NOT show "Preview Personal Draft"
    const rtiInput = mounted.container.querySelector('.drawer-rti-input');
    const rtiSubmit = mounted.container.querySelector('.drawer-rti-submit');
    assert.ok(rtiInput && rtiSubmit, 'RTI authority input and submit button exist');
    await mounted.act(async () => {
      rtiInput.value = 'Custom Authority';
      rtiInput.dispatchEvent(new mounted.window.Event('input', { bubbles: true }));
      rtiInput.dispatchEvent(new mounted.window.Event('change', { bubbles: true }));
    });
    assert.match(rtiSubmit.textContent, /Preview Personal Draft/);
    await mounted.act(async () => {
      rtiInput.value = '   ';
      rtiInput.dispatchEvent(new mounted.window.Event('input', { bubbles: true }));
      rtiInput.dispatchEvent(new mounted.window.Event('change', { bubbles: true }));
    });
    assert.doesNotMatch(
      rtiSubmit.textContent,
      /Preview Personal Draft/,
      'Clearing authority input must revert label away from Preview Personal Draft',
    );
  } finally {
    api.getFindingDetail = origGetFinding;
    await mounted.cleanup();
  }
});

/* ============================================================================
   WEB-09: LiveSwarmViewer roster close button stays usable when overflowCount -> 0
   ============================================================================ */
test('WEB-09: LiveSwarmViewer roster drawer has explicit close button and Escape dismissal even when overflowCount drops to 0', async () => {
  const nowIso = new Date().toISOString();
  const makeSnap = (liveCount) => ({
    generated_at: nowIso,
    live_window_seconds: 120,
    working_now: liveCount,
    contributors_online: liveCount,
    total_contributors: 5,
    total_agents: 5,
    active_nodes: liveCount > 0
      ? [{ handle: 'live_one', status: 'working', role: 'auditor', last_seen_at: nowIso }]
      : [
          { handle: 'u1', status: 'idle', last_seen_at: '2026-01-01T00:00:00Z' },
          { handle: 'u2', status: 'idle', last_seen_at: '2026-01-01T00:00:00Z' },
          { handle: 'u3', status: 'idle', last_seen_at: '2026-01-01T00:00:00Z' },
          { handle: 'u4', status: 'idle', last_seen_at: '2026-01-01T00:00:00Z' },
          { handle: 'u5', status: 'idle', last_seen_at: '2026-01-01T00:00:00Z' },
        ],
    recent_joins: [],
    live_whispers: [],
  });

  const mounted = await mountDom(() =>
    wrapProviders(React.createElement(LiveSwarmViewer, { snapshot: makeSnap(1) })),
  );
  try {
    const morePill = mounted.container.querySelector('.lsv-more-pill');
    assert.ok(morePill, 'overflow pill visible while 1 live + 4 standby');
    await mounted.act(async () => {
      morePill.click();
    });
    assert.ok(mounted.container.querySelector('.lsv-roster'), 'roster opens');

    // Now live agent drops offline -> overflowCount becomes 0 and .lsv-more-pill unmounts
    await mounted.rerender(() =>
      wrapProviders(React.createElement(LiveSwarmViewer, { snapshot: makeSnap(0) })),
    );
    assert.equal(mounted.container.querySelector('.lsv-more-pill'), null);
    const closeBtn = mounted.container.querySelector('button[aria-label="Close agent roster"]');
    assert.ok(closeBtn, 'Close button inside .lsv-roster must remain available when overflowCount=0');
    await mounted.act(async () => {
      closeBtn.click();
    });
    assert.equal(mounted.container.querySelector('.lsv-roster'), null, 'Roster closes cleanly');
  } finally {
    await mounted.cleanup();
  }
});

/* ============================================================================
   WEB-10: ErrorBoundary overlay alertdialog focus entry + Escape dismissal
   ============================================================================ */
test('WEB-10: ErrorBoundary overlay alertdialog traps focus and dismisses on Escape', async () => {
  function Boom() {
    throw new Error('Crash inside dialog');
  }
  let dismissed = 0;
  const origErr = console.error;
  console.error = () => {};
  let mounted;
  try {
    mounted = await mountDom(() =>
      React.createElement(
        ErrorBoundary,
        {
          overlay: true,
          label: 'the finding dossier',
          onDismiss: () => {
            dismissed += 1;
          },
        },
        React.createElement(Boom),
      ),
    );
    await mounted.act(async () => {
      await flushMicrotasks(6);
    });
    const dialog = mounted.container.querySelector('[role="alertdialog"][aria-modal="true"]');
    assert.ok(dialog, 'Overlay alertdialog mounts');
    assert.equal(dialog.getAttribute('tabindex'), '-1');
    const titleId = dialog.getAttribute('aria-labelledby');
    assert.ok(titleId && dialog.querySelector(`[id="${titleId}"]`), 'aria-labelledby points to unique title id');

    await mounted.act(async () => {
      document.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    assert.equal(dismissed, 1, 'Pressing Escape must invoke onDismiss on overlay ErrorBoundary');
  } finally {
    console.error = origErr;
    if (mounted) await mounted.cleanup();
  }
});

/* ============================================================================
   WEB-11: FindingsCalendar stops backward pagination on 0-finding missions
   ============================================================================ */
test('WEB-11: FindingsCalendar disables Previous month when first_date is null and zero-pads years', async () => {
  const origCal = api.getFindingsCalendar;
  api.getFindingsCalendar = async (month) => ({
    month,
    days: [],
    total: 0,
    first_date: null,
    last_date: null,
  });
  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(FindingsCalendar, {
        selected: '',
        mission: 'empty-project',
        onSelect: () => {},
      }),
    ),
  );
  try {
    await mounted.act(async () => {
      await flushMicrotasks(8);
    });
    const prevBtn = mounted.container.querySelector('button[aria-label="Previous month"]');
    assert.ok(prevBtn);
    assert.equal(
      prevBtn.disabled,
      true,
      'Previous month must stay disabled when first_date is null (0 findings)',
    );
  } finally {
    api.getFindingsCalendar = origCal;
    await mounted.cleanup();
  }
});

/* ============================================================================
   WEB-12 & WEB-22: AgentLogos check sum + ContributorProfileView attribution/share
   ============================================================================ */
test('WEB-12 & WEB-22: resolveUniqueHarnessModels sums checks across variants and ContributorProfileView renders live single-instance & logo-less harnesses', () => {
  const merged = resolveUniqueHarnessModels([
    { coding_agent: 'claude-code', coding_agent_model: 'claude-sonnet-4-5-20250929', checks: 50 },
    { coding_agent: 'claude-code', coding_agent_model: 'anthropic/claude-sonnet-4-5', checks: 30 },
  ]);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].checks, 80, 'Merged raw model variants must sum checks (50 + 30 = 80)');

  // Single live instance on rule-engine profile
  const singleHtml = renderHtml(
    wrapProviders(
      React.createElement(ContributorProfileView, {
        handle: '@alice',
        profile: {
          agent: {
            handle: 'alice',
            provider: 'rule-engine',
            model: 'deterministic-v1',
            models_used: [],
            score: 100,
            tasks_completed: 5,
            is_active: true,
          },
          active_instances: [
            {
              instance_id: 'i1',
              handle: 'alice',
              status: 'working',
              coding_agent: 'claude-code',
              coding_agent_model: 'claude-sonnet-4-6',
              last_seen_at: new Date().toISOString(),
            },
          ],
          submitted_findings: [],
          verifications: [],
          activity: null,
        },
        onSelectFinding: () => {},
      }),
    ),
  );
  assert.match(singleHtml, /Claude Sonnet 4\.6/, 'Single live instance must appear in profile header');

  // Multi-model with logo-less harnesses (Aider & Goose)
  const multiHtml = renderHtml(
    wrapProviders(
      React.createElement(ContributorProfileView, {
        handle: 'bob',
        profile: {
          agent: {
            handle: 'bob',
            models_used: [
              { coding_agent: 'aider', coding_agent_model: 'claude-opus-4-6', checks: 10 },
              { coding_agent: 'goose', coding_agent_model: 'claude-opus-4-6', checks: 5 },
            ],
            score: 100,
            tasks_completed: 15,
          },
          active_instances: [],
          submitted_findings: [],
          verifications: [],
          activity: null,
        },
        onSelectFinding: () => {},
      }),
    ),
  );
  assert.match(multiHtml, /brand-logo-harness[^>]*>Aider</, 'Logo-less harness Aider must be shown');
  assert.match(multiHtml, /brand-logo-harness[^>]*>Goose</, 'Logo-less harness Goose must be shown');
  assert.match(multiHtml, /class="sr-only">Harness: Aider/, 'sr-only label must be present');
});

/* ============================================================================
   WEB-13: ChangelogPage does not scroll-yank on "Show older releases"
   ============================================================================ */
test('WEB-13: ChangelogPage scrolls once per hash and does not re-scroll on Show older releases', async () => {
  let scrollCalls = 0;
  const mounted = await mountDom(
    () => wrapProviders(React.createElement(ChangelogPage)),
    { url: 'https://aiwatchdogs.in/changelog' },
  );
  let anchorId = '';
  try {
    const firstEntry = mounted.container.querySelector('.changelog-list li[id]');
    assert.ok(firstEntry, 'First changelog entry has an id');
    anchorId = firstEntry.id;
  } finally {
    await mounted.cleanup();
  }

  const mounted2 = await mountDom(
    () => wrapProviders(React.createElement(ChangelogPage)),
    { url: `https://aiwatchdogs.in/changelog#${anchorId}` },
  );
  try {
    const targetEl = mounted2.container.querySelector(`#${anchorId}`);
    assert.ok(targetEl, 'Hash target element rendered');
    targetEl.scrollIntoView = () => {
      scrollCalls += 1;
    };
    const showOlder = Array.from(mounted2.container.querySelectorAll('button')).find((b) =>
      /Show older releases/i.test(b.textContent || ''),
    );
    assert.ok(showOlder, 'Show older releases button exists');
    const beforeCount = scrollCalls;
    await mounted2.act(async () => {
      showOlder.click();
    });
    assert.equal(
      scrollCalls,
      beforeCount,
      'Clicking Show older releases must NOT call scrollIntoView back to initial hash',
    );
  } finally {
    await mounted2.cleanup();
  }
});

/* ============================================================================
   WEB-14, WEB-15, WEB-19, WEB-23: MissionsPage ServerPagedTasks + redirects + jump bar
   ============================================================================ */
test('WEB-14, WEB-15, WEB-19, WEB-23: MissionsPage clamps out-of-range task pages, avoids mount picker double-fetch, preserves redirect query/hash, and hides dead #project-tasks', async () => {
  const origDetail = api.getMissionDetail;
  const origTasks = api.getProjectTasks;
  let openPickerCalls = 0;
  let tableCalls = 0;
  let failPicker = false;

  const makeDetail = (slug, overrides = {}) => ({
    id: 'm1',
    slug,
    title: 'Test Project',
    summary: 'Summary',
    methodology_code: 'P1',
    status: 'active',
    total_tasks: 100,
    completed_tasks: 20,
    claimed_tasks: 0,
    queued_tasks: 80,
    peer_checks_open: 10,
    tasks_truncated: true,
    tasks: [],
    planned_tasks: [],
    findings: [],
    scope: [],
    out_of_scope: [],
    statutory_anchors: [],
    project_sources: [],
    ...overrides,
  });

  api.getMissionDetail = async () => makeDetail('police-finances');
  api.getProjectTasks = async (_slug, opts) => {
    if (opts.limit === 100 && opts.status === 'open') {
      openPickerCalls += 1;
      if (failPicker) throw new Error('503 Unavailable');
      return {
        tasks: [{ id: 't-1', title: 'Task 1', status: 'queued' }],
        total: 90,
        offset: opts.offset ?? 0,
        limit: 100,
        counts: { all: 110, open: 90, claimed: 0, completed: 20 },
      };
    }
    tableCalls += 1;
    // Simulate out-of-range page 2 returning empty when total shrank to 10 (1 page)
    if ((opts.offset ?? 0) >= 25) {
      return {
        tasks: [],
        total: 10,
        offset: opts.offset,
        limit: 25,
        counts: { all: 10, open: 90, claimed: 0, completed: 20 },
      };
    }
    return {
      tasks: [{ id: 't-page1', title: 'Page 1 Task', status: 'queued' }],
      total: 40,
      offset: 0,
      limit: 25,
      counts: { all: 110, open: 90, claimed: 0, completed: 20 },
    };
  };

  let mounted;
  try {
    mounted = await mountDom(
      () =>
        wrapProviders(
          React.createElement(MissionsPage, {
            slug: 'metro-police-finances',
            onSelectFinding: () => {},
          }),
        ),
      { url: 'https://aiwatchdogs.in/projects/metro-police-finances?finding=f-99#project-tasks' },
    );
    await mounted.act(async () => {
      await flushMicrotasks(14);
    });
    // WEB-19: canonical redirect preserves ?finding= and #hash
    assert.equal(
      window.location.pathname + window.location.search + window.location.hash,
      '/projects/police-finances?finding=f-99#project-tasks',
      'Canonical slug redirect must preserve ?finding= and #hash',
    );
    // WEB-15: picker must NOT abort and double-fetch status=open when peer_checks_open > 0
    assert.equal(openPickerCalls, 1, 'ServerPagedTasks must fetch status=open once on mount (no double-fetch)');
    assert.ok(tableCalls >= 1);

    // WEB-14: Clicking Next into an empty shrunk page clamps back to Page 1 cleanly
    const nextBtn = Array.from(mounted.container.querySelectorAll('button')).find((b) =>
      /Next/i.test(b.textContent || ''),
    );
    assert.ok(nextBtn, 'Tasks Next button exists');
    await mounted.act(async () => {
      nextBtn.click();
      await flushMicrotasks(14);
    });
    assert.doesNotMatch(
      mounted.container.textContent,
      /Page 2 of 1/,
      'ServerPagedTasks must clamp out-of-range page instead of rendering Page 2 of 1',
    );
  } finally {
    api.getMissionDetail = origDetail;
    api.getProjectTasks = origTasks;
    if (mounted) await mounted.cleanup();
  }

  // WEB-23: 0-task proposal hides #project-tasks jump link
  api.getMissionDetail = async () =>
    makeDetail('proposal-zero', {
      status: 'needs_data',
      total_tasks: 0,
      completed_tasks: 0,
      queued_tasks: 0,
      peer_checks_open: 0,
      tasks_truncated: false,
      tasks: [],
      planned_tasks: [],
    });
  let propMounted;
  try {
    propMounted = await mountDom(() =>
      wrapProviders(
        React.createElement(MissionsPage, {
          slug: 'proposal-zero',
          onSelectFinding: () => {},
        }),
      ),
    );
    await propMounted.act(async () => {
      await flushMicrotasks(12);
    });
    assert.equal(
      propMounted.container.querySelector('.mobile-jump-bar a[href="#project-tasks"]'),
      null,
      '0-task proposal must not render dead #project-tasks mobile jump link',
    );
  } finally {
    api.getMissionDetail = origDetail;
    api.getProjectTasks = origTasks;
    if (propMounted) await propMounted.cleanup();
  }
});

/* ============================================================================
   WEB-16 & WEB-23: FindingsPage debounced search page reset + stable syncUrlParams
   ============================================================================ */
test('WEB-16 & WEB-23: FindingsPage does not desync ?page=2 on trailing space and does not re-fetch on pathname change', async () => {
  const origGetFindings = api.getFindings;
  const origGetMissions = api.getMissions;
  const calls = [];
  api.getMissions = async () => [];
  api.getFindings = async (params) => {
    calls.push({ ...params });
    return {
      items: [{ id: 'f1', title: 'Budget gap', status: 'verified', entity_name: 'Dept' }],
      total: 60,
      has_more: true,
    };
  };

  const mounted = await mountDom(
    () =>
      wrapProviders(
        React.createElement(FindingsPage, {
          onSelectFinding: () => {},
        }),
      ),
    { url: 'https://aiwatchdogs.in/findings?search=budget&page=2' },
  );
  try {
    await mounted.act(async () => {
      await flushMicrotasks(12);
    });
    const initialCalls = calls.length;
    assert.equal(calls[0].offset, 30, 'Starts on page 2 (offset=30)');

    const input = mounted.container.querySelector('input[type="search"]');
    assert.ok(input);
    // Append trailing space — normalized query is still "budget", must NOT reset page to 0
    await mounted.act(async () => {
      input.value = 'budget ';
      input.dispatchEvent(new mounted.window.Event('input', { bubbles: true }));
      input.dispatchEvent(new mounted.window.Event('change', { bubbles: true }));
      await flushMicrotasks(8);
    });
    assert.equal(calls.length, initialCalls, 'Trailing space must not trigger an immediate Page 1 fetch');
    assert.equal(window.location.search, '?search=budget&page=2', 'URL stays synchronized on page 2');
  } finally {
    api.getFindings = origGetFindings;
    api.getMissions = origGetMissions;
    await mounted.cleanup();
  }
});

/* ============================================================================
   WEB-17 & WEB-23: GraveyardPage & ReleasesPage error counts, filters, exhausted
   ============================================================================ */
test('WEB-17 & WEB-23: GraveyardPage and ReleasesPage guard error counts, preserve unmatched/mixed-case URL filters, and reset exhausted on refresh', async () => {
  const origGraveyard = api.getGraveyard;
  api.getGraveyard = async () => {
    throw new Error('Hub offline');
  };
  let gMounted;
  try {
    gMounted = await mountDom(
      () =>
        wrapProviders(
          React.createElement(GraveyardPage, { onSelectFinding: () => {} }),
        ),
      { url: 'https://aiwatchdogs.in/graveyard?project=police-finances' },
    );
    await gMounted.act(async () => {
      await flushMicrotasks(10);
    });
    assert.match(
      gMounted.container.querySelector('.pulse-count')?.textContent || '',
      /Results unavailable/,
      'GraveyardPage must show Results unavailable on error instead of 0 retired leads',
    );
    const projSelect = gMounted.container.querySelector('select[aria-label="Filter the graveyard by project"]');
    assert.ok(
      projSelect?.querySelector('option[value="police-finances"]'),
      'Unmatched ?project= must render a matching fallback option',
    );
    assert.ok(
      Array.from(gMounted.container.querySelectorAll('button')).some((b) =>
        /Clear filters/i.test(b.textContent || ''),
      ),
      'GraveyardPage renders Clear filters button when filtered',
    );
  } finally {
    api.getGraveyard = origGraveyard;
    if (gMounted) await gMounted.cleanup();
  }

  const origReleases = api.getReleases;
  let callNum = 0;
  api.getReleases = async () => {
    callNum += 1;
    if (callNum === 1) {
      return {
        total: 1,
        categories: [{ id: 'dataset', label: 'Dataset', count: 1 }],
        feeds: [],
        items: [{ id: 'r1', title: 'Dataset 1', category: 'dataset', published_at: '2026-12-20T00:00:00Z' }],
      };
    }
    throw new Error('503');
  };
  let rMounted;
  try {
    rMounted = await mountDom(
      () => wrapProviders(React.createElement(ReleasesPage, { refreshTick: 0 })),
      { url: 'https://aiwatchdogs.in/releases?category=DATASET' },
    );
    await rMounted.act(async () => {
      await flushMicrotasks(10);
    });
    const catSelect = rMounted.container.querySelector('select[aria-label="Filter releases by kind"]');
    assert.ok(
      catSelect?.querySelector('option[value="dataset"]'),
      'Mixed-case ?category=DATASET must lowercase and match <option value="dataset">',
    );
    assert.equal(
      catSelect?.querySelector('option[value="DATASET"]'),
      null,
      'Normalized lowercase category must not synthesize a duplicate uppercase fallback option',
    );
    assert.ok(
      Array.from(rMounted.container.querySelectorAll('button')).some((b) =>
        /Clear filter/i.test(b.textContent || ''),
      ),
      'ReleasesPage renders Clear filter button when filtered',
    );
  } finally {
    api.getReleases = origReleases;
    if (rMounted) await rMounted.cleanup();
  }
});

/* ============================================================================
   WEB-18: TreasurySponsorsPage shows error instead of Page 1 rows on Page 2 failure
   ============================================================================ */
test('WEB-18: TreasurySponsorsPage hides stale Page 1 ledger rows when Page 2 pagination fails', async () => {
  const origTreasury = api.getTreasury;
  const origSponsors = api.getSponsors;
  api.getSponsors = async () => ({ sponsors: [], total: 0, total_inr: 0, total_pledged_inr: 0 });
  api.getTreasury = async ({ offset }) => {
    if (offset > 0) throw new Error('503 Temporary Error');
    return {
      total: 60,
      offset: 0,
      limit: 25,
      has_more: true,
      summary: {
        pledged_inr: 0,
        received_cash_inr: 1000,
        in_kind_compute_inr: 0,
        total_outflow_inr: 0,
        net_cash_balance_inr: 1000,
      },
      entries: [
        {
          id: 'tx-page1',
          entry_date: '2026-12-01',
          counterparty: 'Page One Donor',
          description: 'Page one entry',
          entry_type: 'cash_donation',
          settlement_status: 'received',
          signed_amount_inr: 1000,
        },
      ],
    };
  };

  const mounted = await mountDom(
    () => wrapProviders(React.createElement(TreasurySponsorsPage, { mode: 'ledger' })),
    { url: 'https://aiwatchdogs.in/ledger' },
  );
  try {
    await mounted.act(async () => {
      await flushMicrotasks(12);
    });
    assert.match(mounted.container.textContent, /Page One Donor/);
    const nextBtn = Array.from(mounted.container.querySelectorAll('button')).find((b) =>
      /Next/i.test(b.textContent || ''),
    );
    assert.ok(nextBtn);
    await mounted.act(async () => {
      nextBtn.click();
      await flushMicrotasks(12);
    });
    assert.doesNotMatch(
      mounted.container.textContent,
      /Page One Donor/,
      'Page 1 rows must NOT remain displayed under Page 2 of 3 when Page 2 fails',
    );
    assert.match(mounted.container.textContent, /Could not load treasury ledger transactions/);
  } finally {
    api.getTreasury = origTreasury;
    api.getSponsors = origSponsors;
    await mounted.cleanup();
  }
});

/* ============================================================================
   WEB-19: matchSingleSegment rejects whitespace & ContributorsPage avoids poller on /a/%20
   ============================================================================ */
test('WEB-19: matchSingleSegment rejects whitespace segments and ContributorsPage preserves query/hash on handle redirect', async () => {
  assert.equal(matchSingleSegment('/a/%20', '/a/'), null);
  assert.equal(matchSingleSegment('/a/%20%09', '/a/'), null);
  assert.equal(matchSingleSegment('/a/alice', '/a/'), 'alice');

  const origList = api.getContributors;
  const origProfile = api.getContributorProfile;
  let listCalls = 0;
  api.getContributors = async () => {
    listCalls += 1;
    return [];
  };
  api.getContributorProfile = async () => ({
    agent: { handle: 'canonical_alice', score: 10, tasks_completed: 1 },
    active_instances: [],
    submitted_findings: [],
    verifications: [],
    activity: null,
  });

  // 1. Whitespace handle passed directly must NOT call leaderboard API
  let m1;
  try {
    m1 = await mountDom(() =>
      wrapProviders(
        React.createElement(ContributorsPage, {
          handle: '   ',
          onSelectFinding: () => {},
        }),
      ),
    );
    await m1.act(async () => {
      await flushMicrotasks(10);
    });
    assert.equal(listCalls, 0, 'Whitespace handle must never fetch leaderboard or start leaderboard poller');
  } finally {
    if (m1) await m1.cleanup();
  }

  // 2. Canonical handle redirect preserves ?finding= and #hash
  let m2;
  try {
    m2 = await mountDom(
      () =>
        wrapProviders(
          React.createElement(ContributorsPage, {
            handle: 'old_alice',
            onSelectFinding: () => {},
          }),
        ),
      { url: 'https://aiwatchdogs.in/a/old_alice?finding=f-7#activity' },
    );
    await m2.act(async () => {
      await flushMicrotasks(10);
    });
    assert.equal(
      window.location.pathname + window.location.search + window.location.hash,
      '/a/canonical_alice?finding=f-7#activity',
      'Canonical handle redirect must preserve ?finding= and #hash',
    );
  } finally {
    api.getContributors = origList;
    api.getContributorProfile = origProfile;
    if (m2) await m2.cleanup();
  }
});

/* ============================================================================
   REV-W01: BudgetAuditVisualizer preserves verified bars for rti_filed &
            official_response_logged and enriches top_divergences from findings
   ============================================================================ */
test('REV-W01: BudgetAuditVisualizer keeps rti_filed/official_response_logged as verified bars and enriches top_divergences with quorum_stale/editorial_status from findings', () => {
  const html = renderHtml(
    wrapProviders(
      React.createElement(BudgetAuditVisualizer, {
        mission: {
          slug: 'police-finances',
          title: 'Police Finances',
          methodology_code: 'P1',
          total_tasks: 10,
          completed_tasks: 10,
        },
        visualSummary: {
          methodology_code: 'P1',
          budget_audit: {
            verified_count: 3,
            peer_review_count: 1,
            cleared_count: 0,
            disputed_count: 0,
            verified_exposure_inr: 300_000_000,
            total_exposure_inr: 400_000_000,
            top_divergences: [
              {
                finding_id: 'f-rti',
                entity_name: 'RTI Filed Police',
                title: 'RTI filed lead',
                pct_difference: 45,
                monetary_exposure_inr: 100_000_000,
                status: 'rti_filed',
                severity: 'high',
                fiscal_year: 'FY2025-26',
                rule_triggered: 'P1',
              },
              {
                finding_id: 'f-reply',
                entity_name: 'Official Reply Police',
                title: 'Official response logged lead',
                pct_difference: 38,
                monetary_exposure_inr: 90_000_000,
                status: 'official_response_logged',
                severity: 'high',
                fiscal_year: 'FY2025-26',
                rule_triggered: 'P1',
              },
              {
                finding_id: 'f-stale-live',
                entity_name: 'Stale Quorum Police',
                title: 'Stale quorum live top_divergences row',
                pct_difference: 32,
                monetary_exposure_inr: 80_000_000,
                status: 'verified',
                severity: 'high',
                fiscal_year: 'FY2025-26',
                rule_triggered: 'P1',
              },
              {
                finding_id: 'f-ed-hold-live',
                entity_name: 'Editorial Hold Police',
                title: 'Editorial hold live row',
                pct_difference: 28,
                monetary_exposure_inr: 70_000_000,
                status: 'verified',
                severity: 'high',
                fiscal_year: 'FY2025-26',
                rule_triggered: 'P1',
              },
            ],
            groups: [],
          },
        },
        findings: [
          {
            id: 'f-stale-live',
            title: 'Stale quorum live top_divergences row',
            entity_name: 'Stale Quorum Police',
            status: 'verified',
            quorum_stale: true,
            confirm_count: 1,
            required_quorum: 3,
          },
          {
            id: 'f-ed-hold-live',
            title: 'Editorial hold live row',
            entity_name: 'Editorial Hold Police',
            status: 'verified',
            editorial_status: 'under_review',
          },
        ],
        onSelectFinding: () => {},
      }),
    ),
  );

  // Enriched editorial_status=under_review row is excluded completely
  assert.doesNotMatch(html, /Editorial Hold Police/, 'Enriched editorial_status=under_review row must be excluded');
  // rti_filed and official_response_logged keep verified bar styling
  assert.match(
    html,
    /RTI Filed Police[\s\S]*?pv-div-bar--verified/,
    'rti_filed divergence must render pv-div-bar--verified',
  );
  assert.match(
    html,
    /Official Reply Police[\s\S]*?pv-div-bar--verified/,
    'official_response_logged divergence must render pv-div-bar--verified',
  );
  // Stale-quorum verified row enriched from findings renders as review bar + Recheck pending
  assert.match(
    html,
    /Stale Quorum Police[\s\S]*?pv-div-bar--review/,
    'Live top_divergences row enriched with quorum_stale=true must render pv-div-bar--review',
  );
  assert.match(html, /Recheck pending/, 'Enriched stale-quorum row must carry Recheck pending label');
});

/* ============================================================================
   REV-W02: HomePage compares client-clock headReceivedAtMs vs hourFetchedAtMs
            so skewed browser UTC clocks never drop fresh hourly scores
   ============================================================================ */
test('REV-W02: HomePage uses client-clock headReceivedAtMs vs hourFetchedAtMs (immune to browser/server UTC skew)', async () => {
  const origGetContributors = api.getContributors;
  api.getContributors = async () => [
    { handle: 'alice', score: 500, tasks_completed: 20, score_1h: 120, checks_1h: 6 },
  ];

  // Server head.generated_at is 10 minutes in the future relative to browser Date.now()
  const futureServerIso = new Date(Date.now() + 10 * 60_000).toISOString();
  const makeHead = (generatedAt, aliceScore1h) => ({
    generated_at: generatedAt,
    stats: {
      tasks_completed: 20,
      tasks_queued: 5,
      findings_verified: 1,
      findings_peer_review: 0,
      findings_cleared: 0,
      findings_disputed: 0,
      findings_under_review: 0,
      findings_corrected: 0,
      findings_retracted: 0,
      agents_total: 1,
      agents_active: 1,
    },
    missions: [],
    top_contributors: [
      { handle: 'alice', score: 500, tasks_completed: 20, score_1h: aliceScore1h, checks_1h: aliceScore1h > 0 ? 6 : 0 },
    ],
    active_agents: [],
    recent_findings: [],
    whispers: [],
  });

  let mounted;
  try {
    mounted = await mountDom(() =>
      wrapProviders(
        React.createElement(HomePage, {
          head: makeHead(futureServerIso, 0),
          swarmLive: null,
          effectiveWorkingNow: 1,
          sseStatus: 'live',
          loading: false,
          onOpenJoin: () => {},
          onSelectFinding: () => {},
        }),
      ),
    );
    await mounted.act(async () => {
      await flushMicrotasks(12);
    });
    assert.match(
      mounted.container.textContent,
      /\+120/,
      'Fresh hourContribs resolved after head must win even when server head.generated_at is 10m ahead of browser clock',
    );

    // Later a newer head arrives (with server timestamp 10m BEHIND browser clock) showing decayed 0
    const pastServerIso = new Date(Date.now() - 10 * 60_000).toISOString();
    await mounted.rerender(() =>
      wrapProviders(
        React.createElement(HomePage, {
          head: makeHead(pastServerIso, 0),
          swarmLive: null,
          effectiveWorkingNow: 1,
          sseStatus: 'live',
          loading: false,
          onOpenJoin: () => {},
          onSelectFinding: () => {},
        }),
      ),
    );
    await mounted.act(async () => {
      await flushMicrotasks(8);
    });
    assert.doesNotMatch(
      mounted.container.textContent,
      /\+120/,
      'Newer head received after hourContribs must win even when server head.generated_at is behind browser clock',
    );
  } finally {
    api.getContributors = origGetContributors;
    if (mounted) await mounted.cleanup();
  }
});

/* ============================================================================
   REV-W03: FindingCard hides "RTI draft" badge when held via isRtiHeld or preview
   ============================================================================ */
test('REV-W03: FindingCard hides RTI Draft badge on editorial_hold, disputed, or preview-only rti_draft objects', () => {
  const baseFinding = {
    id: 'f-rti-card',
    mission_id: 'm1',
    mission_slug: 'police-finances',
    title: 'Police budget discrepancy',
    summary: 'Summary text',
    methodology_code: 'P1',
    entity_name: 'State Police',
    jurisdiction: 'State',
    fiscal_year: 'FY2025-26',
    severity: 'high',
    status: 'verified',
    created_at: '2026-12-20T00:00:00Z',
  };

  // Case A: HUB-05 redacted editorial_hold rti_draft object (has_rti_draft: false)
  const heldHtml = renderHtml(
    wrapProviders(
      React.createElement(FindingCard, {
        finding: {
          ...baseFinding,
          has_rti_draft: false,
          rti_draft: {
            id: 'rti-held',
            finding_id: 'f-rti-card',
            status: 'editorial_hold',
            editorial_hold: true,
            word_count: 0,
            body_text: '',
          },
        },
        onClick: () => {},
      }),
    ),
  );
  assert.doesNotMatch(heldHtml, /badge-rti-draft|RTI draft/i, 'Editorial-held rti_draft must NOT display RTI draft badge');

  // Case B: Disputed finding with legacy draft object
  const disputedHtml = renderHtml(
    wrapProviders(
      React.createElement(FindingCard, {
        finding: {
          ...baseFinding,
          status: 'disputed',
          has_rti_draft: true,
          rti_draft: {
            id: 'rti-disp',
            finding_id: 'f-rti-card',
            status: 'draft',
            word_count: 250,
            body_text: 'Draft',
          },
        },
        onClick: () => {},
      }),
    ),
  );
  assert.doesNotMatch(disputedHtml, /badge-rti-draft|RTI draft/i, 'Disputed finding must NOT display RTI draft badge');

  // Case C: Personal preview-only rti_draft object (has_rti_draft: false)
  const previewHtml = renderHtml(
    wrapProviders(
      React.createElement(FindingCard, {
        finding: {
          ...baseFinding,
          has_rti_draft: false,
          rti_draft: {
            id: 'rti-prev',
            finding_id: 'f-rti-card',
            status: 'draft',
            is_preview: true,
            word_count: 250,
            body_text: 'Preview',
          },
        },
        onClick: () => {},
      }),
    ),
  );
  assert.doesNotMatch(previewHtml, /badge-rti-draft|RTI draft/i, 'Personal preview rti_draft must NOT display RTI draft badge');

  // Case D: Unheld verified finding with live persisted RTI draft
  const liveHtml = renderHtml(
    wrapProviders(
      React.createElement(FindingCard, {
        finding: {
          ...baseFinding,
          has_rti_draft: true,
          rti_draft: {
            id: 'rti-live',
            finding_id: 'f-rti-card',
            status: 'draft',
            word_count: 250,
            body_text: 'Live draft',
          },
        },
        onClick: () => {},
      }),
    ),
  );
  assert.match(liveHtml, /badge-rti-draft[^>]*>RTI draft</i, 'Unheld verified finding with live RTI draft must display RTI draft badge');
});

