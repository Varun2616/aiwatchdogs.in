/**
 * Wave 1 remediation regression tests for web-app findings:
 * WA-01, WA-02, WA-03, WA-04, WA-05, WA-06, WA-07, WA-08, WA-09, WA-10,
 * WA-12, WA-13/VW-06(2)/VW-07(2), WA-14, WA-15, WA-16, WA-17, VW-02, WV-01, WV-06.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import React from 'react';
import {
  contrastRatio,
  loadWebModules,
  mountDom,
  renderHtml,
  webDir,
} from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/router.tsx',
  'src/api/client.ts',
  'src/utils.ts',
  'src/lib/votes.ts',
  'src/lib/theme.ts',
  'src/lib/themeColor.ts',
  'src/lib/tags.ts',
  'src/hooks/useDialogFocus.ts',
  'src/components/Toast.tsx',
  'src/components/AgentView.tsx',
  'src/components/VoteButtons.tsx',
  'src/components/FindingCard.tsx',
  'src/components/LiveSwarmViewer.tsx',
  'src/pages/MissionsPage.tsx',
  'src/pages/TreasurySponsorsPage.tsx',
  'src/pages/FindingsPage.tsx',
  'src/pages/GraveyardPage.tsx',
  'src/pages/ReleasesPage.tsx',
  'src/pages/HomePage.tsx',
  'src/pages/ContributorsPage.tsx',
]);

const { RouterProvider } = mods['src/router.tsx'];
const { api, normalizeAgent, normalizeFinding, normalizeMission, deriveLiveSwarmSnapshot } =
  mods['src/api/client.ts'];
const { METHODOLOGY_DESCRIPTIONS } = mods['src/utils.ts'];
const { rememberTally, latestTally, clearSessionTally, setMyVote, VOTE_TALLY_TTL_MS } =
  mods['src/lib/votes.ts'];
const { setTheme, themed } = mods['src/lib/theme.ts'];
const { getEditorialStatusTag } = mods['src/lib/tags.ts'];
const { getFocusableElements } = mods['src/hooks/useDialogFocus.ts'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { AgentViewProvider, AgentViewPanel } = mods['src/components/AgentView.tsx'];
const { VoteButtons } = mods['src/components/VoteButtons.tsx'];
const { FindingCard } = mods['src/components/FindingCard.tsx'];
const { LiveSwarmViewer, ROLE_VISUALS } = mods['src/components/LiveSwarmViewer.tsx'];
const { MissionsPage, hasMethodologyVisualSummary } = mods['src/pages/MissionsPage.tsx'];
const { TreasurySponsorsPage } = mods['src/pages/TreasurySponsorsPage.tsx'];
const { FindingsPage } = mods['src/pages/FindingsPage.tsx'];
const { GraveyardPage } = mods['src/pages/GraveyardPage.tsx'];
const { ReleasesPage } = mods['src/pages/ReleasesPage.tsx'];
const { HomePage } = mods['src/pages/HomePage.tsx'];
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
   WA-01: votes.ts & VoteButtons — un-vote / vote-flip survive CDN cache
   ============================================================================ */
test('WA-01: latestTally and VoteButtons preserve un-vote and vote-flip tallies against stale CDN snapshots', async () => {
  const now = 1_760_000_000_000;
  clearSessionTally('wa01-unvote');
  // User un-votes 5/0 -> 4/0 against baseline 5/0
  rememberTally(
    'wa01-unvote',
    { upvotes: 4, downvotes: 0, vote_score: 4 },
    now,
    { upvotes: 5, downvotes: 0, vote_score: 5 },
  );
  // Stale CDN returning 5/0 must NOT evict the remembered 4/0 tally
  assert.deepEqual(
    latestTally('wa01-unvote', { upvotes: 5, downvotes: 0, vote_score: 5 }, now + 5_000),
    { upvotes: 4, downvotes: 0, vote_score: 4 },
  );
  // Genuinely newer server count (another user upvoted -> 6/0) DOES evict
  assert.equal(
    latestTally('wa01-unvote', { upvotes: 6, downvotes: 0, vote_score: 6 }, now + 6_000),
    undefined,
  );

  // Vote flip 1 -> -1: 5/0 -> 4/1 against baseline 5/0
  clearSessionTally('wa01-flip');
  rememberTally(
    'wa01-flip',
    { upvotes: 4, downvotes: 1, vote_score: 3 },
    now,
    { upvotes: 5, downvotes: 0, vote_score: 5 },
  );
  assert.deepEqual(
    latestTally('wa01-flip', { upvotes: 5, downvotes: 0, vote_score: 5 }, now + 10_000),
    { upvotes: 4, downvotes: 1, vote_score: 3 },
  );
  // TTL expiration still clears the session tally
  assert.equal(
    latestTally('wa01-flip', { upvotes: 5, downvotes: 0, vote_score: 5 }, now + VOTE_TALLY_TTL_MS),
    undefined,
  );

  // Live DOM: VoteButtons un-vote followed by remount with stale CDN props (5/0) stays 4/0
  const origVote = api.voteOnFinding;
  clearSessionTally('wa01-dom');
  api.voteOnFinding = async () => ({
    upvotes: 4,
    downvotes: 0,
    vote_score: 4,
    your_vote: 0,
  });
  let mounted;
  try {
    mounted = await mountDom(() => {
      setMyVote('wa01-dom', 1);
      return wrapProviders(
        React.createElement(VoteButtons, { findingId: 'wa01-dom', upvotes: 5, downvotes: 0 }),
      );
    });
    const upBtn = mounted.container.querySelector('.vote-btn.vote-up');
    assert.ok(upBtn);
    await mounted.act(async () => {
      upBtn.click();
      await flushMicrotasks();
    });
    assert.equal(mounted.container.querySelector('.vote-score')?.textContent.trim(), '4');
    await mounted.cleanup();
    mounted = null;

    // Remount with stale CDN-cached props (upvotes=5, downvotes=0)
    mounted = await mountDom(() =>
      wrapProviders(
        React.createElement(VoteButtons, { findingId: 'wa01-dom', upvotes: 5, downvotes: 0 }),
      ),
    );
    assert.equal(
      mounted.container.querySelector('.vote-score')?.textContent.trim(),
      '4',
      'Remount should keep un-voted 4 tally under stale CDN',
    );
  } finally {
    api.voteOnFinding = origVote;
    clearSessionTally('wa01-dom');
    if (mounted) await mounted.cleanup();
  }
});

/* ============================================================================
   WA-02 & WV-01 & WV-06: MissionsPage TaskPicker, W1 0-batch, CSV/JSON URLs
   ============================================================================ */
test('WA-02, WV-01, WV-06: MissionsPage decouples TaskPicker from search, renders W1 at 0 batches, and guards download URLs', async () => {
  // WV-06: W1 renders WebsiteAuditVisualizer even when has_summary_data === false / 0 batches
  assert.equal(hasMethodologyVisualSummary('W1', undefined), true);
  assert.equal(hasMethodologyVisualSummary('W1', { has_summary_data: false }), true);
  assert.equal(
    hasMethodologyVisualSummary('W1', {
      methodology_code: 'W1',
      has_summary_data: false,
      website_audit: undefined,
    }),
    true,
  );
  // Other methodologies with missing summary still return false
  assert.equal(hasMethodologyVisualSummary('P7', { has_summary_data: false }), false);

  // WA-02 + WV-01 live DOM test
  const origGetMissionDetail = api.getMissionDetail;
  const origGetProjectTasks = api.getProjectTasks;
  const origGetContributors = api.getContributors;

  const sampleMission = {
    slug: 'only-one-bid',
    project_code: 'P7',
    title: 'Only One Bid',
    pillar: 'procurement',
    methodology_code: 'P7',
    jurisdiction: 'Union',
    statutory_anchors: [],
    status: 'active',
    total_tasks: 1000,
    completed_tasks: 50,
    queued_tasks: 950,
    claimed_tasks: 0,
    verified_findings_count: 1,
    cleared_count: 0,
    tasks_truncated: true,
    tasks: [], // 0 inline queued tasks -> relies strictly on TaskPicker
    findings: [],
    visual_summary: {
      methodology_code: 'P7',
      has_summary_data: true,
      status_counts: { total: 1000, queued: 950, claimed: 0, completed: 50, audits_done: 50, audits_total: 1000 },
      only_one_bid: {
        // Legacy broken hub path (WV-01) — must fall back to /api/missions/only-one-bid/documents.csv & coverage.json
        documents_url: '/projects/only-one-bid',
        coverage_url: '/projects/only-one-bid',
      },
    },
  };

  api.getMissionDetail = async () => sampleMission;
  api.getContributors = async () => [];
  api.getProjectTasks = async (_slug, opts) => {
    if (opts.status === 'open') {
      return {
        tasks: [
          {
            id: 't-open-1',
            title: 'Open Tender Audit #1',
            status: 'queued',
            kind: 'task',
          },
        ],
        total: 950,
        offset: 0,
        limit: opts.limit,
        counts: { all: 1000, open: 950, claimed: 0, completed: 50 },
      };
    }
    if (opts.q === 'zzzz-no-match') {
      // Simulate Hub returning search-filtered counts.open === 0
      return {
        tasks: [],
        total: 0,
        offset: 0,
        limit: opts.limit,
        counts: { all: 0, open: 0, claimed: 0, completed: 0 },
      };
    }
    return {
      tasks: [{ id: 't-open-1', title: 'Open Tender Audit #1', status: 'queued', kind: 'task' }],
      total: 1000,
      offset: 0,
      limit: opts.limit,
      counts: { all: 1000, open: 950, claimed: 0, completed: 50 },
    };
  };

  let mounted;
  try {
    mounted = await mountDom(
      () =>
        wrapProviders(
          React.createElement(MissionsPage, {
            slug: 'only-one-bid',
            onSelectFinding: () => {},
            refreshTick: 0,
          }),
        ),
      { url: 'https://aiwatchdogs.in/projects/only-one-bid' },
    );
    await mounted.act(async () => {
      await flushMicrotasks(12);
    });

    // WV-01: download links must reject '/projects/only-one-bid' and use /api/missions/only-one-bid/...
    const links = Array.from(mounted.container.querySelectorAll('a'));
    const csvLink = links.find((a) => a.textContent.includes('Procurement sources (CSV)'));
    const jsonLink = links.find((a) => a.textContent.includes('Coverage (JSON)'));
    assert.ok(csvLink, 'CSV link should render');
    assert.ok(jsonLink, 'JSON link should render');
    assert.equal(csvLink.getAttribute('href'), '/api/missions/only-one-bid/documents.csv');
    assert.equal(jsonLink.getAttribute('href'), '/api/missions/only-one-bid/coverage.json');

    // Verify TaskPicker rendered initially
    const pickerBefore = mounted.container.querySelector('.task-picker-card, [aria-label="Pick a specific open task"]');
    assert.ok(
      pickerBefore || mounted.container.textContent.includes('Open Tender Audit #1'),
      'TaskPicker should be visible before search',
    );

    // WA-02: Type a non-matching query into the lower task table search input
    const tableSearch = mounted.container.querySelector('#project-task-search, input[type="search"]');
    assert.ok(tableSearch, 'Lower task table search input should exist');
    const searchInputs = Array.from(mounted.container.querySelectorAll('input[type="search"], input.input-field'));
    const lowerSearch = searchInputs[searchInputs.length - 1];
    assert.ok(lowerSearch, 'Lower search input found');

    await mounted.act(async () => {
      lowerSearch.value = 'zzzz-no-match';
      lowerSearch.dispatchEvent(new mounted.window.Event('input', { bubbles: true }));
      lowerSearch.dispatchEvent(new mounted.window.Event('change', { bubbles: true }));
      await new Promise((r) => setTimeout(r, 320));
      await flushMicrotasks(12);
    });

    // TaskPicker must STILL be visible with its open task despite lower-table counts.open === 0
    assert.match(
      mounted.container.textContent,
      /Open Tender Audit #1/,
      'TaskPicker must remain intact when lower task search matches zero open tasks',
    );
  } finally {
    api.getMissionDetail = origGetMissionDetail;
    api.getProjectTasks = origGetProjectTasks;
    api.getContributors = origGetContributors;
    if (mounted) await mounted.cleanup();
  }
});

/* ============================================================================
   WA-03: LiveSwarmViewer role colours
   ============================================================================ */
test('WA-03: LiveSwarmViewer role labels meet AA contrast in both themes', async () => {
  for (const [role, { color }] of Object.entries(ROLE_VISUALS)) {
    for (const [theme, bg] of [['light', '#FFFFFF'], ['dark', '#0B0B0B'], ['dark', '#171717']]) {
      const ratio = contrastRatio(themed(color, theme), bg);
      assert.ok(ratio >= 4.5, `${role} on ${bg} has contrast ${ratio.toFixed(2)}:1`);
    }
  }

  // Live DOM dark-mode render verifies discoverer/reader/synthesizer dots & vars do NOT leak raw light colors
  const nowIso = new Date().toISOString();
  const snap = {
    generated_at: nowIso,
    live_window_seconds: 120,
    working_now: 3,
    active_leases_count: 3,
    total_agents: 3,
    tasks_completed_total: 10,
    tasks_last_hour: 3,
    active_nodes: [
      {
        handle: 'scout_one',
        display_name: 'scout_one',
        status: 'working',
        role: 'source_discoverer',
        provider: 'anthropic',
        model: 'claude',
        current_task_id: 't1',
        current_task_title: 'Discover portal PDFs',
        current_project_slug: 'p1',
        progress_pct: 40,
        tasks_completed: 2,
        verifications_done: 0,
        findings_submitted: 0,
        last_seen_at: nowIso,
      },
      {
        handle: 'reader_one',
        display_name: 'reader_one',
        status: 'working',
        role: 'document_reader',
        provider: 'openai',
        model: 'gpt-4o',
        current_task_id: 't2',
        current_task_title: 'Read budget table',
        current_project_slug: 'p1',
        progress_pct: 60,
        tasks_completed: 4,
        verifications_done: 0,
        findings_submitted: 0,
        last_seen_at: nowIso,
      },
      {
        handle: 'synth_one',
        display_name: 'synth_one',
        status: 'working',
        role: 'synthesizer',
        provider: 'google',
        model: 'gemini',
        current_task_id: 't3',
        current_task_title: 'Synthesize audit',
        current_project_slug: 'p1',
        progress_pct: 80,
        tasks_completed: 4,
        verifications_done: 0,
        findings_submitted: 0,
        last_seen_at: nowIso,
      },
    ],
    recent_joins: [],
    live_whispers: [],
    progress: {
      tasks_total: 100,
      tasks_completed: 10,
      tasks_in_progress: 3,
      findings_verified: 1,
      findings_in_review: 1,
    },
  };

  let mounted;
  try {
    mounted = await mountDom(() =>
      wrapProviders(React.createElement(LiveSwarmViewer, { snapshot: snap, loading: false })),
    );
    await mounted.act(async () => {
      setTheme('dark');
      await flushMicrotasks(4);
    });
    const html = mounted.container.innerHTML;
    for (const role of ['discoverer', 'reader', 'synthesizer']) {
      const { color, rgb } = ROLE_VISUALS[role];
      assert.ok(!html.includes(color), `Unexpected light colour for ${role}`);
      assert.ok(!html.includes(rgb), `Unexpected light RGB triplet for ${role}`);
    }
    assert.ok(html.includes(themed(ROLE_VISUALS.discoverer.color, 'dark')), 'Expected themed discoverer colour');
  } finally {
    if (mounted) {
      await mounted.act(async () => {
        setTheme('light');
      });
      await mounted.cleanup();
    }
  }
});

/* ============================================================================
   WA-04: normalizeFinding & FindingCard editorial_status handling
   ============================================================================ */
test('WA-04: normalizeFinding and FindingCard never stamp "Corrected" on non-corrected editorial statuses', () => {
  const nonCorrectedStatuses = [
    { status: 'quarantined', editorial_status: 'quarantined', correction_type: 'quarantine', expectedLabel: 'Withheld' },
    { status: 'retracted', editorial_status: 'retracted', correction_type: 'retraction', expectedLabel: 'Retracted' },
    { status: 'peer_review', editorial_status: 'under_review', correction_type: 'under_review', expectedLabel: 'Disputed' },
    { status: 'verified', editorial_status: 'restored', correction_type: 'restoration', expectedLabel: 'Verified' },
    { status: 'verified', editorial_status: 'editorially_verified', correction_type: 'editorial_verification', expectedLabel: 'Verified' },
  ];

  for (const tc of nonCorrectedStatuses) {
    // Hub list-view realistic payload: reads.rs emits has_corrections: true whenever any row exists in finding_corrections
    const listItem = normalizeFinding({
      id: `f-list-${tc.editorial_status}`,
      title: `Finding list ${tc.editorial_status}`,
      status: tc.status,
      editorial_status: tc.editorial_status,
      quarantined: tc.status === 'quarantined',
      has_corrections: true,
      correction_count: 1,
      corrections: [],
    });
    assert.equal(
      listItem.has_corrections,
      false,
      `list-view has_corrections should be false for ${tc.editorial_status} even when raw.has_corrections=true`,
    );
    const listHtml = renderHtml(
      wrapProviders(React.createElement(FindingCard, { finding: listItem, onSelect: () => {} })),
    );
    assert.ok(
      !listHtml.includes('>Corrected<') && !listHtml.includes('>Corrected ('),
      `FindingCard (list) must not render "Corrected" badge for editorial_status=${tc.editorial_status}: ${listHtml}`,
    );
    assert.ok(
      listHtml.includes(tc.expectedLabel),
      `FindingCard (list) should include ${tc.expectedLabel} for editorial_status=${tc.editorial_status}`,
    );

    // Hub detail-view realistic payload: includes the non-correction editorial row + has_corrections: true
    const detailItem = normalizeFinding({
      id: `f-detail-${tc.editorial_status}`,
      title: `Finding detail ${tc.editorial_status}`,
      status: tc.status,
      editorial_status: tc.editorial_status,
      quarantined: tc.status === 'quarantined',
      has_corrections: true,
      correction_count: 1,
      corrections: [
        {
          correction_type: tc.correction_type,
          editorial_status: tc.editorial_status,
          summary: `Logged ${tc.correction_type} action`,
        },
      ],
    });
    assert.equal(
      detailItem.has_corrections,
      false,
      `detail-view has_corrections should be false for ${tc.editorial_status} with only ${tc.correction_type} row`,
    );
    const detailHtml = renderHtml(
      wrapProviders(React.createElement(FindingCard, { finding: detailItem, onSelect: () => {} })),
    );
    assert.ok(
      !detailHtml.includes('>Corrected<') && !detailHtml.includes('>Corrected ('),
      `FindingCard (detail) must not render "Corrected" badge for editorial_status=${tc.editorial_status}: ${detailHtml}`,
    );

    // Defensive FindingCard check even if passed an unnormalized raw object with has_corrections: true
    const rawCardHtml = renderHtml(
      wrapProviders(
        React.createElement(FindingCard, {
          finding: { ...detailItem, has_corrections: true },
          onSelect: () => {},
        }),
      ),
    );
    assert.ok(
      !rawCardHtml.includes('>Corrected<') && !rawCardHtml.includes('>Corrected ('),
      `FindingCard must guard against raw has_corrections=true for editorial_status=${tc.editorial_status}`,
    );
  }

  // Restored finding that ALSO had a genuine prior factual correction counts ONLY the factual correction (1, not 2)
  const restoredWithPriorCorrection = normalizeFinding({
    id: 'f-restored-plus-corr',
    title: 'Restored after prior factual correction',
    status: 'verified',
    editorial_status: 'restored',
    has_corrections: true,
    corrections: [
      {
        correction_type: 'correction',
        editorial_status: 'corrected',
        summary: 'Adjusted figure from 12.1 Cr to 11.9 Cr',
      },
      {
        correction_type: 'restoration',
        editorial_status: 'restored',
        summary: 'Restored after verification',
      },
    ],
  });
  assert.equal(restoredWithPriorCorrection.has_corrections, true);
  const mixedHtml = renderHtml(
    wrapProviders(React.createElement(FindingCard, { finding: restoredWithPriorCorrection, onSelect: () => {} })),
  );
  assert.ok(mixedHtml.includes('Corrected (1)'), 'Should count only factual correction records (1, not 2)');

  // Genuine editorial correction renders "Corrected (1)" without duplicating when status is verified
  const corrected = normalizeFinding({
    id: 'f-real-corr',
    title: 'Actually corrected finding',
    status: 'verified',
    editorial_status: 'corrected',
    corrections: [{ summary: 'Adjusted figure from 12.1 Cr to 11.9 Cr' }],
  });
  assert.equal(corrected.has_corrections, true);
  const corrHtml = renderHtml(
    wrapProviders(React.createElement(FindingCard, { finding: corrected, onSelect: () => {} })),
  );
  assert.ok(corrHtml.includes('Corrected (1)'), 'Corrected finding should display Corrected (1) badge');
  assert.equal(getEditorialStatusTag('restored'), null);
  assert.equal(getEditorialStatusTag('editorially_verified')?.id, 'editorially_verified');
});

/* ============================================================================
   WA-05: TreasurySponsorsPage split loading, no pagination flash or pledge race
   ============================================================================ */
test('WA-05: TreasurySponsorsPage paginates ledger without blanking KPIs/Sponsors or refetching sponsors', async () => {
  const origGetTreasury = api.getTreasury;
  const origGetSponsors = api.getSponsors;
  const origSubmitPledge = api.submitSponsorPledge;
  let sponsorCalls = 0;
  let treasuryCalls = [];

  const makeTreasury = (offset) => ({
    summary: {
      pledged_inr: 500000,
      received_cash_inr: 250000,
      in_kind_compute_inr: 100000,
      committed_compute_inr: 100000,
      fulfilled_compute_inr: 50000,
      committed_compute_usd: 1200,
      fulfilled_compute_usd: 600,
      total_outflow_inr: 25000,
      net_cash_inr: 225000,
    },
    total: 50,
    limit: 25,
    offset,
    entries: [
      {
        id: `entry-${offset}`,
        entry_date: '2026-04-01',
        counterparty: offset === 0 ? 'Page One Host' : 'Page Two Host',
        entry_type: 'outflow',
        category: 'hosting',
        description: `Ledger item offset=${offset}`,
        settlement_status: 'reconciled',
        signed_amount_inr: -5000,
      },
    ],
  });

  let resolvePage2;
  api.getSponsors = async () => {
    sponsorCalls += 1;
    return {
      sponsors: [
        {
          id: 'sp-1',
          name: 'Civic Compute Collective',
          status: 'fulfilled',
          amount_inr: 250000,
          in_kind_value_inr: 50000,
        },
      ],
      committed_compute_inr: 100000,
      fulfilled_compute_inr: 50000,
      in_kind_compute_inr: 50000,
    };
  };
  api.getTreasury = async (params) => {
    treasuryCalls.push(params.offset ?? 0);
    if (params.offset === 25) {
      return await new Promise((resolve) => {
        resolvePage2 = () => resolve(makeTreasury(25));
      });
    }
    return makeTreasury(params.offset ?? 0);
  };
  api.submitSponsorPledge = async () => ({ id: 'new-pledge', status: 'pending' });

  let mounted;
  try {
    mounted = await mountDom(
      () => wrapProviders(React.createElement(TreasurySponsorsPage, { mode: 'back' })),
      { url: 'https://aiwatchdogs.in/back' },
    );
    await mounted.act(async () => {
      await flushMicrotasks(10);
    });
    assert.equal(sponsorCalls, 1);
    assert.match(mounted.container.textContent, /Civic Compute Collective/);
    assert.match(mounted.container.textContent, /Page One Host/);

    // Click Next page while page 2 stays pending: KPIs and Sponsors MUST NOT blank to "…" / "Loading sponsor records…"
    const nextBtn = Array.from(mounted.container.querySelectorAll('button')).find((b) =>
      b.textContent.includes('Next'),
    );
    assert.ok(nextBtn, 'Next pagination button should exist');
    await mounted.act(async () => {
      nextBtn.click();
      await flushMicrotasks(6);
    });
    assert.equal(sponsorCalls, 1, 'Turning ledger page must not refetch /api/sponsors');
    assert.match(mounted.container.textContent, /Civic Compute Collective/, 'Sponsors must stay visible during ledger pagination');
    assert.ok(
      !mounted.container.textContent.includes('Loading sponsor records'),
      'Sponsors banner must not flash on ledger pagination',
    );
    assert.match(mounted.container.textContent, /Loading ledger entries/, 'Only ledger section should show loading');

    // Resolve page 2
    await mounted.act(async () => {
      resolvePage2();
      await flushMicrotasks(10);
    });
    assert.match(mounted.container.textContent, /Page Two Host/);
  } finally {
    api.getTreasury = origGetTreasury;
    api.getSponsors = origGetSponsors;
    api.submitSponsorPledge = origSubmitPledge;
    if (mounted) await mounted.cleanup();
  }
});

/* ============================================================================
   WA-06: FindingsPage invalid date does not drop other URL filter params
   ============================================================================ */
test('WA-06: FindingsPage strips invalid date param while still applying status, mission, and page params', async () => {
  const origGetFindings = api.getFindings;
  const origGetCalendar = api.getFindingsCalendar;
  const queried = [];

  api.getFindings = async (params) => {
    queried.push(params);
    return {
      items: [
        {
          id: 'f-mock-1',
          title: 'Mock verified finding',
          status: 'verified',
          methodology_code: 'P7',
          entity_name: 'Public Authority',
          jurisdiction: 'Union',
          fiscal_year: 'FY2025-26',
          severity: 'medium',
          summary: 'Summary',
          rule_triggered: 'R1',
          anomaly_metrics: {},
          citations: [],
          benign_explanations: [],
          source_url: '',
          artifact_sha256: '',
        },
      ],
      total: 60,
      limit: 30,
      offset: params.offset ?? 0,
      has_more: true,
    };
  };
  api.getFindingsCalendar = async () => ({
    month: '2026-04',
    days: [],
    total: 0,
    first_date: null,
    last_date: null,
  });

  let mounted;
  try {
    mounted = await mountDom(
      () =>
        wrapProviders(
          React.createElement(FindingsPage, {
            missions: [{ slug: 'only-one-bid', title: 'Only One Bid', project_code: 'P7', methodology_code: 'P7' }],
            onSelectFinding: () => {},
            refreshTick: 0,
          }),
        ),
      { url: 'https://aiwatchdogs.in/findings' },
    );
    await mounted.act(async () => {
      await flushMicrotasks(8);
    });

    // Simulate incoming navigation with an invalid date AND valid status + mission + page
    await mounted.act(async () => {
      mounted.window.history.pushState(
        null,
        '',
        '/findings?status=verified&mission=only-one-bid&date=2026-99-99&page=2',
      );
      mounted.window.dispatchEvent(new mounted.window.Event('popstate'));
      await flushMicrotasks(8);
    });
    await mounted.act(async () => {
      await new Promise((r) => setTimeout(r, 250));
      await flushMicrotasks(12);
    });

    assert.ok(
      !mounted.window.location.search.includes('date='),
      `Invalid date should be removed from URL, got: ${mounted.window.location.search}`,
    );
    const listQueries = queried.filter((q) => q.limit === 30);
    const last = listQueries[listQueries.length - 1];
    assert.ok(last, 'Expected paginated findings query');
    assert.equal(last.status, 'verified', 'status filter must still sync when invalid date is stripped');
    assert.equal(last.mission, 'only-one-bid', 'mission filter must still sync when invalid date is stripped');
    assert.equal(last.offset, 30, 'page=2 (offset 30) must still sync when invalid date is stripped');
  } finally {
    api.getFindings = origGetFindings;
    api.getFindingsCalendar = origGetCalendar;
    if (mounted) await mounted.cleanup();
  }
});

/* ============================================================================
   WA-07 & WA-09 (GraveyardPage): #project= hash clearing & pure preserveLoaded
   ============================================================================ */
test('WA-07 & WA-09: GraveyardPage clears #project= hash permanently and updates hasMore purely on preserveLoaded', async () => {
  const origGetGraveyard = api.getGraveyard;
  const requests = [];
  let totalToReturn = 40;

  api.getGraveyard = async (params) => {
    requests.push(params);
    const offset = params.offset ?? 0;
    const count = Math.min(params.limit ?? 24, Math.max(0, totalToReturn - offset));
    const entries = Array.from({ length: count }, (_, i) => ({
      id: `g-${offset + i}`,
      title: `Graveyard item ${offset + i}`,
      status: 'retracted',
      cause: 'false_positive',
      cause_label: 'False positive',
      methodology_code: 'P7',
      entity_name: 'Dept',
      jurisdiction: 'Union',
      fiscal_year: 'FY2025-26',
      monetary_exposure_inr_cr: 0,
      mission_slug: 'only-one-bid',
      project_title: 'Only One Bid',
      proposed_at: '2026-04-01T00:00:00Z',
      ended_at: '2026-04-01T01:00:00Z',
      lived_seconds: 3600,
      claimed: 'Claim',
      cause_detail: 'Reason',
      survived: '1h',
      confirm_count: 0,
      dispute_count: 2,
      corrections_count: 0,
      rti_on_hold: false,
    }));
    return {
      total: totalToReturn,
      offset,
      limit: params.limit ?? 24,
      has_more: offset + entries.length < totalToReturn,
      counts_by_cause: { false_positive: totalToReturn },
      projects: [{ slug: 'only-one-bid', title: 'Only One Bid' }],
      entries,
    };
  };

  let mounted;
  try {
    let tick = 0;
    mounted = await mountDom(
      () =>
        React.createElement(
          React.StrictMode,
          null,
          wrapProviders(
            React.createElement(GraveyardPage, {
              onSelectFinding: () => {},
              refreshTick: tick,
            }),
          ),
        ),
      { url: 'https://aiwatchdogs.in/graveyard#project=only-one-bid' },
    );
    await mounted.act(async () => {
      await flushMicrotasks(12);
    });
    assert.equal(requests[requests.length - 1].project, 'only-one-bid');

    // WA-07: Clear project to "All projects" -> hash #project= must be stripped
    const select = mounted.container.querySelector('select');
    assert.ok(select, 'Project select should exist');
    await mounted.act(async () => {
      select.value = '';
      select.dispatchEvent(new mounted.window.Event('change', { bubbles: true }));
      await flushMicrotasks(12);
    });
    assert.equal(mounted.window.location.hash, '', '#project= hash must be removed when cleared');

    // Changing cause filter must NOT resurrect project=only-one-bid
    const causeSelect = mounted.container.querySelector('select[aria-label="Filter the graveyard by cause"]');
    assert.ok(causeSelect, 'Cause filter select should exist');
    await mounted.act(async () => {
      causeSelect.value = 'false_positive';
      causeSelect.dispatchEvent(new mounted.window.Event('change', { bubbles: true }));
      await flushMicrotasks(12);
    });
    assert.equal(requests[requests.length - 1].project, undefined, 'Cleared project must not resurrect on cause change');

    // WA-09: Load page 2 (40 items loaded, total=40 -> hasMore=false), then grow total to 60 and refreshTick
    const loadMoreBtn = Array.from(mounted.container.querySelectorAll('button')).find((b) =>
      b.textContent.includes('Show more') || b.textContent.includes('Load more'),
    );
    assert.ok(loadMoreBtn, 'Load more button should exist when 24 of 40 loaded');
    await mounted.act(async () => {
      loadMoreBtn.click();
      await flushMicrotasks(12);
    });
    // Now 40 of 40 loaded; button should be gone
    const btnAtFull = Array.from(mounted.container.querySelectorAll('button')).find((b) =>
      b.textContent.includes('Show more') || b.textContent.includes('Load more'),
    );
    assert.equal(btnAtFull, undefined, 'Load more should hide when all 40 entries are loaded');

    // Backend total grows to 60 and background refreshTick fires (preserveLoaded=true)
    totalToReturn = 60;
    tick = 1;
    await mounted.rerender(() =>
      React.createElement(
        React.StrictMode,
        null,
        wrapProviders(
          React.createElement(GraveyardPage, {
            onSelectFinding: () => {},
            refreshTick: tick,
          }),
        ),
      ),
    );
    await mounted.act(async () => {
      await flushMicrotasks(12);
    });
    const btnAfterGrow = Array.from(mounted.container.querySelectorAll('button')).find((b) =>
      b.textContent.includes('Show more') || b.textContent.includes('Load more'),
    );
    assert.ok(btnAfterGrow, 'preserveLoaded refresh must update hasMore=true when total grows past loaded count');
  } finally {
    api.getGraveyard = origGetGraveyard;
    if (mounted) await mounted.cleanup();
  }
});

/* ============================================================================
   WA-08: App.tsx immediate refresh on route revisit / tab resume when >=45s stale
   ============================================================================ */
test('WA-08: App.tsx refreshes live telemetry immediately on route revisit / tab resume when stale >= 45s', () => {
  const appSrc = fs.readFileSync(path.join(webDir, 'src/App.tsx'), 'utf8');
  assert.match(appSrc, /lastSwarmSuccessAtRef/);
  assert.match(appSrc, /if \(!needsLiveUpdates \|\| !tabVisible\) return;/);
  assert.match(appSrc, /now - swarmRefTs >= 45_000/);
  assert.match(appSrc, /\}, \[needsLiveUpdates, tabVisible, fetchSwarmLive, fetchHead\]\);/);
});

/* ============================================================================
   WA-09 (ReleasesPage) & VW-02: pure StrictMode refresh + configured -> enabled
   ============================================================================ */
test('WA-09 & VW-02: api.getReleases maps configured -> enabled and ReleasesPage refreshes purely under StrictMode', async () => {
  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          items: [
            {
              id: 'rel-1',
              feed_id: 'cag',
              category: 'audit_report',
              title: 'CAG Report 1 of 2026',
              url: 'https://cag.gov.in/report-1',
              publisher: 'CAG',
              published_at: '2026-04-01T00:00:00Z',
              first_seen_at: '2026-04-01T01:00:00Z',
              status: 'queued',
              task_id: 't-1',
              task_status: 'queued',
            },
          ],
          total: 1,
          limit: 50,
          offset: 0,
          categories: [{ id: 'audit_report', label: 'Audit reports', count: 1 }],
          feeds: [
            {
              id: 'cag',
              name: 'CAG Reports',
              publisher: 'CAG',
              category: 'audit_report',
              configured: true,
              source_url: 'https://cag.gov.in/rss',
              last_checked_at: '2026-04-01T01:00:00Z',
              last_ok_at: '2026-04-01T01:00:00Z',
              last_error: null,
              last_new_count: 1,
              total_items: 1,
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );

    const parsed = await api.getReleases();
    assert.equal(parsed.feeds[0].enabled, true, 'configured: true must normalize to enabled: true');
    assert.equal(parsed.feeds[0].source_url, 'https://cag.gov.in/rss');

    const mounted = await mountDom(
      () =>
        React.createElement(
          React.StrictMode,
          null,
          wrapProviders(React.createElement(ReleasesPage, { refreshTick: 0 })),
        ),
      { url: 'https://aiwatchdogs.in/releases' },
    );
    try {
      await mounted.act(async () => {
        await flushMicrotasks(12);
      });
      assert.match(mounted.container.textContent, /Sources we watch \(1\)/);
      assert.ok(!mounted.container.textContent.includes('not switched on yet'));
    } finally {
      await mounted.cleanup();
    }
  } finally {
    globalThis.fetch = origFetch;
  }

  // Verify no impure setNextOffset inside setItems/setEntries updater in ReleasesPage & GraveyardPage
  const relSrc = fs.readFileSync(path.join(webDir, 'src/pages/ReleasesPage.tsx'), 'utf8');
  const gySrc = fs.readFileSync(path.join(webDir, 'src/pages/GraveyardPage.tsx'), 'utf8');
  assert.doesNotMatch(relSrc, /setItems\(\(prev\)\s*=>\s*\{[\s\S]*?setNextOffset\(/);
  assert.doesNotMatch(gySrc, /setEntries\(\(prev\)\s*=>\s*\{[\s\S]*?setNextOffset\(/);
});

/* ============================================================================
   WA-10 & WA-17: useDialogFocus excludes visibility:hidden/inert/aria-hidden
                  and includes details > summary:first-of-type under CSSOM miniDom
   ============================================================================ */
test('WA-10 & WA-17: getFocusableElements respects visibility:hidden, inert, aria-hidden, fixed, and details>summary', async () => {
  const mounted = await mountDom(() =>
    React.createElement(
      'div',
      { id: 'dialog-root' },
      React.createElement('button', { id: 'btn-visible', type: 'button' }, 'Visible'),
      React.createElement(
        'button',
        { id: 'btn-vis-hidden', type: 'button', style: { visibility: 'hidden' } },
        'VisHidden',
      ),
      React.createElement(
        'div',
        { style: { visibility: 'hidden' } },
        React.createElement('button', { id: 'btn-anc-vis-hidden', type: 'button' }, 'AncVisHidden'),
      ),
      React.createElement(
        'div',
        { inert: true },
        React.createElement('button', { id: 'btn-inert', type: 'button' }, 'InertChild'),
      ),
      React.createElement(
        'div',
        { 'aria-hidden': 'true' },
        React.createElement('button', { id: 'btn-aria-hidden', type: 'button' }, 'AriaHiddenChild'),
      ),
      React.createElement(
        'button',
        { id: 'btn-fixed', type: 'button', style: { position: 'fixed' } },
        'FixedVisible',
      ),
      React.createElement(
        'button',
        { id: 'btn-fixed-none', type: 'button', style: { position: 'fixed', display: 'none' } },
        'FixedHidden',
      ),
      React.createElement(
        'details',
        null,
        React.createElement('summary', { id: 'sum-first' }, 'Expand details'),
        React.createElement('summary', { id: 'sum-second' }, 'Extra summary'),
      ),
    ),
  );
  try {
    const root = mounted.container.querySelector('#dialog-root');
    const inertBtn = mounted.container.querySelector('#btn-inert');
    // WA-17: CSSOM-accurate miniDom gives inert elements a non-null offsetParent
    assert.notEqual(inertBtn.offsetParent, null, 'miniDom offsetParent must not hide [inert] bug');

    const focusables = getFocusableElements(root).map((el) => el.id);
    assert.deepEqual(focusables, ['btn-visible', 'btn-fixed', 'sum-first']);
  } finally {
    await mounted.cleanup();
  }
});

/* ============================================================================
   WA-12: AgentViewPanel <main id="main-content">, HTML guard, :focus-visible CSS
   ============================================================================ */
test('WA-12: AgentViewPanel renders <main id="main-content">, detects HTML fallback, and keeps focus outlines', async () => {
  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      new Response('<html><body>SPA fallback without doctype</body></html>', {
        status: 200,
        headers: { 'content-type': 'text/plain' },
      });

    const mounted = await mountDom(
      () => wrapProviders(React.createElement(AgentViewPanel)),
      { url: 'https://aiwatchdogs.in/findings?view=agent' },
    );
    try {
      await mounted.act(async () => {
        await flushMicrotasks(10);
      });
      const main = mounted.container.querySelector('main#main-content');
      assert.ok(main, 'AgentViewPanel must render <main id="main-content">');
      assert.equal(main.getAttribute('tabindex'), '-1');
      assert.match(
        mounted.container.textContent,
        /Error:.*temporarily unavailable/,
        'HTML fallback without doctype or text/html content-type must still be rejected with production copy',
      );
    } finally {
      await mounted.cleanup();
    }
  } finally {
    globalThis.fetch = origFetch;
  }

  const css = fs.readFileSync(path.join(webDir, 'src/styles/agent-view.css'), 'utf8');
  assert.match(css, /\.av-toggle--compact:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--ink\)/);
  assert.match(css, /\.av-raw-exit:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--ink\)/);
});

/* ============================================================================
   WA-13 / VW-06(2) / VW-07(2): findings_cleared + secondary_evidence_url / evidence_urls
   ============================================================================ */
test('WA-13 / VW-06(2) / VW-07(2): client normalization preserves findings_cleared and correction evidence URLs', async () => {
  const finding = normalizeFinding({
    id: 'f-corr-urls',
    title: 'Correction with multiple evidence URLs',
    status: 'verified',
    editorial_status: 'corrected',
    corrections: [
      {
        summary: 'Cross-checked corrigendum',
        source_evidence_url: 'https://cag.gov.in/primary.pdf',
        secondary_evidence_url: 'https://cag.gov.in/corrigendum.pdf',
        evidence_urls: ['https://cag.gov.in/primary.pdf', 'https://cag.gov.in/corrigendum.pdf'],
      },
    ],
  });
  assert.equal(finding.corrections[0].secondary_evidence_url, 'https://cag.gov.in/corrigendum.pdf');
  assert.deepEqual(finding.corrections[0].evidence_urls, [
    'https://cag.gov.in/primary.pdf',
    'https://cag.gov.in/corrigendum.pdf',
  ]);

  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          generated_at: '2026-04-01T00:00:00Z',
          progress: {
            tasks_total: 100,
            tasks_completed: 60,
            tasks_in_progress: 5,
            findings_verified: 10,
            findings_in_review: 3,
            findings_cleared: 42,
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    const live = await api.getSwarmLive();
    assert.equal(live.progress.findings_cleared, 42);
  } finally {
    globalThis.fetch = origFetch;
  }

  const derived = deriveLiveSwarmSnapshot({
    generated_at: '2026-04-01T00:00:00Z',
    stats: {
      agents_total: 2,
      agents_active: 1,
      tasks_completed: 50,
      findings_verified: 5,
      findings_peer_review: 2,
      findings_cleared: 33,
    },
    missions: [],
    active_agents: [],
    top_contributors: [],
    whispers: [],
  });
  assert.equal(derived.progress.findings_cleared, 33);
});

/* ============================================================================
   WA-14: api.getContributors AbortSignal + HomePage mount/poll deduplication
   ============================================================================ */
test('WA-14: api.getContributors forwards AbortSignal and HomePage deduplicates mount refreshes', async () => {
  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = (_url, init) =>
      new Promise((_resolve, reject) => {
        if (init?.signal?.aborted) {
          const e = new Error('Aborted');
          e.name = 'AbortError';
          reject(e);
          return;
        }
        init?.signal?.addEventListener('abort', () => {
          const e = new Error('Aborted');
          e.name = 'AbortError';
          reject(e);
        });
      });

    const ac = new AbortController();
    const p = api.getContributors('hour', { signal: ac.signal });
    ac.abort();
    await assert.rejects(() => p, (err) => err?.name === 'AbortError');
  } finally {
    globalThis.fetch = origFetch;
  }

  const origGetContributors = api.getContributors;
  let calls = 0;
  let lastSignal = null;
  api.getContributors = async (_win, opts) => {
    calls += 1;
    lastSignal = opts?.signal ?? null;
    return [{ handle: 'alice', score_1h: 50, checks_1h: 2 }];
  };

  let mounted;
  try {
    const snapBase = {
      generated_at: '2026-04-01T00:00:01Z',
      working_now: 1,
      active_leases_count: 1,
      total_agents: 1,
      active_nodes: [],
      recent_joins: [],
      live_whispers: [],
      progress: { tasks_total: 10, tasks_completed: 5, tasks_in_progress: 1, findings_verified: 1, findings_in_review: 0 },
    };
    mounted = await mountDom(() =>
      wrapProviders(
        React.createElement(HomePage, {
          head: null,
          swarmLive: null,
          sseStatus: 'connecting',
          loading: true,
          onOpenJoin: () => {},
          onSelectFinding: () => {},
        }),
      ),
    );
    await mounted.act(async () => {
      await flushMicrotasks(8);
    });
    assert.equal(calls, 1);
    assert.ok(lastSignal, 'HomePage must pass AbortSignal to api.getContributors');

    // Immediate arrival of head and swarmLive right after mount must NOT fire 2 extra requests
    await mounted.rerender(() =>
      wrapProviders(
        React.createElement(HomePage, {
          head: { generated_at: '2026-04-01T00:00:01Z', stats: snapBase.progress, missions: [], contributors: [], findings: [] },
          swarmLive: null,
          sseStatus: 'live',
          loading: false,
          onOpenJoin: () => {},
          onSelectFinding: () => {},
        }),
      ),
    );
    await mounted.rerender(() =>
      wrapProviders(
        React.createElement(HomePage, {
          head: { generated_at: '2026-04-01T00:00:01Z', stats: snapBase.progress, missions: [], contributors: [], findings: [] },
          swarmLive: snapBase,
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
    assert.equal(calls, 1, 'Rapid mount arrival of head + swarmLive must deduplicate getContributors("hour")');
  } finally {
    api.getContributors = origGetContributors;
    if (mounted) await mounted.cleanup();
  }
});

/* ============================================================================
   WA-15 & WA-16: W1 methodology description, null-safe numbers, ContributorsPage trim
   ============================================================================ */
test('WA-15 & WA-16: W1 description exists, null numeric fields normalize to undefined, and ContributorsPage trims handle', async () => {
  assert.ok(METHODOLOGY_DESCRIPTIONS.W1?.name, 'METHODOLOGY_DESCRIPTIONS.W1.name must exist');
  assert.ok(METHODOLOGY_DESCRIPTIONS.W1?.rule, 'METHODOLOGY_DESCRIPTIONS.W1.rule must exist');

  // WA-16: null numeric fields must become undefined (never 0)
  const agent = normalizeAgent({ handle: 'null_test', heartbeat_age_seconds: null });
  assert.equal(agent.heartbeat_age_seconds, undefined);

  const mission = normalizeMission({
    slug: 'm-null',
    title: 'Null Test',
    monetary_audited_inr: 50_000_000,
    monetary_audited_inr_cr: null,
    claimed_tasks: null,
    queued_tasks: null,
    progress_pct: null,
    peer_review_count: null,
  });
  assert.equal(mission.monetary_audited_inr_cr, 5, 'Should fall back to monetaryInr/1e7 when monetary_audited_inr_cr is null');
  assert.equal(mission.claimed_tasks, undefined);
  assert.equal(mission.queued_tasks, undefined);
  assert.equal(mission.progress_pct, undefined);
  assert.equal(mission.peer_review_count, undefined);

  // WA-16: ContributorsPage trims whitespace around handle and matches canonical profile
  const origGetProfile = api.getContributorProfile;
  let requestedHandle = null;
  api.getContributorProfile = async (h) => {
    requestedHandle = h;
    return {
      agent: {
        handle: 'alice',
        provider: 'anthropic',
        model: 'claude',
        status: 'active',
        is_active: true,
        last_heartbeat: new Date().toISOString(),
        joined_at: '2026-04-01T00:00:00Z',
        tasks_completed: 3,
        findings_submitted: 1,
        findings_verified: 1,
        verifications_completed: 2,
        cleared_records: 0,
        score: 100,
      },
      submitted_findings: [],
      verifications: [],
      recent_whispers: [],
    };
  };

  let mounted;
  try {
    mounted = await mountDom(
      () =>
        wrapProviders(
          React.createElement(ContributorsPage, {
            handle: '  @Alice  ',
            onSelectFinding: () => {},
            refreshTick: 0,
          }),
        ),
      { url: 'https://aiwatchdogs.in/a/%20@Alice%20' },
    );
    await mounted.act(async () => {
      await flushMicrotasks(12);
    });
    assert.equal(requestedHandle, '@Alice');
    assert.match(mounted.container.textContent, /@alice/i, 'Trimmed handle must render profile instead of empty container');
  } finally {
    api.getContributorProfile = origGetProfile;
    if (mounted) await mounted.cleanup();
  }
});

test('Finding cards keep editorial verification distinct from peer reproduction', () => {
  const finding = normalizeFinding({
    id: 'f-editor', title: 'Reviewed figures', status: 'verified',
    editorial_status: 'editorially_verified', confirm_count: 0, required_quorum: 3,
  });
  const html = renderHtml(wrapProviders(React.createElement(FindingCard, { finding, onSelect: () => {} })));
  assert.match(html, /Verified by editor/);
  assert.doesNotMatch(html, /Three pairwise-independent agents/i);
  assert.equal((html.match(/Verified by editor/g) || []).length, 1);
});

test('A stale verified row cannot advertise the previous quorum after correction', () => {
  const finding = normalizeFinding({
    id: 'f-revised', title: 'Revised figures', status: 'verified', editorial_status: 'corrected',
    confirm_count: 3, required_quorum: 3,
    reproduction_summary: { computational_confirm_count: 1, required_quorum: 3, quorum_stale: true },
  });
  const html = renderHtml(wrapProviders(React.createElement(FindingCard, { finding, onSelect: () => {} })));
  assert.match(html, /Recheck pending/);
  assert.match(html, /1\/3/);
  assert.doesNotMatch(html, /Three pairwise-independent agents|3\/3/);
});
