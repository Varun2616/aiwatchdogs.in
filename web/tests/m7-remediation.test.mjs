import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import {
  loadWebModule,
  loadWebModules,
  mountDom,
  nodeText,
  parseHtml,
  renderHtml,
  webDir,
} from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/api/client.ts',
  'src/router.tsx',
  'src/App.tsx',
  'src/lib/webmcp.ts',
  'src/components/AgentView.tsx',
  'src/components/Toast.tsx',
  'src/components/FindingCard.tsx',
  'src/components/FindingDrawer.tsx',
  'src/components/LiveSwarmViewer.tsx',
  'src/components/ProjectLeaderboard.tsx',
  'src/components/SystemStatus.tsx',
  'src/components/visuals/BudgetAuditVisualizer.tsx',
  'src/components/visuals/WebsiteAuditVisualizer.tsx',
  'src/components/visuals/UnionBudgetVisualizer.tsx',
  'src/pages/HomePage.tsx',
  'src/pages/TreasurySponsorsPage.tsx',
  'src/pages/BriefPage.tsx',
  'src/pages/FindingsPage.tsx',
]);

const { api, deriveLiveSwarmSnapshot } = mods['src/api/client.ts'];
const { RouterProvider, Link } = mods['src/router.tsx'];
const { backfillRecentJoinsFromHead, resolveRouteTitle, App } = mods['src/App.tsx'];
const { routeToMarkdownPath } = mods['src/lib/webmcp.ts'];
const { AgentViewProvider } = mods['src/components/AgentView.tsx'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { FindingCard } = mods['src/components/FindingCard.tsx'];
const { FindingDrawer } = mods['src/components/FindingDrawer.tsx'];
const { LiveSwarmViewer } = mods['src/components/LiveSwarmViewer.tsx'];
const { ProjectLeaderboard } = mods['src/components/ProjectLeaderboard.tsx'];
const { SystemStatus } = mods['src/components/SystemStatus.tsx'];
const { BudgetAuditVisualizer } = mods['src/components/visuals/BudgetAuditVisualizer.tsx'];
const { WebsiteAuditVisualizer } = mods['src/components/visuals/WebsiteAuditVisualizer.tsx'];
const { UnionBudgetVisualizer } = mods['src/components/visuals/UnionBudgetVisualizer.tsx'];
const { HomePage, mergeHomeContributors } = mods['src/pages/HomePage.tsx'];
const { TreasurySponsorsPage } = mods['src/pages/TreasurySponsorsPage.tsx'];
const { BriefPage } = mods['src/pages/BriefPage.tsx'];
const { FindingsPage } = mods['src/pages/FindingsPage.tsx'];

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

async function flushMicrotasks(rounds = 4) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
  }
}

test('FP-3: FindingCard and FindingDrawer do not claim verified/quorum when corrected finding has unmet post-correction quorum, and mark stale reviews as superseded', async () => {
  const correctedFinding = {
    id: 'f-corr-1',
    project_slug: 'police-finances',
    methodology_code: 'P1',
    entity_name: 'Sample Police Department',
    jurisdiction: 'Maharashtra',
    fiscal_year: '2024-25',
    title: 'Corrected budget variance waiting re-check',
    summary: 'Corrected figures awaiting independent re-verification.',
    severity: 'high',
    status: 'corrected',
    quorum_stale: true,
    confirm_count: 1,
    required_quorum: 3,
    rule_triggered: 'P1-VARIANCE',
    anomaly_metrics: { budget_estimate: 100, actual: 60 },
    citations: [],
    benign_explanations: ['Timing lag in treasury reporting.'],
    created_at: '2026-04-01T00:00:00Z',
    verifications: [
      {
        id: 'ver-stale-1',
        verifier_handle: 'old_reviewer',
        verdict: 'confirm',
        checks: {
          provenance_ok: 'pass',
          math_reproduced: 'pass',
          rule_valid: 'pass',
          legal_pii_ok: 'pass',
        },
        stale: true,
        superseded_by_correction_id: 'corr-2',
        created_at: '2026-03-31T00:00:00Z',
      },
      {
        id: 'ver-fresh-1',
        verifier_handle: 'new_reviewer',
        verdict: 'confirm',
        checks: {
          provenance_ok: 'pass',
          math_reproduced: 'pass',
          rule_valid: 'pass',
          legal_pii_ok: 'pass',
        },
        stale: false,
        created_at: '2026-04-02T00:00:00Z',
      },
    ],
  };

  const cardHtml = renderHtml(
    wrapProviders(
      React.createElement(FindingCard, {
        finding: correctedFinding,
        onSelect: () => {},
      }),
    ),
  );
  const cardText = nodeText(parseHtml(cardHtml));
  assert.match(cardText, /Editorially corrected · 1\/3 peer re-checks/);
  assert.doesNotMatch(cardText, /Quorum 3\/3/);

  const requorumedCardText = nodeText(
    parseHtml(
      renderHtml(
        wrapProviders(
          React.createElement(FindingCard, {
            finding: {
              ...correctedFinding,
              quorum_stale: false,
              confirm_count: 3,
              required_quorum: 3,
            },
            onSelect: () => {},
          }),
        ),
      ),
    ),
  );
  assert.match(requorumedCardText, /Quorum 3\/3/);

  const origGetFindingDetail = api.getFindingDetail;
  const origRecordView = api.recordFindingView;
  api.getFindingDetail = async () => correctedFinding;
  api.recordFindingView = async () => {};

  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(FindingDrawer, {
        findingId: 'f-corr-1',
        onClose: () => {},
      }),
    ),
  );
  try {
    await mounted.act(async () => {
      await flushMicrotasks(6);
    });
    const text = mounted.container.textContent || '';
    assert.match(text, /Editorially corrected · 1\/3 peer re-checks/);
    assert.doesNotMatch(text, /Computational:\s*3\/3/i);
    assert.match(text, /Pre-correction review \(superseded\)/);
  } finally {
    api.getFindingDetail = origGetFindingDetail;
    api.recordFindingView = origRecordView;
    await mounted.cleanup();
  }
});

test('F008: BudgetAuditVisualizer labels exposure as reported exposure (0 verified) when verifiedCount is 0', () => {
  const mission = {
    slug: 'police-finances',
    title: 'Police Finances',
    methodology_code: 'P1',
    verified_findings_count: 0,
    peer_review_count: 2,
    cleared_count: 0,
    unique_coverage_inr_cr: 125.5,
  };
  const html = renderHtml(
    wrapProviders(
      React.createElement(BudgetAuditVisualizer, {
        mission,
        visualSummary: {
          budget_audit: {
            verified_count: 0,
            peer_review_count: 2,
            cleared_count: 0,
            disputed_count: 0,
            total_exposure_inr_cr: 125.5,
            top_divergences: [],
            groups: [],
          },
        },
        findings: [],
      }),
    ),
  );
  assert.match(html, /reported exposure \(0 verified\)/);
  assert.doesNotMatch(html, /₹125\.5\s*Cr\s*verified/);
});

test('F081: WebsiteAuditVisualizer fetches web.matrix_endpoint when matrix is not embedded inline', async () => {
  let fetchedUrl = null;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    fetchedUrl = String(url);
    const payload = {
      summary: {
        total_checkpoints: 2,
        gigw_checkpoints: 1,
        rti_checkpoints: 1,
        statutory_other_checkpoints: 0,
        automated_http_html: 1,
        agent_inspection: 1,
        internal_governance: 0,
      },
      sections: [{ id: 'sec-1', name: 'Mandatory Notices', short_name: 'Notices', total_checkpoints: 2 }],
      checkpoints: [
        {
          id: 'CHK-001',
          framework: 'GIGW 3.0',
          section_id: 'sec-1',
          section_name: 'Mandatory Notices',
          title: 'Privacy Policy Link Present',
          verification_mode: 'automated_http_html',
          automation_coverage: 'full',
        },
      ],
    };
    return {
      ok: true,
      status: 200,
      headers: new Map([['content-type', 'application/json']]),
      text: async () => JSON.stringify(payload),
      json: async () => payload,
    };
  };

  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(WebsiteAuditVisualizer, {
        mission: { slug: 'gov-in-public-information', title: 'Gov.in', methodology_code: 'W1' },
        visualSummary: {
          website_audit: {
            matrix_endpoint: '/api/missions/gov-in-public-information/matrix',
            total_domains: 10,
            audited_domains: 4,
          },
        },
      }),
    ),
  );
  try {
    await mounted.act(async () => {
      await flushMicrotasks(8);
    });
    assert.equal(fetchedUrl, '/api/missions/gov-in-public-information/matrix');
    assert.match(mounted.container.textContent || '', /Privacy Policy Link Present/);
  } finally {
    globalThis.fetch = origFetch;
    await mounted.cleanup();
  }
});

test('F082 & F083: UnionBudgetVisualizer passes plain fiscal year on year click and displays below_estimate_pct cleanly', async () => {
  const filteredYears = [];
  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(UnionBudgetVisualizer, {
        mission: {
          slug: 'union-budget-unspent-funds',
          title: 'Union Budget',
          methodology_code: 'UB1',
        },
        visualSummary: {
          union_budget: {
            financial_years: ['2014-15'],
            years: [
              {
                year: 'FY2014-15',
                tasks: 10,
                done: 8,
                claimed: 1,
                lines: 100,
                with_actuals: 90,
                below_estimate_cr: 1200,
                leads: 3,
                compares: 'revised',
                actuals_reason: 'not_published',
              },
            ],
            top_leads: [
              {
                finding_id: 'ub-lead-1',
                entity_name: 'Ministry of Example',
                title: 'Ministry of Example',
                fiscal_year: '2024-25',
                budget_estimate_cr: 1000,
                revised_estimate_cr: 750,
                below_estimate_cr: 250,
                below_estimate_pct: 25.0,
                compare: 'revised_vs_budget_estimate',
                status: 'peer_review',
              },
            ],
          },
        },
        onFilterTasks: (year) => filteredYears.push(year),
      }),
    ),
  );
  try {
    const yearBtn = mounted.container.querySelector('.pv-ub-link');
    assert.ok(yearBtn, 'Year filter button should render');
    await mounted.act(() => {
      yearBtn.click();
    });
    assert.deepEqual(filteredYears, ['2014-15']);
    const text = mounted.container.textContent || '';
    assert.match(text, /25\.0%|25%/);
    assert.doesNotMatch(text, /undefined|NaN/);
  } finally {
    await mounted.cleanup();
  }
});

test('F084 & F086: TreasurySponsorsPage uses Promise.allSettled to isolate partial API failures and preserves F086 pagination lock', async () => {
  const origGetTreasury = api.getTreasury;
  const origGetSponsors = api.getSponsors;
  api.getTreasury = async () => ({
    summary: {
      committed_compute_inr: 0,
      fulfilled_compute_inr: 0,
      committed_compute_usd: 0,
      fulfilled_compute_usd: 0,
      received_cash_inr: 50000,
      pledged_inr: 50000,
      in_kind_compute_inr: 0,
      total_outflow_inr: 12000,
      net_cash_balance_inr: 38000,
      sponsors_count: 0,
      active_sponsors_count: 0,
      pledges_count: 0,
    },
    total: 1,
    entries: [
      {
        id: 'led-1',
        kind: 'donation',
        created_at: '2026-04-01T00:00:00Z',
        title: 'Public grant',
        amount_inr: 50000,
      },
    ],
  });
  api.getSponsors = async () => {
    throw new Error('Sponsors endpoint 503');
  };

  const mounted = await mountDom(() =>
    wrapProviders(React.createElement(TreasurySponsorsPage, { mode: 'back' })),
  );
  try {
    await mounted.act(async () => {
      await flushMicrotasks(8);
    });
    const text = mounted.container.textContent || '';
    // Treasury summary succeeded and is preserved!
    assert.match(text, /₹50,000/);
    // Sponsors failed and shows explicit error instead of "No public sponsor entries"
    assert.match(text, /Sponsors endpoint 503|Could not load sponsor/i);
    assert.doesNotMatch(text, /No public sponsor entries/);

    // F086 invariant: ledgerLoading + AbortController + ledgerSeqRef pagination lock remains intact
    const fs = await import('node:fs');
    const path = await import('node:path');
    const tspSrc = fs.readFileSync(
      path.join(webDir, 'src/pages/TreasurySponsorsPage.tsx'),
      'utf8',
    );
    assert.match(tspSrc, /ledgerSeqRef/);
    assert.match(tspSrc, /disabled=\{ledgerPage <= 0 \|\| ledgerLoading\}/);
    assert.match(tspSrc, /disabled=\{!hasNextLedgerPage \|\| ledgerLoading\}/);
  } finally {
    api.getTreasury = origGetTreasury;
    api.getSponsors = origGetSponsors;
    await mounted.cleanup();
  }
});

test('F085 & F142: LiveSwarmViewer renders accurate role labels for all Hub roles and labels verifications_done as peer reviews instead of verified', () => {
  const nowIso = new Date().toISOString();
  const roles = ['auditor', 'verifier', 'adjudicator', 'discoverer', 'reader', 'synthesizer'];
  const activeNodes = roles.map((role, idx) => ({
    handle: `node_${role}_${idx}`,
    role,
    coding_agent: 'codex',
    coding_agent_model: 'gpt-5',
    status: role === 'verifier' ? 'verifying' : 'working',
    last_seen_at: nowIso,
    tasks_completed: 2,
    verifications_done: 3,
    verifications_confirmed: 1,
    findings_submitted: 1,
    score_1h: 25,
    checks_1h: 3,
    current_task_id: `task-${idx}`,
    current_task_title: 'Checking records',
    current_project_slug: 'police-finances',
  }));

  const html = renderHtml(
    wrapProviders(
      React.createElement(LiveSwarmViewer, {
        snapshot: {
          progress: {
            tasks_total: 100,
            tasks_done: 20,
            tasks_in_progress: 6,
            tasks_queued: 74,
            peer_verify_open: 4,
            findings_total: 10,
            findings_verified: 2,
            findings_peer_review: 5,
            findings_cleared: 3,
            active_agents_now: 6,
            total_contributors: 6,
          },
          active_nodes: activeNodes,
          recent_events: [],
          recent_joins: [],
        },
        loading: false,
        sseStatus: 'open',
      }),
    ),
  );

  for (const role of roles) {
    assert.match(html, new RegExp(`node_${role}_`), `Expected node for role ${role}`);
  }
  assert.match(html, /Verifier/);
  assert.match(html, /Adjudicator/);
  assert.match(html, /Discoverer/);
  assert.match(html, /Reader/);
  assert.match(html, /Synthesizer/);
  assert.match(html, /peer review/i);
  assert.doesNotMatch(html, /3 verified/);
});

test('F087 & F088 & F133: HomePage merges /api/contributors?window=hour leaders, derives Hub-aligned primary tasks_queued, and backfills recent_joins from head.just_joined', async () => {
  // F087 unit test: mergeHomeContributors preserves hourly leader outside top-12 and merges active_nodes score_1h
  const merged = mergeHomeContributors(
    [
      { handle: 'top1', total_score: 500, total_tasks_done: 50, score_1h: 0 },
    ],
    [
      { handle: 'hourly_hero', total_score: 20, total_tasks_done: 4, score_1h: 120, checks_1h: 8 },
    ],
    [
      {
        handle: 'top1',
        role: 'auditor',
        status: 'working',
        last_seen: new Date().toISOString(),
        tasks_completed: 2,
        verifications_done: 1,
        findings_submitted: 0,
        score_1h: 65,
        checks_1h: 3,
      },
    ],
  );
  const top1 = merged.find((a) => a.handle === 'top1');
  const hero = merged.find((a) => a.handle === 'hourly_hero');
  assert.equal(top1?.score_1h, 65);
  assert.equal(hero?.score_1h, 120);

  // F088 unit test: deriveLiveSwarmSnapshot derives primary tasks_queued from missions
  const snap = deriveLiveSwarmSnapshot({
    stats: {
      tasks_completed: 40,
      tasks_queued: 70,
    },
    missions: [
      {
        slug: 'police-finances',
        title: 'Police Finances',
        status: 'active',
        total_tasks: 100,
        completed_tasks: 40,
        claimed_tasks: 5,
        queued_tasks: 55,
        peer_checks_open: 15,
      },
    ],
    active_nodes: [],
  });
  assert.equal(snap.progress.tasks_total, 100);
  assert.equal(snap.progress.tasks_queued, 55);

  // F133 unit test: backfillRecentJoinsFromHead fills empty recent_joins from head.just_joined
  const filled = backfillRecentJoinsFromHead(
    { ...snap, recent_joins: [] },
    {
      just_joined: [
        { handle: 'fresh_agent', joined_at: '2026-04-02T00:00:00Z', coding_agent: 'codex' },
      ],
    },
  );
  assert.equal(filled?.recent_joins?.length, 1);
  assert.equal(filled?.recent_joins?.[0]?.handle, 'fresh_agent');

  // F087 live mount check: HomePage requests api.getContributors('hour')
  const origGetContributors = api.getContributors;
  const calls = [];
  api.getContributors = async (windowArg) => {
    calls.push(windowArg);
    return [{ handle: 'hourly_hero', total_score: 20, score_1h: 120, checks_1h: 8 }];
  };
  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(HomePage, {
        head: {
          stats: snap.progress,
          missions: [],
          contributors: [],
          findings: [],
          just_joined: [{ handle: 'fresh_agent', joined_at: '2026-04-02T00:00:00Z' }],
        },
        swarmLive: snap,
        sseStatus: 'open',
        loading: false,
        onOpenJoin: () => {},
        onSelectFinding: () => {},
      }),
    ),
  );
  try {
    await mounted.act(async () => {
      await flushMicrotasks(6);
    });
    assert.ok(calls.includes('hour'), 'HomePage should fetch /api/contributors?window=hour');
  } finally {
    api.getContributors = origGetContributors;
    await mounted.cleanup();
  }
});

test('F132: ProjectLeaderboard prefers totalContributors over truncated array length', () => {
  const html = renderHtml(
    wrapProviders(
      React.createElement(ProjectLeaderboard, {
        allTimeAgents: Array.from({ length: 5 }, (_, i) => ({
          handle: `agent_${i}`,
          total_score: 100 - i,
          total_tasks_done: 10,
        })),
        hourAgents: [],
        totalContributors: 42,
        joinPrompt: 'join prompt',
      }),
    ),
  );
  assert.match(html, /42\s+contributor/i);
  assert.doesNotMatch(html, /5 contributor/i);
});

test('F134: resolveRouteTitle maps routes accurately and App moves focus to #main-content and updates document.title on navigation', async () => {
  assert.match(resolveRouteTitle('/findings', '', []), /Findings/);
  assert.match(resolveRouteTitle('/live', '', []), /Live/);
  assert.match(
    resolveRouteTitle('/projects/police-finances', '', [
      { slug: 'police-finances', title: 'Police Finances' },
    ]),
    /Police Finances/,
  );

  // Mock fetch minimally for App mount
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    const jsonResp = (payload) => ({
      ok: true,
      status: 200,
      headers: new Map([['content-type', 'application/json']]),
      text: async () => JSON.stringify(payload),
      json: async () => payload,
    });
    if (u.startsWith('/health')) {
      return jsonResp({ status: 'ok' });
    }
    if (u.startsWith('/api/head')) {
      return jsonResp({ stats: {}, missions: [], contributors: [], findings: [], just_joined: [] });
    }
    return jsonResp({});
  };

  const mounted = await mountDom(() => React.createElement(App, null), {
    url: 'https://aiwatchdogs.in/',
  });
  try {
    await mounted.act(async () => {
      await flushMicrotasks(8);
    });
    const findingsLink = mounted.container.querySelector('a[href="/findings"]');
    assert.ok(findingsLink, 'Expected /findings nav link in App');
    await mounted.act(async () => {
      findingsLink.click();
      await flushMicrotasks(6);
    });
    mounted.flushRaf();
    assert.match(mounted.document.title, /Findings/);
    const mainEl = mounted.container.querySelector('#main-content');
    assert.ok(mainEl, 'Expected #main-content landmark');
    assert.equal(mounted.document.activeElement?.id, 'main-content');
    assert.ok(mounted.document.activeElement === mainEl, 'Expected document.activeElement to be #main-content');
  } finally {
    globalThis.fetch = origFetch;
    await mounted.cleanup();
  }
});

test('F135: BriefPage clears LIVE_PROJECTS fallback when api.getMissions succeeds with 0 active projects', async () => {
  const origGetMissions = api.getMissions;
  api.getMissions = async () => [];
  const mounted = await mountDom(() =>
    wrapProviders(React.createElement(BriefPage, { onOpenJoin: () => {} })),
  );
  try {
    await mounted.act(async () => {
      await new Promise((r) => setTimeout(r, 15));
      await flushMicrotasks(8);
    });
    const text = mounted.container.textContent || '';
    assert.match(text, /No active audit projects are open right now/i);
    assert.doesNotMatch(text, /One Road, Two Bills/);
  } finally {
    api.getMissions = origGetMissions;
    await mounted.cleanup();
  }
});

test('F136: FindingsPage clamps out-of-range ?page=N cleanly instead of rendering "No findings yet" + "Page 9 of 2"', async () => {
  const origGetMissions = api.getMissions;
  const origGetFindings = api.getFindings;
  api.getMissions = async () => ({ missions: [] });
  api.getFindings = async ({ offset }) => {
    if (offset > 0) {
      return {
        items: [],
        findings: [],
        total: 30,
        limit: 30,
        offset,
      };
    }
    return {
      items: Array.from({ length: 30 }, (_, i) => ({
        id: `f-${i + 1}`,
        project_slug: 'police-finances',
        title: `Finding ${i + 1}`,
        severity: 'medium',
        status: 'verified',
        created_at: '2026-04-01T00:00:00Z',
      })),
      total: 30,
      limit: 30,
      offset: 0,
    };
  };

  const mounted = await mountDom(
    () =>
      wrapProviders(
        React.createElement(FindingsPage, {
          onSelectFinding: () => {},
          refreshTick: 0,
        }),
      ),
    { url: 'https://aiwatchdogs.in/findings?page=9' },
  );
  try {
    await mounted.act(async () => {
      await new Promise((r) => setTimeout(r, 220));
      await flushMicrotasks(10);
    });
    await mounted.act(async () => {
      await new Promise((r) => setTimeout(r, 220));
      await flushMicrotasks(10);
    });
    const text = mounted.container.textContent || '';
    assert.doesNotMatch(text, /No findings yet/);
    assert.doesNotMatch(text, /Page 9 of/);
    assert.match(text, /Finding 1/);
  } finally {
    api.getMissions = origGetMissions;
    api.getFindings = origGetFindings;
    await mounted.cleanup();
  }
});

test('F137: routeToMarkdownPath resolves ?finding=<id> regardless of base pathname', () => {
  assert.equal(routeToMarkdownPath('/', '?finding=f-42'), '/findings/f-42.md');
  assert.equal(routeToMarkdownPath('/projects/police-finances', '?finding=f-42'), '/findings/f-42.md');
  assert.equal(routeToMarkdownPath('/findings', '?finding=f%2D42'), '/findings/f-42.md');
});

test('F139: SystemStatus aborts hung /health requests after 10s timeout, transitions to unreachable, and reschedules', async () => {
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  const origFetch = globalThis.fetch;

  const scheduledCallbacks = [];
  let nextTimerId = 1;
  const clearedIds = new Set();

  globalThis.setTimeout = (fn, delay) => {
    const id = nextTimerId++;
    scheduledCallbacks.push({ id, fn, delay });
    return id;
  };
  globalThis.clearTimeout = (id) => {
    clearedIds.add(id);
  };

  let receivedSignal = null;
  globalThis.fetch = async (_url, opts) => {
    receivedSignal = opts?.signal;
    return new Promise((_resolve, reject) => {
      opts?.signal?.addEventListener('abort', () => {
        const err = new Error('The operation was aborted');
        err.name = 'AbortError';
        reject(err);
      });
    });
  };

  const mounted = await mountDom(() => React.createElement(SystemStatus, null));
  try {
    assert.ok(receivedSignal, 'SystemStatus should pass AbortSignal to /health fetch');
    const timeoutEntry = scheduledCallbacks.find((c) => c.delay === 10_000 && !clearedIds.has(c.id));
    assert.ok(timeoutEntry, 'Expected 10_000ms timeout timer');

    await mounted.act(async () => {
      timeoutEntry.fn();
      await flushMicrotasks(6);
    });

    assert.equal(receivedSignal.aborted, true);
    assert.match(mounted.container.textContent || '', /Hub unreachable\./);
    const recheckEntry = scheduledCallbacks.find((c) => c.delay === 60_000 && !clearedIds.has(c.id));
    assert.ok(recheckEntry, 'Expected 60_000ms recheck timer to still be scheduled after timeout');
  } finally {
    globalThis.setTimeout = origSetTimeout;
    globalThis.clearTimeout = origClearTimeout;
    globalThis.fetch = origFetch;
    await mounted.cleanup();
  }
});

test('F140: loadVisitorCount coordinates across concurrent calls/tabs with pre-claimed aw.visited and navigator.locks without double-POSTing', async () => {
  const origWindow = globalThis.window;
  const origNavigatorDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const origFetch = globalThis.fetch;

  const store = new Map();
  let postCount = 0;
  let getCount = 0;
  let sawPreClaimDuringPost = false;
  let lockUsed = false;

  globalThis.window = {
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => {
        store.set(k, String(v));
      },
      removeItem: (k) => {
        store.delete(k);
      },
    },
  };
  let lockChain = Promise.resolve();
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: {
      locks: {
        request: async (_name, cb) => {
          lockUsed = true;
          const run = lockChain.then(() => cb());
          lockChain = run.catch(() => {});
          return run;
        },
      },
    },
  });
  globalThis.fetch = async (_url, opts) => {
    if (opts?.method === 'POST') {
      postCount++;
      sawPreClaimDuringPost = String(store.get('aw.visited') || '').startsWith('claiming:');
    } else {
      getCount++;
    }
    const payload = { visitors: 101 };
    return {
      ok: true,
      status: 200,
      headers: new Map([['content-type', 'application/json']]),
      text: async () => JSON.stringify(payload),
      json: async () => payload,
    };
  };

  try {
    // 1. Two independent tab module instances racing with navigator.locks
    const tab1 = await loadWebModule('src/lib/visitors.ts', { fresh: true });
    const tab2 = await loadWebModule('src/lib/visitors.ts', { fresh: true });
    const [r1, r2] = await Promise.all([tab1.loadVisitorCount(), tab2.loadVisitorCount()]);
    assert.equal(lockUsed, true);
    assert.equal(postCount, 1);
    assert.equal(getCount, 1);
    assert.equal(sawPreClaimDuringPost, true);
    assert.equal(r1, 101);
    assert.equal(r2, 101);
    assert.ok(!String(store.get('aw.visited') || '').startsWith('claiming:'));
    assert.ok(!Number.isNaN(Date.parse(String(store.get('aw.visited') || ''))));

    // 2. Two independent tab module instances racing WITHOUT navigator.locks (localStorage pre-claim fallback)
    store.clear();
    postCount = 0;
    getCount = 0;
    sawPreClaimDuringPost = false;
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {},
    });
    const fallbackTab1 = await loadWebModule('src/lib/visitors.ts', { fresh: true });
    const fallbackTab2 = await loadWebModule('src/lib/visitors.ts', { fresh: true });
    const [f1, f2] = await Promise.all([
      fallbackTab1.loadVisitorCount(),
      fallbackTab2.loadVisitorCount(),
    ]);
    assert.equal(postCount, 1);
    assert.equal(getCount, 1);
    assert.equal(sawPreClaimDuringPost, true);
    assert.equal(f1, 101);
    assert.equal(f2, 101);
  } finally {
    globalThis.window = origWindow;
    if (origNavigatorDesc) {
      Object.defineProperty(globalThis, 'navigator', origNavigatorDesc);
    } else {
      delete globalThis.navigator;
    }
    globalThis.fetch = origFetch;
  }
});
