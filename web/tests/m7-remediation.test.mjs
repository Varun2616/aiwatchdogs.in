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
  'src/components/SystemStatus.tsx',
  'src/components/visuals/BudgetAuditVisualizer.tsx',
  'src/components/visuals/WebsiteAuditVisualizer.tsx',
  'src/components/visuals/UnionBudgetVisualizer.tsx',
  'src/pages/HomePage.tsx',
  'src/pages/BriefPage.tsx',
  'src/pages/FindingsPage.tsx',
]);

const { api, deriveLiveSwarmSnapshot } = mods['src/api/client.ts'];
const { RouterProvider, Link } = mods['src/router.tsx'];
const { resolveRouteTitle, App } = mods['src/App.tsx'];
const { routeToMarkdownPath } = mods['src/lib/webmcp.ts'];
const { AgentViewProvider } = mods['src/components/AgentView.tsx'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { FindingCard } = mods['src/components/FindingCard.tsx'];
const { FindingDrawer } = mods['src/components/FindingDrawer.tsx'];
const { SystemStatus } = mods['src/components/SystemStatus.tsx'];
const { BudgetAuditVisualizer } = mods['src/components/visuals/BudgetAuditVisualizer.tsx'];
const { WebsiteAuditVisualizer } = mods['src/components/visuals/WebsiteAuditVisualizer.tsx'];
const { UnionBudgetVisualizer } = mods['src/components/visuals/UnionBudgetVisualizer.tsx'];
const { HomePage } = mods['src/pages/HomePage.tsx'];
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
  // A stale list count must not override the latest detail summary.
  api.getFindingDetail = async () => ({
    ...correctedFinding,
    confirm_count: 3,
    reproduction_summary: {
      computational_confirm_count: 1, required_quorum: 3, editorial_review_count: 1,
      quorum_stale: true,
    },
  });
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

test('F088: deriveLiveSwarmSnapshot derives Hub-aligned primary tasks_queued', () => {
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
});

test('F134: resolveRouteTitle maps routes accurately and App moves focus to #main-content and updates document.title on navigation', async () => {
  assert.match(resolveRouteTitle('/findings', '', []), /Findings/);
  assert.match(resolveRouteTitle('/graveyard', '', []), /Withdrawn and disputed findings/);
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

test('RTI drawer withholds filing actions on a draft or finding hold and keeps an active draft usable', async () => {
  const originalDetail = api.getFindingDetail;
  const originalView = api.recordFindingView;
  const { normalizeFinding } = mods['src/api/client.ts'];
  api.recordFindingView = async () => {};
  try {
    for (const [status, editorial, draftStatus, holdKind] of [
      ['verified', 'none', 'quarantined', 'editorial'],
      ['verified', 'none', 'editorial_hold', 'editorial'],
      ['verified', 'under_review', 'draft', 'editorial'],
      ['disputed', 'none', 'draft', 'disputed'],
      ['verified', 'restored', 'draft', null],
    ]) {
      const finding = normalizeFinding({
        id: 'f-rti', status, editorial_status: editorial, title: 'Public record',
        rti_draft: {
          status: draftStatus, subject: 'Request', body_text: 'Records request fixture',
          rti_portal_url: 'https://rtionline.gov.in/', jurisdiction_level: 'central',
        },
      });
      api.getFindingDetail = async () => finding;
      const mounted = await mountDom(() => wrapProviders(React.createElement(FindingDrawer, {
        findingId: 'f-rti', onClose: () => {},
      })));
      try {
        await mounted.act(async () => { await flushMicrotasks(6); });
        const text = mounted.container.textContent || '';
        if (holdKind) {
          if (holdKind === 'editorial') {
            assert.match(text, /Editorial Hold:/);
          } else {
            // A disputed finding is not verified, so the panel offers no draft at all.
            assert.match(text, /This finding is disputed, so there is no RTI draft/);
            assert.doesNotMatch(text, /Editorial Hold:|Generate RTI Act 2005 Draft/);
          }
          assert.doesNotMatch(text, /Filing Guide|rtionline\.gov\.in|Refresh Draft|Copy Text|Download \.txt/);
          if (draftStatus === 'quarantined') assert.doesNotMatch(text, /Records request fixture/);
        } else {
          assert.match(text, /Refresh Draft/);
          assert.match(text, /Filing Guide/);
          assert.match(text, /Copy Text/);
          assert.match(text, /Download \.txt/);
        }
      } finally {
        await mounted.cleanup();
      }
    }
  } finally {
    api.getFindingDetail = originalDetail;
    api.recordFindingView = originalView;
  }
});

test('Finding panel shows RTI drafts and severity only on verified findings, with no votes', async () => {
  const originalDetail = api.getFindingDetail;
  const originalView = api.recordFindingView;
  const { normalizeFinding } = mods['src/api/client.ts'];
  api.recordFindingView = async () => {};
  const hash = 'd4a0846bbe9179f7e1c9df7e7cf275785c9a99ef1b1e573fa3104a4c9a170383';
  try {
    for (const [status, confirms] of [['cleared', 0], ['peer_review', 1], ['verified', 2]]) {
      const finding = normalizeFinding({
        id: 'f-panel', status, severity: 'low', title: 'Public record', confirm_count: confirms, required_quorum: 2,
        summary: `Verified primary-source SHA-256 (${hash}) and ran the check.`,
      });
      api.getFindingDetail = async () => finding;
      const mounted = await mountDom(() => wrapProviders(React.createElement(FindingDrawer, {
        findingId: 'f-panel', onClose: () => {},
      })));
      try {
        await mounted.act(async () => { await flushMicrotasks(6); });
        const text = mounted.container.textContent || '';
        assert.doesNotMatch(text, /Was this finding useful\?|Severity \/ Quorum/);
        assert.doesNotMatch(text, new RegExp(hash));
        assert.match(text, /d4a0846b…/);
        if (status === 'cleared') {
          assert.match(text, /Checked, nothing flagged/);
          assert.match(text, /nothing was flagged, so there is no RTI request to draft/);
          assert.doesNotMatch(text, /Generate RTI Act 2005 Draft|RTI draft$|LOW/);
        } else if (status === 'peer_review') {
          assert.match(text, /1 of 2 done/);
          assert.match(text, /An RTI draft becomes available once 2 independent checks agree/);
          assert.doesNotMatch(text, /Generate RTI Act 2005 Draft|LOW/);
        } else {
          assert.match(text, /LOW · 2 of 2 done/);
          assert.match(text, /Generate RTI Act 2005 Draft/);
        }
      } finally {
        await mounted.cleanup();
      }
    }
  } finally {
    api.getFindingDetail = originalDetail;
    api.recordFindingView = originalView;
  }
});
