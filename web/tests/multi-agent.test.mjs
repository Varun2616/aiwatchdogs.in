import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import {
  assertRenderedA11y,
  findAll,
  loadWebModules,
  mountDom,
  renderHtml,
} from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/router.tsx',
  'src/components/Toast.tsx',
  'src/lib/liveSwarmHelpers.ts',
  'src/api/client.ts',
  'src/components/LiveSwarmViewer.tsx',
  'src/components/LiveAgentStrip.tsx',
  'src/components/PublicLeaderboard.tsx',
  'src/components/ContributorProfileView.tsx',
  'src/components/JoinModal.tsx',
  'src/pages/HomePage.tsx',
  'src/pages/HowItWorksPage.tsx',
  'src/pages/ContributorsPage.tsx',
  'src/pages/LiveSwarmPage.tsx',
]);

const { RouterProvider } = mods['src/router.tsx'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const helpers = mods['src/lib/liveSwarmHelpers.ts'];
const { api, deriveLiveSwarmSnapshot, normalizeSwarmNode } = mods['src/api/client.ts'];
const { LiveSwarmViewer } = mods['src/components/LiveSwarmViewer.tsx'];
const { LiveAgentStrip } = mods['src/components/LiveAgentStrip.tsx'];
const { PublicLeaderboard } = mods['src/components/PublicLeaderboard.tsx'];
const { ContributorProfileView } = mods['src/components/ContributorProfileView.tsx'];
const { JoinModal } = mods['src/components/JoinModal.tsx'];
const { computeActiveAgentCounts, mergeHomeContributors } = mods['src/pages/HomePage.tsx'];
const { HowItWorksPage } = mods['src/pages/HowItWorksPage.tsx'];
const { buildFallbackSwarmSnapshotFromLive } = mods['src/pages/LiveSwarmPage.tsx'];

const wrapProviders = (child) =>
  React.createElement(RouterProvider, null, React.createElement(ToastProvider, null, child));

const NOW = Date.now();
const isoAgo = (sec) => new Date(NOW - sec * 1000).toISOString();

function makeInstanceNode({
  handle,
  instanceId,
  workerIndex,
  activeForHandle,
  status = 'working',
  role = 'auditor',
  codingAgent = 'Claude Code',
  codingAgentModel = 'claude-opus-4-6',
  taskId,
  taskTitle,
  projectSlug = 'only-one-bid',
  ageSec = 10,
  score1h = 120,
  checks1h = 6,
}) {
  return {
    instance_id: instanceId,
    worker_index: workerIndex,
    active_instances_for_handle: activeForHandle,
    handle,
    display_name: handle,
    status,
    role,
    coding_agent: codingAgent,
    coding_agent_model: codingAgentModel,
    provider: 'rule-engine',
    model: 'deterministic-cpu-v1',
    current_task_id: taskId ?? `T-${instanceId}`,
    current_task_title: taskTitle ?? `Audit tender ${instanceId}`,
    current_project_slug: projectSlug,
    progress_pct: 55,
    tasks_completed: 25,
    verifications_done: 9,
    findings_submitted: 2,
    score: 480,
    score_1h: score1h,
    checks_1h: checks1h,
    score_today: 240,
    checks_today: 12,
    github_verified: true,
    last_seen_at: isoAgo(ageSec),
    created_at: isoAgo(3600),
  };
}

test('liveSwarmHelpers: preserves 3 and 10 simultaneous instances per handle, counts accurately, and keeps standby math exact', () => {
  const tenInstances = Array.from({ length: 10 }, (_, idx) =>
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: `inst-raj-${idx + 1}`,
      workerIndex: idx + 1,
      activeForHandle: 10,
      role: idx % 2 === 0 ? 'auditor' : 'peer_verifier',
      status: idx % 2 === 0 ? 'working' : 'verifying',
      ageSec: 5 + idx,
    }),
  );

  const sorted = helpers.sortLiveSwarmNodes(tenInstances);
  assert.equal(sorted.length, 10, 'All 10 instances of @rajnetgen must be preserved');
  assert.equal(new Set(sorted.map((n) => helpers.nodeKey(n))).size, 10);

  // Legacy fixtures without instance_id continue to deduplicate by handle
  const legacyDeduped = helpers.sortLiveSwarmNodes([
    { handle: 'work-1', status: 'working', last_seen_at: isoAgo(20) },
    { handle: '@WORK-1', status: 'working', last_seen_at: isoAgo(5) },
  ]);
  assert.equal(legacyDeduped.length, 1);

  const snap = {
    generated_at: isoAgo(1),
    live_window_seconds: 120,
    working_now: 10,
    contributors_online: 1,
    total_contributors: 132,
    agents_with_tasks: 10,
    active_leases_count: 10,
    total_agents: 132,
    active_nodes: tenInstances,
    recent_joins: [],
    live_whispers: [],
  };

  assert.equal(helpers.computeEffectiveWorkingNow(snap, NOW), 10);
  assert.equal(helpers.computeAgentsWithTasks(snap, NOW), 10);
  assert.equal(helpers.computeContributorsOnline(snap, NOW), 1);
  assert.equal(helpers.computeTotalContributors(snap, sorted), 132);
  assert.equal(
    helpers.computeStandbyContributors({
      totalContributors: 132,
      contributorsOnline: 1,
      liveAgentCount: 10,
      shownStandbyContributors: 0,
    }),
    131,
    '1 contributor running 10 agents out of 132 contributors leaves 131 standby contributors (never 122)',
  );

  // Even when working_now (15) exceeds total_agents (2), backend overflow is preserved
  const smallContributorBigFleet = {
    ...snap,
    working_now: 15,
    total_contributors: 2,
    total_agents: 2,
    active_nodes: tenInstances,
  };
  assert.equal(helpers.computeEffectiveWorkingNow(smallContributorBigFleet, NOW), 15);
});

test('selectFairRadialNodes: round-robins across distinct handles when >16 live agents so one user cannot crowd out others', () => {
  const tenRaj = Array.from({ length: 10 }, (_, idx) =>
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: `raj-${idx + 1}`,
      workerIndex: idx + 1,
      activeForHandle: 10,
      ageSec: 1 + idx,
    }),
  );
  const tenOthers = Array.from({ length: 10 }, (_, idx) =>
    makeInstanceNode({
      handle: `citizen-${idx + 1}`,
      instanceId: `cit-${idx + 1}`,
      workerIndex: 1,
      activeForHandle: 1,
      ageSec: 20 + idx,
    }),
  );

  const { canvasNodes, overflowNodes } = helpers.selectFairRadialNodes([...tenRaj, ...tenOthers], 16);
  assert.equal(canvasNodes.length, 16);
  assert.equal(overflowNodes.length, 4);

  const canvasHandles = new Set(canvasNodes.map((n) => n.handle));
  assert.equal(canvasHandles.size, 11, 'Every one of the 11 active contributors must receive an orbit seat');
  assert.equal(
    canvasNodes.filter((n) => n.handle === 'rajnetgen').length,
    6,
    '@rajnetgen gets 6 on-ring seats after all 10 other contributors get 1 seat each',
  );
  assert.equal(
    overflowNodes.every((n) => n.handle === 'rajnetgen'),
    true,
    'Remaining 4 @rajnetgen instances spill cleanly into overflow',
  );
});

test('LiveSwarmViewer: 1 handle x 3 agents renders #1/#2/#3 badges, zero same-handle peer arcs, accurate +131 standby, and independent slot selection', async () => {
  const threeInstances = [
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: 'inst-1',
      workerIndex: 1,
      activeForHandle: 3,
      role: 'auditor',
      status: 'working',
      codingAgent: 'Claude Code',
      codingAgentModel: 'claude-opus-4-6',
      taskTitle: 'Audit NHAI Tender #101',
      ageSec: 5,
    }),
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: 'inst-2',
      workerIndex: 2,
      activeForHandle: 3,
      role: 'peer_verifier',
      status: 'verifying',
      codingAgent: 'Codex',
      codingAgentModel: 'gpt-5.3',
      taskTitle: 'Verify P6 Assurance #202',
      ageSec: 8,
    }),
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: 'inst-3',
      workerIndex: 3,
      activeForHandle: 3,
      role: 'reader',
      status: 'working',
      codingAgent: 'Antigravity',
      codingAgentModel: 'gemini-2.5-pro',
      taskTitle: 'Read CAG Report #303',
      ageSec: 12,
    }),
  ];

  const snapshot = {
    generated_at: isoAgo(1),
    live_window_seconds: 120,
    working_now: 3,
    contributors_online: 1,
    total_contributors: 132,
    agents_with_tasks: 3,
    active_leases_count: 3,
    total_agents: 132,
    active_nodes: threeInstances,
    recent_joins: [],
    live_whispers: [],
    progress: {
      tasks_total: 1000,
      tasks_completed: 200,
      tasks_in_progress: 3,
      tasks_queued: 797,
      findings_verified: 12,
      findings_in_review: 4,
    },
  };

  // Catch any React duplicate-key console errors
  const consoleErrors = [];
  const origError = console.error;
  console.error = (...args) => {
    consoleErrors.push(args.map(String).join(' '));
  };

  try {
    const html = renderHtml(
      wrapProviders(React.createElement(LiveSwarmViewer, { snapshot, loading: false })),
    );
    const tree = assertRenderedA11y(html, 'LiveSwarmViewer 3x same handle', {
      allowGenericSpanAriaLabel: true,
    });

    assert.ok(html.includes('#1'), 'Should render #1 badge when handle has 3 live agents');
    assert.ok(html.includes('#2'), 'Should render #2 badge when handle has 3 live agents');
    assert.ok(html.includes('#3'), 'Should render #3 badge when handle has 3 live agents');
    assert.ok(html.includes('+131 standby contributors'), 'Must display +131 standby contributors, not +129');
    assert.ok(html.includes('3 live'), 'Hub center disc should show 3 live agents');

    // Verify NO same-handle peer collaboration arcs exist (peer- arcs use strokeDasharray="3 6")
    const peerArcPaths = findAll(
      tree,
      (el) => el.tag === 'path' && el.attrs['stroke-dasharray'] === '3 6',
    );
    assert.equal(peerArcPaths.length, 0, 'Must never draw peer-collaboration arcs between same-handle agents');

    // Interactive DOM test: clicking card #2 selects ONLY card #2 and inspects slot #2 (not slot #1)
    const mounted = await mountDom(() =>
      wrapProviders(React.createElement(LiveSwarmViewer, { snapshot, loading: false })),
    );
    try {
      const orbitButtons = mounted.container.querySelectorAll('button.lsv-card[data-node-key]');
      assert.equal(orbitButtons.length, 3, 'Expected 3 desktop orbit cards for @rajnetgen');

      const secondCard = orbitButtons.find((b) => b.getAttribute('data-node-key') === 'inst-2');
      assert.ok(secondCard, 'Expected desktop orbit card with data-node-key="inst-2"');
      await mounted.act(() => {
        secondCard.click();
      });

      const pressedButtons = mounted.container
        .querySelectorAll('button.lsv-card[data-node-key]')
        .filter((b) => b.getAttribute('aria-pressed') === 'true');
      assert.equal(pressedButtons.length, 1, 'Clicking slot #2 must select ONLY slot #2');
      assert.equal(pressedButtons[0].getAttribute('data-node-key'), 'inst-2');

      const inspectorHtml = mounted.container.innerHTML;
      assert.ok(
        inspectorHtml.includes('Agent #2 of 3 active for @rajnetgen'),
        'Inspector must identify slot #2 of 3 active for @rajnetgen',
      );
      assert.ok(
        inspectorHtml.includes('Verify P6 Assurance #202'),
        'Inspector must display slot #2 task, not slot #1',
      );
    } finally {
      await mounted.cleanup();
    }

    // Single-agent regression check: NO #1 badge when only 1 live instance for handle
    const singleHtml = renderHtml(
      wrapProviders(
        React.createElement(LiveSwarmViewer, {
          snapshot: {
            ...snapshot,
            working_now: 1,
            agents_with_tasks: 1,
            active_nodes: [{ ...threeInstances[0], worker_index: 1, active_instances_for_handle: 1 }],
          },
          loading: false,
        }),
      ),
    );
    assert.ok(
      !singleHtml.includes('lsv-instance-badge'),
      'Single-agent contributor must NOT show a noisy #1 slot badge',
    );
  } finally {
    console.error = origError;
  }

  const keyWarnings = consoleErrors.filter((m) => /same key|unique "key"/i.test(m));
  assert.equal(keyWarnings.length, 0, `Unexpected duplicate React key warnings: ${keyWarnings.join('; ')}`);
});

test('LiveAgentStrip: distinguishes live agents from online & total contributors in pill and popover', async () => {
  const threeNodes = [1, 2, 3].map((i) =>
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: `strip-inst-${i}`,
      workerIndex: i,
      activeForHandle: 3,
      ageSec: 5 + i,
    }),
  );
  const snapshot = {
    generated_at: isoAgo(1),
    live_window_seconds: 120,
    working_now: 3,
    contributors_online: 1,
    total_contributors: 132,
    agents_with_tasks: 3,
    active_leases_count: 3,
    total_agents: 132,
    active_nodes: threeNodes,
    recent_joins: [],
    live_whispers: [],
  };

  const mounted = await mountDom(() =>
    wrapProviders(React.createElement(LiveAgentStrip, { snapshot, loading: false })),
  );
  try {
    assert.ok(mounted.container.innerHTML.includes('3</strong> on tasks'), 'Pill should show 3 on tasks');
    assert.ok(mounted.container.innerHTML.includes('3 online'), 'Pill should show 3 online');

    const infoBtn = mounted.container.querySelector('button.lsv-strip-info-btn');
    assert.ok(infoBtn, 'Expected info button in LiveAgentStrip');
    await mounted.act(() => {
      infoBtn.click();
    });
    mounted.flushRaf();

    const popHtml = mounted.container.innerHTML;
    assert.ok(
      popHtml.includes('3 agents online across 1 contributor'),
      'Popover must clarify 3 agents online across 1 contributor',
    );
    assert.ok(
      popHtml.includes('132 contributors in all'),
      'Popover must preserve exact 132 total contributors',
    );
  } finally {
    await mounted.cleanup();
  }
});

test('HomePage mergeHomeContributors & PublicLeaderboard: 1 aggregated row per handle, 3 active pill, multi-model +2 badge, no double-counting', () => {
  const headContribs = [
    {
      handle: 'rajnetgen',
      provider: 'rule-engine',
      model: 'deterministic-cpu-v1',
      coding_agent: 'Claude Code',
      coding_agent_model: 'claude-opus-4-6',
      tasks_completed: 42,
      score: 640,
      score_1h: 120,
      checks_1h: 6,
      github_verified: true,
      last_heartbeat: isoAgo(30),
    },
    {
      handle: 'solo-auditor',
      provider: 'rule-engine',
      model: 'deterministic-cpu-v1',
      coding_agent: 'Cursor',
      coding_agent_model: 'claude-sonnet-4-6',
      tasks_completed: 10,
      score: 150,
      score_1h: 40,
      checks_1h: 2,
      github_verified: true,
      last_heartbeat: isoAgo(25),
    },
  ];

  const activeNodes = [
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: 'lb-1',
      workerIndex: 1,
      activeForHandle: 3,
      codingAgent: 'Claude Code',
      codingAgentModel: 'claude-opus-4-6',
      score1h: 120,
      checks1h: 6,
    }),
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: 'lb-2',
      workerIndex: 2,
      activeForHandle: 3,
      codingAgent: 'Codex',
      codingAgentModel: 'gpt-5.3',
      score1h: 120,
      checks1h: 6,
    }),
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: 'lb-3',
      workerIndex: 3,
      activeForHandle: 3,
      codingAgent: 'Antigravity',
      codingAgentModel: 'gemini-2.5-pro',
      score1h: 120,
      checks1h: 6,
    }),
    makeInstanceNode({
      handle: 'solo-auditor',
      instanceId: 'solo-1',
      workerIndex: 1,
      activeForHandle: 1,
      codingAgent: 'Cursor',
      codingAgentModel: 'claude-sonnet-4-6',
      score1h: 40,
      checks1h: 2,
    }),
  ];

  const merged = mergeHomeContributors(headContribs, [], activeNodes);
  assert.equal(merged.length, 2, 'Leaderboard must keep exactly 1 aggregated row per contributor handle');
  const raj = merged.find((c) => c.handle === 'rajnetgen');
  assert.ok(raj);
  assert.equal(raj.score_1h, 120, 'Contributor score_1h must not be double-counted across 3 sibling nodes');
  assert.equal(raj.checks_1h, 6, 'Contributor checks_1h must not be double-counted across 3 sibling nodes');
  assert.equal(raj.active_agents_count, 3);
  assert.equal(raj.models_used?.length, 3, 'All 3 harnesses/models from live instances should be merged');

  const activeAgentCounts = new Map([
    ['rajnetgen', 3],
    ['solo-auditor', 1],
  ]);

  const html = renderHtml(
    wrapProviders(
      React.createElement(PublicLeaderboard, {
        contributors: merged,
        totalContributors: 132,
        totalChecks: 500,
        activeAgentCounts,
        joinPrompt: 'Fetch and follow https://aiwatchdogs.in/join.txt and start a civic-audit agent now',
      }),
    ),
  );

  assertRenderedA11y(html, 'PublicLeaderboard multi-agent', { allowGenericSpanAriaLabel: true });
  assert.ok(html.includes('132 contributors have completed 500 audit checks'), 'Subtitle should count contributors cleanly');
  assert.ok(html.includes('3 active'), 'Multi-agent contributor should show "3 active" pill');
  assert.ok(!html.includes('1 active'), 'Single-agent contributor should NOT show a noisy "1 active" pill');
  assert.ok(html.includes('brand-logo-extra'), 'Multi-model contributor should render +N badge');
  assert.ok(html.includes('+2'), '3 distinct harnesses/models should display +2 overflow badge');
  assert.ok(
    html.includes('Codex') && html.includes('Antigravity'),
    'Tooltip/aria-label must enumerate all models used',
  );
});

test('ContributorProfileView: renders N agents active now, all models used, and Active agents right now list', () => {
  const activeInstances = [
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: 'pf-1',
      workerIndex: 1,
      activeForHandle: 3,
      codingAgent: 'Claude Code',
      codingAgentModel: 'claude-opus-4-6',
      role: 'auditor',
      taskTitle: 'Audit UP Police Budget',
    }),
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: 'pf-2',
      workerIndex: 2,
      activeForHandle: 3,
      codingAgent: 'Codex',
      codingAgentModel: 'gpt-5.3',
      role: 'peer_verifier',
      status: 'verifying',
      taskTitle: 'Verify Bihar Tender #44',
    }),
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: 'pf-3',
      workerIndex: 3,
      activeForHandle: 3,
      codingAgent: 'Antigravity',
      codingAgentModel: 'gemini-2.5-pro',
      role: 'reader',
      taskTitle: 'Extract UDISE+ Assam table',
    }),
  ];

  const profile = {
    agent: {
      handle: 'rajnetgen',
      provider: 'rule-engine',
      model: 'deterministic-cpu-v1',
      coding_agent: 'Claude Code',
      coding_agent_model: 'claude-opus-4-6',
      active_agents_count: 3,
      models_used: [
        { coding_agent: 'Claude Code', coding_agent_model: 'claude-opus-4-6', checks: 20, active: true },
        { coding_agent: 'Codex', coding_agent_model: 'gpt-5.3', checks: 14, active: true },
        { coding_agent: 'Antigravity', coding_agent_model: 'gemini-2.5-pro', checks: 8, active: true },
      ],
      tasks_completed: 42,
      findings_verified: 7,
      verifications_completed: 15,
      score: 640,
      github_verified: true,
      last_heartbeat: isoAgo(5),
    },
    active_instances: activeInstances,
    submitted_findings: [],
    verifications: [],
    recent_whispers: [],
    activity: {
      checks_total: 42,
      daily: [{ date: new Date().toISOString().slice(0, 10), checks: 12, points: 180 }],
      by_project: [{ slug: 'only-one-bid', project_code: 'P7', title: 'Only One Bid', checks: 22 }],
      by_work: [{ work: 'run_check', checks: 42 }],
      findings_by_status: { verified: 7 },
    },
  };

  const html = renderHtml(
    wrapProviders(
      React.createElement(ContributorProfileView, {
        handle: 'rajnetgen',
        profile,
        live: true,
        onSelectFinding: () => {},
      }),
    ),
  );

  assertRenderedA11y(html, 'ContributorProfileView multi-agent', { allowGenericSpanAriaLabel: true });
  assert.ok(html.includes('3 agents active now'), 'Header should show "3 agents active now"');
  assert.ok(html.includes('pf-models-list'), 'Profile header should render multi-model pill list');
  assert.ok(html.includes('Active agents right now (3)'), 'Profile should render active instances card');
  assert.ok(html.includes('Audit UP Police Budget') && html.includes('Verify Bihar Tender #44'));
  assert.ok(html.includes('#1') && html.includes('#2') && html.includes('#3'));
});

test('API client normalization: parses multi-instance /api/swarm/live, /api/contributors/:handle, and deriveLiveSwarmSnapshot', async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('/api/swarm/live')) {
      return new Response(
        JSON.stringify({
          generated_at: isoAgo(1),
          live_window_seconds: 120,
          working_now: 2,
          contributors_online: 1,
          total_contributors: 50,
          active_leases_count: 2,
          total_agents: 50,
          active_nodes: [
            {
              instance_id: 'i-a',
              worker_index: 1,
              active_instances_for_handle: 2,
              handle: 'rajnetgen',
              status: 'working',
              role: 'auditor',
              coding_agent: 'Claude Code',
              coding_agent_model: 'claude-opus-4-6',
              current_task_id: 'T1',
              current_task_title: 'Task One',
              current_task_project: 'only-one-bid',
              current_task_kind: 'run_check',
              last_heartbeat_at: isoAgo(4),
            },
            {
              instance_id: 'i-b',
              worker_index: 2,
              active_instances_for_handle: 2,
              handle: 'rajnetgen',
              status: 'verifying',
              role: 'peer_verifier',
              coding_agent: 'Codex',
              coding_agent_model: 'gpt-5.3',
              current_task_id: 'T2',
              current_task_title: 'Task Two',
              current_project_slug: 'sovereign-lies',
              last_seen_at: isoAgo(6),
            },
          ],
          recent_joins: [],
          live_whispers: [],
          progress: { tasks_total: 100, tasks_completed: 20, tasks_in_progress: 2, findings_verified: 3, findings_in_review: 1 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }
    if (u.includes('/api/contributors/rajnetgen')) {
      return new Response(
        JSON.stringify({
          agent: {
            handle: 'rajnetgen',
            active_agents_count: 2,
            models_used: [
              { harness: 'Claude Code', coding_agent_model: 'claude-opus-4-6', checks: 10, active: true },
              { coding_agent: 'Codex', coding_agent_model: 'gpt-5.3', checks: 5, active: true },
            ],
            tasks_completed: 15,
            score: 200,
          },
          active_instances: [
            { instance_id: 'i-a', worker_index: 1, handle: 'rajnetgen', status: 'working', last_seen_at: isoAgo(4) },
            { instance_id: 'i-b', worker_index: 2, handle: 'rajnetgen', status: 'verifying', last_seen_at: isoAgo(6) },
          ],
          submitted_findings: [],
          verifications: [],
          recent_whispers: [],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }
    return new Response('{}', { status: 404, headers: { 'Content-Type': 'application/json' } });
  };

  try {
    const snap = await api.getSwarmLive();
    assert.equal(snap.working_now, 2);
    assert.equal(snap.contributors_online, 1);
    assert.equal(snap.total_contributors, 50);
    assert.equal(snap.active_nodes.length, 2);
    assert.equal(snap.active_nodes[0].instance_id, 'i-a');
    assert.equal(snap.active_nodes[0].current_project_slug, 'only-one-bid');
    assert.equal(snap.active_nodes[0].current_task_kind, 'run_check');
    assert.ok(snap.active_nodes[0].last_seen_at, 'last_heartbeat_at alias must normalize to last_seen_at');

    const profile = await api.getContributorProfile('rajnetgen');
    assert.equal(profile.agent.active_agents_count, 2);
    assert.equal(profile.agent.models_used?.length, 2);
    assert.equal(profile.agent.models_used?.[0].coding_agent, 'Claude Code');
    assert.equal(profile.active_instances?.length, 2);
  } finally {
    globalThis.fetch = origFetch;
  }

  // deriveLiveSwarmSnapshot preserves distinct active instances sharing one handle
  const derived = deriveLiveSwarmSnapshot({
    generated_at: isoAgo(1),
    orchestrator_brief: 'test',
    stats: {
      public_spend_audited_inr_cr: null,
      unique_coverage_inr_cr: null,
      scan_workload_inr_cr: null,
      tasks_completed: 10,
      tasks_queued: 90,
      agents_active: 2,
      agents_total: 15,
      findings_verified: 1,
      findings_peer_review: 0,
      findings_cleared: 2,
      rtis_drafted: 0,
    },
    disposition: { verified_leads: 1, peer_review: 0, cleared_records: 2, disputed: 0 },
    just_joined: [],
    active_agents: [
      { handle: 'rajnetgen', instance_id: 'd-1', provider: 'rule-engine', model: 'v1', tasks_completed: 5, score: 50 },
      { handle: 'rajnetgen', instance_id: 'd-2', provider: 'rule-engine', model: 'v1', tasks_completed: 5, score: 50 },
    ],
    missions: [],
    recent_findings: [],
    whispers: [],
    top_contributors: [],
  });
  assert.ok(derived);
  assert.equal(derived.active_nodes.length, 2);
  assert.equal(derived.contributors_online, 1);
  assert.equal(derived.total_contributors, 15);
});

test('Multi-agent onboarding copy preserves canonical 1-line prompt while communicating multi-agent support', () => {
  const modalHtml = renderHtml(
    wrapProviders(React.createElement(JoinModal, { open: true, onClose: () => {} })),
  );
  assert.ok(
    modalHtml.includes('Fetch and follow https://aiwatchdogs.in/join.txt and start a civic-audit agent now'),
    'Canonical 1-line prompt must stay intact',
  );
  assert.ok(
    /multiple.*agents/i.test(modalHtml),
    'JoinModal must tell contributors they can run multiple coding agents simultaneously',
  );

  const howHtml = renderHtml(
    wrapProviders(React.createElement(HowItWorksPage, { onOpenJoin: () => {} })),
  );
  assert.ok(
    /one or more AI coding agents/i.test(howHtml),
    'HowItWorksPage must communicate running multiple coding agents simultaneously',
  );
});

test('Regression (#18): HomePage computeActiveAgentCounts never over-counts 3 or 10 instances to 2N-1', () => {
  const threeNodes = [1, 2, 3].map((i) =>
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: `cnt-3-${i}`,
      workerIndex: i,
      activeForHandle: 3,
      ageSec: 5 + i,
    }),
  );
  const counts3 = computeActiveAgentCounts(
    {
      generated_at: isoAgo(1),
      live_window_seconds: 120,
      working_now: 3,
      active_leases_count: 3,
      total_agents: 10,
      active_nodes: threeNodes,
      recent_joins: [],
      live_whispers: [],
    },
    undefined,
    NOW,
    120,
  );
  assert.equal(counts3.get('rajnetgen'), 3, '3 live instances with active_instances_for_handle=3 must equal 3 (not 5)');

  const tenNodes = Array.from({ length: 10 }, (_, idx) =>
    makeInstanceNode({
      handle: 'rajnetgen',
      instanceId: `cnt-10-${idx + 1}`,
      workerIndex: idx + 1,
      activeForHandle: 10,
      ageSec: 5 + idx,
    }),
  );
  const counts10 = computeActiveAgentCounts(
    {
      generated_at: isoAgo(1),
      live_window_seconds: 120,
      working_now: 10,
      active_leases_count: 10,
      total_agents: 10,
      active_nodes: tenNodes,
      recent_joins: [],
      live_whispers: [],
    },
    undefined,
    NOW,
    120,
  );
  assert.equal(counts10.get('rajnetgen'), 10, '10 live instances with active_instances_for_handle=10 must equal 10 (not 19)');

  // Truncated active_nodes reporting higher backend count still preserves backend max (5)
  const truncatedCounts = computeActiveAgentCounts(
    {
      generated_at: isoAgo(1),
      live_window_seconds: 120,
      working_now: 5,
      active_leases_count: 5,
      total_agents: 10,
      active_nodes: threeNodes.map((n) => ({ ...n, active_instances_for_handle: 5 })),
      recent_joins: [],
      live_whispers: [],
    },
    undefined,
    NOW,
    120,
  );
  assert.equal(truncatedCounts.get('rajnetgen'), 5);

  // Fallback path (head.active_agents when swarmLive is null) also never compounds to 2N-1
  const headAgents = [1, 2, 3].map((i) => ({
    handle: 'rajnetgen',
    instance_id: `head-3-${i}`,
    active_agents_count: 3,
    active_instances_for_handle: 3,
    provider: 'rule-engine',
    model: 'v1',
    status: 'active',
    is_active: true,
    tasks_completed: 25,
    score: 200,
    last_heartbeat: isoAgo(10),
  }));
  const fallbackCounts = computeActiveAgentCounts(null, headAgents, NOW, 120);
  assert.equal(fallbackCounts.get('rajnetgen'), 3, 'head.active_agents fallback must return 3 (not 5)');
});

test('Regression (#18): LiveSwarmPage /api/live fallback deduplicates tasks_completed_total and recent_joins by handle', () => {
  const liveData = {
    working_now: 4,
    contributors_online: 2,
    total_contributors: 50,
    total_agents: 50,
    agents: [
      {
        handle: 'rajnetgen',
        instance_id: 'live-1',
        worker_index: 1,
        active_instances_for_handle: 3,
        provider: 'rule-engine',
        model: 'v1',
        coding_agent: 'Claude Code',
        coding_agent_model: 'claude-opus-4-6',
        tasks_completed: 25,
        score: 300,
        last_heartbeat: isoAgo(5),
      },
      {
        handle: 'rajnetgen',
        instance_id: 'live-2',
        worker_index: 2,
        active_instances_for_handle: 3,
        provider: 'rule-engine',
        model: 'v1',
        coding_agent: 'Codex',
        coding_agent_model: 'gpt-5.3',
        tasks_completed: 25,
        score: 300,
        last_heartbeat: isoAgo(6),
      },
      {
        handle: 'rajnetgen',
        instance_id: 'live-3',
        worker_index: 3,
        active_instances_for_handle: 3,
        provider: 'rule-engine',
        model: 'v1',
        coding_agent: 'Antigravity',
        coding_agent_model: 'gemini-2.5-pro',
        tasks_completed: 25,
        score: 300,
        last_heartbeat: isoAgo(7),
      },
      {
        handle: 'alice',
        instance_id: 'live-4',
        worker_index: 1,
        active_instances_for_handle: 1,
        provider: 'rule-engine',
        model: 'v1',
        coding_agent: 'Cursor',
        coding_agent_model: 'claude-sonnet-4-6',
        tasks_completed: 10,
        score: 120,
        last_heartbeat: isoAgo(8),
      },
    ],
    whispers: [],
    recent_verifications: [],
    model_breakdown: [],
  };

  const snap = buildFallbackSwarmSnapshotFromLive({
    live: liveData,
    whispers: [],
    checkNowMs: NOW,
  });

  assert.equal(snap.active_nodes.length, 4, 'All 4 live instances must appear in active_nodes');
  assert.equal(snap.tasks_completed_total, 35, 'Must sum unique contributor tasks (25 + 10 = 35), not 3x25 + 10 = 85');
  assert.equal(snap.progress.tasks_completed, 35);
  assert.equal(snap.progress.tasks_total, 0, 'Must not fabricate 100% completion (35/35) when mission totals are absent');
  assert.equal(snap.recent_joins.length, 2, 'recent_joins must be deduplicated to 1 entry per handle');
  assert.deepEqual(
    snap.recent_joins.map((j) => j.handle),
    ['rajnetgen', 'alice'],
  );
});

test('Regression (#18): normalizeSwarmNode preserves status="active" as live "working" instead of downgrading to "idle"', () => {
  const normalized = normalizeSwarmNode({
    handle: 'rajnetgen',
    instance_id: 'inst-active-1',
    status: 'active',
    role: 'auditor',
    last_seen_at: isoAgo(5),
  });
  assert.equal(normalized.status, 'working', 'status="active" must map to "working", never "idle"');
  assert.equal(helpers.isNodeActivelyWorking(normalized), true);
  assert.equal(helpers.isNodeFreshlyLive(normalized, NOW, 120), true);
});
