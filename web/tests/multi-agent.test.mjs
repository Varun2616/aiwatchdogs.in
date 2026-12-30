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
  'src/components/ContributorProfileView.tsx',
  'src/pages/HomePage.tsx',
  'src/pages/HowItWorksPage.tsx',
  'src/pages/ContributorsPage.tsx',
]);

const { RouterProvider } = mods['src/router.tsx'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const helpers = mods['src/lib/liveSwarmHelpers.ts'];
const { api, deriveLiveSwarmSnapshot, normalizeSwarmNode } = mods['src/api/client.ts'];
const { ContributorProfileView } = mods['src/components/ContributorProfileView.tsx'];
const { HowItWorksPage } = mods['src/pages/HowItWorksPage.tsx'];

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

  assertRenderedA11y(html, 'ContributorProfileView multi-agent');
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
