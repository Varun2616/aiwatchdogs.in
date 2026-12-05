/**
 * Regression test suite for all 14 verified findings from the full web + infra audit (#23).
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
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

const repoRoot = path.resolve(webDir, '..');

const mods = await loadWebModules([
  'src/router.tsx',
  'src/components/Toast.tsx',
  'src/components/AgentView.tsx',
  'src/lib/liveSwarmHelpers.ts',
  'src/api/client.ts',
  'src/utils.ts',
  'src/App.tsx',
  'src/pages/HomePage.tsx',
  'src/pages/ContributorsPage.tsx',
  'src/pages/LiveSwarmPage.tsx',
  'src/pages/MissionsPage.tsx',
  'src/components/PublicLeaderboard.tsx',
  'src/components/ContributorProfileView.tsx',
  'src/components/LiveAgentStrip.tsx',
  'src/components/visuals/OnlyOneBidVisualiser.tsx',
  'src/components/visuals/WebsiteAuditVisualizer.tsx',
]);

const { RouterProvider } = mods['src/router.tsx'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { AgentViewProvider } = mods['src/components/AgentView.tsx'];
const helpers = mods['src/lib/liveSwarmHelpers.ts'];
const { api, deriveLiveSwarmSnapshot, mergeSseWhispersIntoSnapshot } = mods['src/api/client.ts'];
const utils = mods['src/utils.ts'];
const { backfillRecentJoinsFromHead } = mods['src/App.tsx'];
const { computeActiveAgentCounts, mergeHomeContributors } = mods['src/pages/HomePage.tsx'];
const { ContributorsPage } = mods['src/pages/ContributorsPage.tsx'];
const { LiveSwarmPage, buildFallbackSwarmSnapshotFromLive } = mods['src/pages/LiveSwarmPage.tsx'];
const { hasMethodologyVisualSummary } = mods['src/pages/MissionsPage.tsx'];
const { PublicLeaderboard } = mods['src/components/PublicLeaderboard.tsx'];
const { ContributorProfileView } = mods['src/components/ContributorProfileView.tsx'];
const { LiveAgentStrip } = mods['src/components/LiveAgentStrip.tsx'];
const { OnlyOneBidVisualiser } = mods['src/components/visuals/OnlyOneBidVisualiser.tsx'];
const { WebsiteAuditVisualizer } = mods['src/components/visuals/WebsiteAuditVisualizer.tsx'];

const wrapProviders = (child) =>
  React.createElement(
    RouterProvider,
    null,
    React.createElement(ToastProvider, null, React.createElement(AgentViewProvider, null, child)),
  );

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
  }
}

const NOW = Date.now();
const isoAgo = (sec, base = NOW) => new Date(base - sec * 1000).toISOString();

/* ============================================================================
   Finding #1: Disconnected & idle-expired agents never falsely displayed live
   ============================================================================ */
test('Finding #1: isAgentRecordFreshlyLive rejects disconnected (is_active:false), idle, revoked, and >45s recent rows', () => {
  assert.equal(helpers.DEFAULT_IDLE_WINDOW_SECONDS, 45);

  // Cleanly disconnected agent (Hub emits status:'active', is_active:false, recent last_heartbeat)
  assert.equal(
    helpers.isAgentRecordFreshlyLive(
      { status: 'active', is_active: false, last_heartbeat: isoAgo(5) },
      NOW,
    ),
    false,
  );
  // Explicit idle or revoked status
  assert.equal(
    helpers.isAgentRecordFreshlyLive(
      { status: 'idle', is_active: true, last_heartbeat: isoAgo(5) },
      NOW,
    ),
    false,
  );
  assert.equal(
    helpers.isAgentRecordFreshlyLive(
      { status: 'revoked', is_active: true, last_heartbeat: isoAgo(5) },
      NOW,
    ),
    false,
  );
  // Between-lease 'recent' row respects 45s + 15s skew grace = 60s
  assert.equal(
    helpers.isAgentRecordFreshlyLive(
      { status: 'recent', is_active: true, last_heartbeat: isoAgo(30) },
      NOW,
    ),
    true,
  );
  assert.equal(
    helpers.isAgentRecordFreshlyLive(
      { status: 'recent', is_active: true, last_heartbeat: isoAgo(65) },
      NOW,
    ),
    false,
  );
  // Active leased agent stays live within 120s + 15s grace
  assert.equal(
    helpers.isAgentRecordFreshlyLive(
      { status: 'working', is_active: true, last_heartbeat: isoAgo(110) },
      NOW,
    ),
    true,
  );
  assert.equal(
    helpers.isAgentRecordFreshlyLive(
      { status: 'working', is_active: true, last_heartbeat: isoAgo(140) },
      NOW,
    ),
    false,
  );
});

test('Finding #1: api.getLive & buildFallbackSwarmSnapshotFromLive never resurrect disconnected agents when active_instances is []', async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        working_now: 0,
        contributors_online: 0,
        total_contributors: 12,
        live_window_seconds: 120,
        idle_window_seconds: 45,
        active_instances: [],
        agents: [
          {
            handle: 'clean-disconnect',
            status: 'active',
            is_active: false,
            active_agents_count: 0,
            last_heartbeat_at: isoAgo(5),
            tasks_completed: 9,
            score: 100,
          },
        ],
        whispers: [],
        recent_verifications: [],
        model_breakdown: [],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );

  try {
    const live = await api.getLive();
    assert.ok(Array.isArray(live.active_instances), 'active_instances: [] must be preserved as array');
    assert.equal(live.active_instances.length, 0);
    assert.equal(live.live_window_seconds, 120);
    assert.equal(live.idle_window_seconds, 45);

    const snap = buildFallbackSwarmSnapshotFromLive({
      live,
      whispers: [],
      checkNowMs: NOW,
    });
    assert.equal(snap.active_nodes.length, 0, 'Empty active_instances must not fall back to agents.map');
    assert.equal(snap.working_now, 0);
    assert.equal(snap.contributors_online, 0);
    assert.equal(snap.idle_window_seconds, 45);
  } finally {
    globalThis.fetch = origFetch;
  }

  // Legacy fallback without active_instances still honors is_active:false and 45s idle window
  const legacySnap = buildFallbackSwarmSnapshotFromLive({
    live: {
      live_window_seconds: 120,
      idle_window_seconds: 45,
      agents: [
        {
          handle: 'disconnected-user',
          provider: 'rule-engine',
          model: 'v1',
          status: 'active',
          is_active: false,
          last_heartbeat: isoAgo(5),
          tasks_completed: 4,
          score: 40,
        },
        {
          handle: 'idle-expired-recent',
          provider: 'rule-engine',
          model: 'v1',
          status: 'recent',
          is_active: true,
          last_heartbeat: isoAgo(70),
          tasks_completed: 3,
          score: 30,
        },
        {
          handle: 'fresh-recent',
          provider: 'rule-engine',
          model: 'v1',
          status: 'recent',
          is_active: true,
          last_heartbeat: isoAgo(20),
          tasks_completed: 2,
          score: 20,
        },
      ],
      whispers: [],
      recent_verifications: [],
      model_breakdown: [],
    },
    whispers: [],
    checkNowMs: NOW,
  });
  const byHandle = Object.fromEntries(legacySnap.active_nodes.map((n) => [n.handle, n]));
  assert.equal(byHandle['disconnected-user'].status, 'idle');
  assert.equal(byHandle['idle-expired-recent'].status, 'idle');
  assert.equal(byHandle['fresh-recent'].status, 'recent');
  assert.equal(legacySnap.working_now, 1, 'Only fresh-recent should be counted live');
  assert.equal(legacySnap.contributors_online, 1);
  assert.equal(legacySnap.active_leases_count, 0, 'Between-lease recent node holds 0 active leases');
});

test('Finding #1 & #2 (live DOM): ContributorsPage and LiveSwarmPage do not light active rings for disconnected or expired agents', async () => {
  const origGetContributors = api.getContributors;
  const origGetProfile = api.getContributorProfile;
  const origGetLive = api.getLive;

  api.getContributors = async () => [
    {
      handle: 'disconnected-agent',
      provider: 'anthropic',
      model: 'claude-sonnet-4-6',
      status: 'active',
      is_active: false,
      active_agents_count: 0,
      last_heartbeat: isoAgo(8),
      tasks_completed: 12,
      score: 200,
    },
    {
      handle: 'stale-count-agent',
      provider: 'openai',
      model: 'gpt-5',
      status: 'active',
      is_active: true,
      active_agents_count: 3,
      last_heartbeat: isoAgo(300),
      tasks_completed: 10,
      score: 180,
    },
  ];
  api.getContributorProfile = async () => ({
    agent: {
      handle: 'disconnected-agent',
      provider: 'anthropic',
      model: 'claude-sonnet-4-6',
      status: 'active',
      is_active: false,
      active_agents_count: 0,
      last_heartbeat: isoAgo(8),
      tasks_completed: 12,
      score: 200,
    },
    active_instances: [],
    submitted_findings: [],
    verifications: [],
    recent_whispers: [],
  });
  api.getLive = async () => ({
    working_now: 0,
    contributors_online: 0,
    total_contributors: 2,
    live_window_seconds: 120,
    idle_window_seconds: 45,
    active_instances: [],
    agents: [
      {
        handle: 'disconnected-agent',
        provider: 'anthropic',
        model: 'claude-sonnet-4-6',
        status: 'active',
        is_active: false,
        last_heartbeat: isoAgo(8),
        tasks_completed: 12,
        score: 200,
      },
      {
        handle: 'expired-recent',
        provider: 'openai',
        model: 'gpt-5',
        status: 'recent',
        is_active: true,
        last_heartbeat: isoAgo(70),
        tasks_completed: 4,
        score: 50,
      },
    ],
    whispers: [],
    recent_verifications: [],
    model_breakdown: [],
  });

  let mounted;
  try {
    // 1. /contributors list
    mounted = await mountDom(() =>
      wrapProviders(
        React.createElement(ContributorsPage, {
          onSelectFinding: () => {},
          refreshTick: 0,
        }),
      ),
    );
    await mounted.act(async () => {
      await flushMicrotasks(10);
    });
    const listHtml = mounted.container.innerHTML;
    assert.ok(listHtml.includes('@disconnected-agent'));
    assert.ok(listHtml.includes('@stale-count-agent'));
    assert.equal(
      mounted.container.querySelectorAll('.gh-avatar-ring, .gh-avatar--active, .lb-active-pill').length,
      0,
      'Neither disconnected nor expired stale-count rows may render active rings or N active pills',
    );
    await mounted.cleanup();
    mounted = null;

    // 2. /a/:handle profile for cleanly disconnected contributor
    mounted = await mountDom(() =>
      wrapProviders(
        React.createElement(ContributorsPage, {
          handle: 'disconnected-agent',
          onSelectFinding: () => {},
          refreshTick: 0,
        }),
      ),
    );
    await mounted.act(async () => {
      await flushMicrotasks(10);
    });
    const profText = mounted.container.textContent || '';
    assert.ok(!profText.includes('Active now'), 'Disconnected profile must not say Active now');
    assert.ok(profText.includes('Standby'), 'Disconnected profile should show Standby');
    await mounted.cleanup();
    mounted = null;

    // 3. /live fleet rows
    mounted = await mountDom(() =>
      wrapProviders(
        React.createElement(LiveSwarmPage, {
          liveWhispers: [],
          sseStatus: 'live',
          onSelectFinding: () => {},
          refreshTick: 0,
        }),
      ),
    );
    await mounted.act(async () => {
      await flushMicrotasks(10);
    });
    assert.equal(
      mounted.container.querySelectorAll('.gh-avatar--active, .gh-avatar-ring').length,
      0,
      'Disconnected and idle-expired fleet rows on /live must not render glowing green rings',
    );
  } finally {
    api.getContributors = origGetContributors;
    api.getContributorProfile = origGetProfile;
    api.getLive = origGetLive;
    if (mounted) await mounted.cleanup();
  }
});

/* ============================================================================
   Finding #2: PublicLeaderboard, HomePage mergeHomeContributors, ContributorProfileView
   ============================================================================ */
test('Finding #2: PublicLeaderboard treats activeAgentCounts as authoritative and gates omitted-map active_agents_count on freshness', () => {
  const staleServerContrib = {
    handle: 'alice',
    provider: 'anthropic',
    model: 'claude-sonnet-4-6',
    status: 'active',
    is_active: true,
    active_agents_count: 3,
    last_heartbeat: isoAgo(15),
    tasks_completed: 20,
    score: 400,
    score_1h: 50,
    checks_1h: 3,
  };

  // Case A: activeAgentCounts passed as empty Map (aged out to 0) -> MUST override stale agent.active_agents_count: 3
  const htmlWithMap = renderHtml(
    wrapProviders(
      React.createElement(PublicLeaderboard, {
        contributors: [staleServerContrib],
        activeAgentCounts: new Map(),
        activeHandles: new Set(),
        joinPrompt: 'join',
      }),
    ),
  );
  assert.ok(!htmlWithMap.includes('3 active'), 'Authoritative empty activeAgentCounts must suppress stale 3 active pill');
  assert.ok(!htmlWithMap.includes('gh-avatar--active'), 'Authoritative empty activeAgentCounts must suppress green ring');

  // Case B: activeAgentCounts omitted (e.g. ProjectLeaderboard) with expired last_heartbeat -> MUST NOT show 3 active
  const expiredContrib = { ...staleServerContrib, last_heartbeat: isoAgo(300) };
  const htmlOmittedExpired = renderHtml(
    wrapProviders(
      React.createElement(PublicLeaderboard, {
        contributors: [expiredContrib],
        nowMs: NOW,
        joinPrompt: 'join',
      }),
    ),
  );
  assert.ok(!htmlOmittedExpired.includes('3 active'), 'Expired last_heartbeat must suppress stale active_agents_count');

  // Case C: activeAgentCounts omitted with fresh heartbeat & is_active !== false -> shows 3 active
  const htmlOmittedFresh = renderHtml(
    wrapProviders(
      React.createElement(PublicLeaderboard, {
        contributors: [staleServerContrib],
        nowMs: NOW,
        joinPrompt: 'join',
      }),
    ),
  );
  assert.ok(htmlOmittedFresh.includes('3 active'), 'Fresh active contributor without activeAgentCounts should still display 3 active');

  // Case D: mergeHomeContributors does not stamp stale active_agents_count from expired/idle nodes
  const merged = mergeHomeContributors(
    [{ ...staleServerContrib, last_heartbeat: isoAgo(300), active_agents_count: 3 }],
    [{ ...staleServerContrib, last_heartbeat: isoAgo(300), active_agents_count: 2 }],
    [
      {
        handle: 'alice',
        instance_id: 'old-1',
        status: 'working',
        active_instances_for_handle: 3,
        active_agents_count: 3,
        last_seen_at: isoAgo(300),
      },
    ],
    NOW,
    120,
    45,
  );
  assert.equal(merged[0].active_agents_count, 0);
  assert.equal(merged[0].is_active, false);
});

test('Finding #2: ContributorProfileView filters active_instances by freshness and gates active_agents_count on live state', () => {
  const baseAgent = {
    handle: 'bob',
    provider: 'anthropic',
    model: 'claude-sonnet-4-6',
    status: 'active',
    is_active: true,
    active_agents_count: 2,
    tasks_completed: 15,
    score: 250,
    last_heartbeat: isoAgo(200),
  };

  // 1. Expired active_instances (working 200s ago + recent 70s ago) + live=false + stale active_agents_count=2
  const expiredHtml = renderHtml(
    wrapProviders(
      React.createElement(ContributorProfileView, {
        handle: 'bob',
        profile: {
          agent: baseAgent,
          active_instances: [
            { handle: 'bob', instance_id: 'i-1', status: 'working', last_seen_at: isoAgo(200) },
            { handle: 'bob', instance_id: 'i-2', status: 'recent', last_seen_at: isoAgo(70) },
          ],
          submitted_findings: [],
          verifications: [],
          recent_whispers: [],
        },
        live: false,
        nowMs: NOW,
        onSelectFinding: () => {},
      }),
    ),
  );
  assert.ok(!expiredHtml.includes('Active now'), 'Expired profile must not render Active now');
  assert.ok(!expiredHtml.includes('agents active now'), 'Expired profile must not render N agents active now');
  assert.ok(!expiredHtml.includes('Active agents right now'), 'Expired instances section must be hidden');
  assert.ok(expiredHtml.includes('Standby'));

  // 2. Mixed: 1 fresh working (10s ago) + 1 expired recent (70s ago) -> shows 1 active, NOT stale 2
  const mixedHtml = renderHtml(
    wrapProviders(
      React.createElement(ContributorProfileView, {
        handle: 'bob',
        profile: {
          agent: { ...baseAgent, last_heartbeat: isoAgo(10), active_agents_count: 2 },
          active_instances: [
            { handle: 'bob', instance_id: 'i-1', status: 'working', last_seen_at: isoAgo(10) },
            { handle: 'bob', instance_id: 'i-2', status: 'recent', last_seen_at: isoAgo(70) },
          ],
          submitted_findings: [],
          verifications: [],
          recent_whispers: [],
        },
        live: true,
        nowMs: NOW,
        onSelectFinding: () => {},
      }),
    ),
  );
  assert.ok(mixedHtml.includes('Active now'), 'Single fresh instance should show Active now');
  assert.ok(!mixedHtml.includes('2 agents active now'), 'Must not resurrect expired instance via stale active_agents_count');
  assert.ok(mixedHtml.includes('Active agents right now (1)'));
});

/* ============================================================================
   Finding #3: Stale leased node must NOT suppress fresh 'recent' node
   ============================================================================ */
test('Finding #3: computeEffectiveWorkingNow & computeActiveAgentCounts normalize stale leased nodes before collapsing duplicate idle nodes', () => {
  const snapshot = {
    generated_at: isoAgo(2),
    live_window_seconds: 120,
    idle_window_seconds: 45,
    working_now: 2,
    total_agents: 10,
    active_nodes: [
      {
        handle: 'alice',
        instance_id: 'stalled-lease',
        status: 'working',
        role: 'auditor',
        coding_agent: 'Claude Code',
        coding_agent_model: 'claude-opus-4-6',
        current_task_id: 'T-99',
        last_seen_at: isoAgo(145), // expired past 120s + 15s grace
      },
      {
        handle: 'alice',
        instance_id: 'fresh-restarted',
        status: 'recent',
        role: null,
        coding_agent: 'Claude Code',
        coding_agent_model: 'claude-opus-4-6',
        current_task_id: null,
        last_seen_at: isoAgo(5), // freshly heartbeating!
      },
    ],
    recent_joins: [],
    live_whispers: [],
  };

  assert.equal(
    helpers.computeEffectiveWorkingNow(snapshot, NOW),
    1,
    'Fresh recent node must survive when stale leased node on same (handle, harness, model) ages out',
  );

  const counts = computeActiveAgentCounts(snapshot, undefined, NOW, 120);
  assert.equal(
    counts.get('alice'),
    1,
    'computeActiveAgentCounts must report 1 live instance for alice instead of dropping her',
  );
});

/* ============================================================================
   Finding #5: resolveCitationHref & OnlyOneBidVisualiser fallback URL validation
   ============================================================================ */
test('Finding #5: resolveCitationHref and OnlyOneBidVisualiser validate each candidate URL individually without short-circuiting', () => {
  assert.equal(
    utils.resolveCitationHref({
      source_ref: 'local/extracted/tender_42.pdf#page=3',
      source_url: 'https://eprocure.gov.in/eprocure/app?tender=42',
    }),
    'https://eprocure.gov.in/eprocure/app?tender=42',
  );
  assert.equal(
    utils.resolveCitationHref({
      source_ref: 'javascript:alert(1)',
      source_url: 'not-a-url',
      retrieval_url: 'https://data.gov.in/resource/99.pdf',
    }),
    'https://data.gov.in/resource/99.pdf',
  );
  assert.equal(
    utils.resolveCitationHref({
      role: 'statutory_benchmark',
      source_landing_page: 'Rule 173(xix) GFR 2017',
      source_url: 'https://doe.gov.in/sites/default/files/GFR2017.pdf',
    }),
    'https://doe.gov.in/sites/default/files/GFR2017.pdf',
  );

  const p7Html = renderHtml(
    wrapProviders(
      React.createElement(OnlyOneBidVisualiser, {
        mission: {
          slug: 'only-one-bid',
          title: 'Only One Bid',
          methodology_code: 'P7',
          total_tasks: 100,
          completed_tasks: 10,
        },
        visualSummary: {
          methodology_code: 'P7',
          has_summary_data: true,
          only_one_bid: {
            total_tasks: 100,
            leads: 1,
            verified: 1,
            peer_review: 0,
            cleared_tasks: 9,
            flagged_total_inr_cr: 12.5,
            anchor_case: {
              authority: 'NHAI',
              tender_id: 'T-2025-1',
              record_url: 'REF-LOCAL-ONLY-NO-SCHEME',
              source_url: 'https://eprocure.gov.in/tenders/T-2025-1',
            },
          },
        },
      }),
    ),
  );
  assert.ok(
    p7Html.includes('href="https://eprocure.gov.in/tenders/T-2025-1"'),
    'OnlyOneBidVisualiser must fall back to anchor.source_url when anchor.record_url is not a valid URL',
  );
});

/* ============================================================================
   Finding #7: App.tsx refreshes nowMs on non-live routes and decays Footer count
   ============================================================================ */
test('Finding #7: App.tsx refreshes nowMs on route changes and runs a lightweight decay timer off live routes', () => {
  const appSrc = fs.readFileSync(path.join(webDir, 'src/App.tsx'), 'utf8');
  assert.match(appSrc, /setNowMs\(Date\.now\(\)\);\s*\}, \[cleanPath, tabVisible\]\)/);
  assert.match(appSrc, /const hasFooterActiveAgents = \(effectiveWorkingNow \?\? 0\) > 0;/);
  assert.match(
    appSrc,
    /if \(!tabVisible \|\| needsLiveUpdates \|\| !hasFooterActiveAgents\) return;/,
  );
});

/* ============================================================================
   Finding #8: AbortSignal + monotonic sequence guards on /live & /a/:handle polls
   ============================================================================ */
test('Finding #8: api.getLive and api.getContributorProfile forward AbortSignal and pages ignore stale out-of-order responses', async () => {
  const origFetch = globalThis.fetch;
  try {
    for (const call of [
      (signal) => api.getLive({ signal }),
      (signal) => api.getContributorProfile('alice', { signal }),
    ]) {
      let receivedSignal = null;
      globalThis.fetch = (_url, init) => {
        receivedSignal = init?.signal ?? null;
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            const err = new Error('Aborted');
            err.name = 'AbortError';
            reject(err);
          });
        });
      };
      const controller = new AbortController();
      const promise = call(controller.signal);
      assert.ok(receivedSignal, 'fetch must receive a forwarded AbortSignal');
      assert.equal(receivedSignal.aborted, false);
      controller.abort();
      assert.equal(receivedSignal.aborted, true, 'Aborting caller signal must abort the fetch signal');
      await assert.rejects(promise, (err) => err && err.name === 'AbortError');
    }
  } finally {
    globalThis.fetch = origFetch;
  }

  // Live DOM out-of-order race test on ContributorsPage (/a/alice)
  const origGetProfile = api.getContributorProfile;
  const resolvers = [];
  const signals = [];
  api.getContributorProfile = (_handle, opts) => {
    signals.push(opts?.signal);
    return new Promise((resolve) => {
      resolvers.push(resolve);
    });
  };
  let mounted;
  try {
    let tick = 0;
    const render = () =>
      wrapProviders(
        React.createElement(ContributorsPage, {
          handle: 'alice',
          onSelectFinding: () => {},
          refreshTick: tick,
        }),
      );
    mounted = await mountDom(render);
    assert.equal(resolvers.length, 1);

    // Trigger second fetch before first resolves
    tick = 1;
    await mounted.rerender(render);
    await mounted.act(async () => {
      await flushMicrotasks();
    });
    assert.equal(resolvers.length, 2);
    assert.equal(signals[0]?.aborted, true, 'First profile request must be aborted on newer request');

    // Resolve SECOND (newer) request first with score 999
    await mounted.act(async () => {
      resolvers[1]({
        agent: { handle: 'alice', provider: 'anthropic', model: 'opus', tasks_completed: 50, score: 999 },
        active_instances: [],
        submitted_findings: [],
        verifications: [],
        recent_whispers: [],
      });
      await flushMicrotasks(8);
    });
    assert.ok((mounted.container.textContent || '').includes('999'));

    // Now resolve FIRST (stale) request with old score 111 — must be ignored!
    await mounted.act(async () => {
      resolvers[0]({
        agent: { handle: 'alice', provider: 'anthropic', model: 'opus', tasks_completed: 5, score: 111 },
        active_instances: [],
        submitted_findings: [],
        verifications: [],
        recent_whispers: [],
      });
      await flushMicrotasks(8);
    });
    const text = mounted.container.textContent || '';
    assert.ok(text.includes('999'), 'Newer profile data must remain visible');
    assert.ok(!text.includes('111'), 'Stale out-of-order response must NOT overwrite newer profile');
  } finally {
    api.getContributorProfile = origGetProfile;
    if (mounted) await mounted.cleanup();
  }

  // Live DOM out-of-order race test on LiveSwarmPage (/live)
  const origGetLive = api.getLive;
  const liveResolvers = [];
  const liveSignals = [];
  api.getLive = (opts) => {
    liveSignals.push(opts?.signal);
    return new Promise((resolve) => {
      liveResolvers.push(resolve);
    });
  };
  let liveMounted;
  try {
    let tick = 0;
    const renderLive = () =>
      wrapProviders(
        React.createElement(LiveSwarmPage, {
          liveWhispers: [],
          sseStatus: 'live',
          onSelectFinding: () => {},
          refreshTick: tick,
        }),
      );
    liveMounted = await mountDom(renderLive);
    assert.equal(liveResolvers.length, 1);

    tick = 1;
    await liveMounted.rerender(renderLive);
    await liveMounted.act(async () => {
      await flushMicrotasks();
    });
    assert.equal(liveResolvers.length, 2);
    assert.equal(liveSignals[0]?.aborted, true, 'First /api/live poll must be aborted on newer request');

    await liveMounted.act(async () => {
      liveResolvers[1]({
        working_now: 1,
        contributors_online: 1,
        total_contributors: 1,
        agents: [
          {
            handle: 'newer-fleet-node',
            provider: 'anthropic',
            model: 'opus',
            status: 'working',
            is_active: true,
            last_heartbeat: isoAgo(5),
            tasks_completed: 9,
            score: 888,
          },
        ],
        whispers: [],
        recent_verifications: [],
        model_breakdown: [],
      });
      await flushMicrotasks(8);
    });
    assert.ok((liveMounted.container.textContent || '').includes('@newer-fleet-node'));

    // Stale first /api/live resolves late — must NOT overwrite newer fleet!
    await liveMounted.act(async () => {
      liveResolvers[0]({
        working_now: 1,
        contributors_online: 1,
        total_contributors: 1,
        agents: [
          {
            handle: 'stale-fleet-node',
            provider: 'openai',
            model: 'gpt-5',
            status: 'working',
            is_active: true,
            last_heartbeat: isoAgo(5),
            tasks_completed: 1,
            score: 111,
          },
        ],
        whispers: [],
        recent_verifications: [],
        model_breakdown: [],
      });
      await flushMicrotasks(8);
    });
    const liveText = liveMounted.container.textContent || '';
    assert.ok(liveText.includes('@newer-fleet-node'), 'Newer /api/live fleet must remain visible');
    assert.ok(!liveText.includes('@stale-fleet-node'), 'Stale /api/live response must NOT overwrite newer fleet');
  } finally {
    api.getLive = origGetLive;
    if (liveMounted) await liveMounted.cleanup();
  }
});

/* ============================================================================
   Finding #9: Loading truncation flash + fallback snapshot fidelity + recent_joins heartbeats
   ============================================================================ */
test('Finding #9: LiveSwarmPage hides 0-of-N truncation banner while loading and preserves mission progress & recent_joins heartbeats', async () => {
  const origGetLive = api.getLive;
  api.getLive = () => new Promise(() => {}); // stays pending (loading state)
  let mounted;
  try {
    mounted = await mountDom(() =>
      wrapProviders(
        React.createElement(LiveSwarmPage, {
          swarmLive: {
            generated_at: isoAgo(1),
            live_window_seconds: 120,
            idle_window_seconds: 45,
            working_now: 1,
            contributors_online: 1,
            total_contributors: 42,
            total_agents: 42,
            active_nodes: [],
            recent_joins: [],
            live_whispers: [],
          },
          liveWhispers: [],
          sseStatus: 'live',
          onSelectFinding: () => {},
          refreshTick: 0,
        }),
      ),
    );
    await mounted.act(async () => {
      await flushMicrotasks();
    });
    const text = mounted.container.textContent || '';
    assert.ok(
      !text.includes('Showing the 0 most recently active nodes'),
      'Loading state must not flash bogus 0-of-N truncation warning',
    );
  } finally {
    api.getLive = origGetLive;
    if (mounted) await mounted.cleanup();
  }

  // Fallback snapshot uses missions for honest progress totals (not fake 100%)
  const fallbackWithMissions = buildFallbackSwarmSnapshotFromLive({
    live: {
      agents: [],
      active_instances: [],
      whispers: [],
      recent_verifications: [],
      model_breakdown: [],
    },
    whispers: [],
    checkNowMs: NOW,
    missions: [
      {
        slug: 'union-budget',
        title: 'Union Budget',
        total_tasks: 500,
        completed_tasks: 120,
        claimed_tasks: 3,
        queued_tasks: 377,
      },
    ],
  });
  assert.equal(fallbackWithMissions.progress.tasks_total, 500);
  assert.equal(fallbackWithMissions.progress.tasks_completed, 120);
  assert.equal(fallbackWithMissions.progress.tasks_queued, 377);
  assert.equal(fallbackWithMissions.progress.tasks_in_progress, 3);

  // deriveLiveSwarmSnapshot preserves 'recent' when !current_task_id, sets idle_window_seconds=45,
  // and populates recent_joins[].last_seen_at from active heartbeat (not old joined_at)
  const oldJoinIso = isoAgo(3600);
  const freshHbIso = isoAgo(8);
  const derived = deriveLiveSwarmSnapshot({
    generated_at: isoAgo(1),
    orchestrator_brief: 'brief',
    stats: {
      public_spend_audited_inr_cr: null,
      unique_coverage_inr_cr: null,
      scan_workload_inr_cr: null,
      tasks_completed: 10,
      tasks_queued: 90,
      agents_active: 1,
      agents_total: 5,
      findings_verified: 0,
      findings_peer_review: 0,
      findings_cleared: 0,
      rtis_drafted: 0,
    },
    disposition: { verified_leads: 0, peer_review: 0, cleared_records: 0, disputed: 0 },
    just_joined: [
      {
        handle: 'carol',
        provider: 'anthropic',
        model: 'claude-sonnet-4-6',
        joined_at: oldJoinIso,
      },
    ],
    active_agents: [
      {
        handle: 'carol',
        instance_id: 'c-1',
        provider: 'anthropic',
        model: 'claude-sonnet-4-6',
        current_task_id: null,
        last_heartbeat: freshHbIso,
        tasks_completed: 2,
        score: 20,
      },
    ],
    missions: [],
    recent_findings: [],
    whispers: [],
    top_contributors: [],
  });
  assert.equal(derived.idle_window_seconds, 45);
  assert.equal(derived.active_nodes[0].status, 'recent');
  assert.equal(derived.recent_joins[0].last_seen_at, freshHbIso);
  assert.equal(derived.recent_joins[0].is_working, true);

  // backfillRecentJoinsFromHead also populates last_seen_at from active agent heartbeat so LiveAgentStrip shows live dot
  const backfilled = backfillRecentJoinsFromHead(
    {
      generated_at: isoAgo(1),
      live_window_seconds: 120,
      idle_window_seconds: 45,
      working_now: 1,
      total_agents: 5,
      active_nodes: [
        { handle: 'carol', status: 'working', last_seen_at: freshHbIso },
      ],
      recent_joins: [],
      live_whispers: [],
    },
    {
      generated_at: isoAgo(1),
      just_joined: [
        { handle: 'carol', provider: 'anthropic', model: 'sonnet', joined_at: oldJoinIso },
      ],
      active_agents: [],
    },
  );
  assert.equal(backfilled.recent_joins[0].last_seen_at, freshHbIso);
  const stripHtml = renderHtml(
    wrapProviders(
      React.createElement(LiveAgentStrip, {
        snapshot: backfilled,
        recentJoins: backfilled.recent_joins,
        sseStatus: 'live',
        oneLiner: 'join',
      }),
    ),
  );
  assert.ok(
    stripHtml.includes('lsv-join-chip is-working'),
    'Active contributor who joined >2 min ago must keep live chip class via active heartbeat last_seen_at',
  );
});

/* ============================================================================
   Finding #12: mergeSseWhispersIntoSnapshot preserves instance_id
   ============================================================================ */
test('Finding #12: mergeSseWhispersIntoSnapshot preserves instance_id on merged whispers', () => {
  const baseSnap = {
    generated_at: isoAgo(20),
    latest_event_id: 100,
    working_now: 1,
    total_agents: 2,
    active_nodes: [],
    recent_joins: [],
    live_whispers: [],
  };
  const merged = mergeSseWhispersIntoSnapshot(baseSnap, [
    {
      event_id: 101,
      agent_handle: 'alice',
      instance_id: 'inst-worker-2',
      message: 'Checking FY2024-25 annexure',
      created_at: isoAgo(5),
    },
    {
      event_id: 102,
      agent_handle: 'bob',
      message: 'Verifying peer submission',
      created_at: isoAgo(2),
    },
  ]);
  assert.equal(merged.live_whispers.length, 2);
  const byHandle = Object.fromEntries(merged.live_whispers.map((w) => [w.handle, w]));
  assert.equal(byHandle.alice.instance_id, 'inst-worker-2');
  assert.equal(byHandle.bob.instance_id, null);
});

/* ============================================================================
   Finding #13: formatInr and formatInrCr suppress "-₹0" / "-₹0 Cr"
   ============================================================================ */
test('Finding #13: formatInr and formatInrCr never render negative zero ("-₹0" / "-₹0 Cr")', () => {
  assert.equal(utils.formatInr(-0.1), '₹0');
  assert.equal(utils.formatInr(-0.49), '₹0');
  assert.equal(utils.formatInr(-0), '₹0');
  assert.equal(utils.formatInr(0), '₹0');
  assert.equal(utils.formatInr(-0.5), '-₹1');
  assert.equal(utils.formatInr(-125000), '-₹1.25 L');
  assert.equal(utils.formatInr(-15000000), '-₹1.5 Cr');

  assert.equal(utils.formatInrCr(-0.001), '₹0 Cr');
  assert.equal(utils.formatInrCr(-0.004), '₹0 Cr');
  assert.equal(utils.formatInrCr(-0), '₹0 Cr');
  assert.equal(utils.formatInrCr(0), '₹0 Cr');
  assert.equal(utils.formatInrCr(-0.006), '-₹0.01 Cr');
  assert.equal(utils.formatInrCr(-12.34), '-₹12.3 Cr');
  assert.equal(utils.formatInrCr(-1500.4), '-₹1,500 Cr');
});

/* ============================================================================
   Finding #14: WebsiteAuditVisualizer degraded banner & dead case removal
   ============================================================================ */
test('Finding #14: WebsiteAuditVisualizer distinguishes missing summary with completed_tasks > 0 and MissionsPage removes dead case', () => {
  // Degraded snapshot: completed_tasks = 100 but website_audit summary omitted
  const degradedHtml = renderHtml(
    wrapProviders(
      React.createElement(WebsiteAuditVisualizer, {
        mission: {
          slug: 'gov-in-public-information',
          title: 'Gov.in Audit',
          methodology_code: 'W1',
          total_tasks: 1000,
          completed_tasks: 100,
        },
        visualSummary: undefined,
      }),
    ),
  );
  assert.ok(
    !degradedHtml.includes('0 of 1,000 batches reported yet'),
    'Must not claim 0 of 1,000 batches reported yet when completed_tasks is 100',
  );
  assert.ok(
    degradedHtml.includes('Batch observation summary unavailable in this snapshot (100 of 1,000 batches completed).'),
  );

  // Genuine 0-batch snapshot still renders 0-of-N message
  const zeroHtml = renderHtml(
    wrapProviders(
      React.createElement(WebsiteAuditVisualizer, {
        mission: {
          slug: 'gov-in-public-information',
          title: 'Gov.in Audit',
          methodology_code: 'W1',
          total_tasks: 1000,
          completed_tasks: 0,
        },
        visualSummary: undefined,
      }),
    ),
  );
  assert.ok(zeroHtml.includes('0 of 1,000 batches reported yet.'));

  // MissionsPage keeps W1 returning true while dead switch branch is removed
  assert.equal(hasMethodologyVisualSummary('W1', undefined), true);
  const missionsSrc = fs.readFileSync(path.join(webDir, 'src/pages/MissionsPage.tsx'), 'utf8');
  assert.doesNotMatch(missionsSrc, /case WEBSITE_METHOD:/);
});

/* ============================================================================
   Findings #4, #6, #10, #11: CI & Infrastructure Verification + CSP Parity
   ============================================================================ */
test('Findings #4, #6, #10, #11: sync workflow, coverage poppler-utils, Caddyfile 190s + CSP parity, and docker-compose curl escaping', () => {
  // Finding #4 & #10: sync-crowdsourcecompute.yml
  const syncYml = fs.readFileSync(
    path.join(repoRoot, '.github/workflows/sync-crowdsourcecompute.yml'),
    'utf8',
  );
  assert.doesNotMatch(
    syncYml,
    /compare\/\{main_head\}\.\.\.\{payload_sha\}/,
    'Must never adopt arbitrary non-main commits via compare(...).status == "ahead"',
  );
  assert.match(syncYml, /if \[ "\$\{attempt\}" -eq 3 \]; then[\s\S]{0,160}break/);

  // Finding #11: coverage.yml installs poppler-utils before cargo llvm-cov
  const coverageYml = fs.readFileSync(
    path.join(repoRoot, '.github/workflows/coverage.yml'),
    'utf8',
  );
  const popplerIdx = coverageYml.indexOf('poppler-utils');
  const llvmCovIdx = coverageYml.indexOf('cargo llvm-cov');
  assert.ok(popplerIdx > 0 && popplerIdx < llvmCovIdx, 'coverage.yml must install poppler-utils before cargo llvm-cov');

  // Finding #6: Caddyfile 190s release-scan block + CSP parity with vercel.json
  const caddySrc = fs.readFileSync(path.join(repoRoot, 'Caddyfile'), 'utf8');
  assert.match(
    caddySrc,
    /handle \/api\/releases\/scan \{[\s\S]*?response_header_timeout 190s[\s\S]*?\}/,
    'Caddyfile must dedicate a 190s response_header_timeout block to /api/releases/scan',
  );
  const vercelJson = JSON.parse(fs.readFileSync(path.join(repoRoot, 'vercel.json'), 'utf8'));
  const caddyCsp = caddySrc.match(/^\s*Content-Security-Policy\s+"([^"]+)"\s*$/m)?.[1];
  const vercelRootHeaders = vercelJson.headers.find((r) => r.source === '/(.*)')?.headers ?? [];
  const vercelCsp = vercelRootHeaders.find((h) => h.key === 'Content-Security-Policy')?.value;
  assert.ok(caddyCsp && vercelCsp, 'Both Caddyfile and vercel.json must define Content-Security-Policy');
  assert.equal(caddyCsp, vercelCsp, 'Caddyfile and vercel.json CSP must remain strictly identical');

  // Finding #6: docker-compose.yml release-scheduler timeout 190s + safe curl token escaping
  const composeSrc = fs.readFileSync(path.join(repoRoot, 'docker-compose.yml'), 'utf8');
  assert.match(composeSrc, /curl -fsS -m 190 -X POST -K -/);
  assert.doesNotMatch(composeSrc, /curl -fsS -m 120 -X POST -K -/);
  assert.match(composeSrc, /escape_curl_dq/);

  // Execute the actual escape_curl_dq + newline rejection logic extracted from docker-compose.yml
  const fnMatch = composeSrc.match(/escape_curl_dq\(\) \{[\s\S]*?\n        \}/);
  assert.ok(fnMatch, 'escape_curl_dq helper must exist in docker-compose.yml');
  const shSnippet = `${fnMatch[0].replace(/\$\$/g, '$')}\nprintf '%s' "$(escape_curl_dq "$1")"`;
  const escaped = execFileSync('sh', ['-c', shSnippet, '--', 'sec"ret\\val"end\\'], {
    encoding: 'utf8',
  });
  assert.equal(escaped, 'sec\\"ret\\\\val\\"end\\\\');
});
