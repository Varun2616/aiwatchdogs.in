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
  'src/pages/MissionsPage.tsx',
  'src/components/ContributorProfileView.tsx',
  'src/components/visuals/OnlyOneBidVisualiser.tsx',
  'src/components/visuals/WebsiteAuditVisualizer.tsx',
]);

const { RouterProvider } = mods['src/router.tsx'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { AgentViewProvider } = mods['src/components/AgentView.tsx'];
const helpers = mods['src/lib/liveSwarmHelpers.ts'];
const { api, deriveLiveSwarmSnapshot, mergeSseWhispersIntoSnapshot } = mods['src/api/client.ts'];
const utils = mods['src/utils.ts'];
const { ContributorsPage } = mods['src/pages/ContributorsPage.tsx'];
const { hasMethodologyVisualSummary } = mods['src/pages/MissionsPage.tsx'];
const { ContributorProfileView } = mods['src/components/ContributorProfileView.tsx'];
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

test('Finding #1: api.getLive preserves an empty active_instances array', async () => {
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
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('Finding #1 & #2 (live DOM): contributor profile does not show a disconnected agent as active', async () => {
  const origGetProfile = api.getContributorProfile;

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
  let mounted;
  try {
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
  } finally {
    api.getContributorProfile = origGetProfile;
    if (mounted) await mounted.cleanup();
  }
});

/* ============================================================================
   Finding #2: ContributorProfileView
   ============================================================================ */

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
test('Finding #3: computeEffectiveWorkingNow normalizes stale leased nodes before collapsing duplicate idle nodes', () => {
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
});

/* ============================================================================
   Finding #9: Loading truncation flash + fallback snapshot fidelity + recent_joins heartbeats
   ============================================================================ */
test('Finding #9: deriveLiveSwarmSnapshot preserves recent status and recent_joins heartbeats', () => {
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
