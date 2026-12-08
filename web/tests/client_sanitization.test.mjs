import assert from 'node:assert/strict';
import test from 'node:test';
import { loadWebModules } from './helpers/renderHarness.mjs';

const mods = await loadWebModules(['src/api/client.ts']);
const {
  api,
  normalizeSwarmNode,
  normalizeVerification,
  normalizeFinding,
  mergeSseWhispersIntoSnapshot,
} = mods['src/api/client.ts'];

function makeJsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

test('AW-013: optNum rejects booleans, whitespace-only strings, arrays, objects, NaN, and Infinity while accepting finite numbers and trimmed numeric strings', () => {
  const rejectedInputs = [
    true,
    false,
    '',
    '   ',
    '\t\n ',
    [],
    [0],
    [42],
    ['42'],
    {},
    { valueOf: () => 42 },
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
    'NaN',
    'Infinity',
    '-Infinity',
    'not-a-number',
    '12px',
    null,
    undefined,
  ];

  for (const bad of rejectedInputs) {
    const node = normalizeSwarmNode({
      handle: 'node-bad',
      progress_pct: bad,
      worker_index: bad,
      score: bad,
    });
    assert.equal(
      node.progress_pct,
      null,
      `Expected normalizeSwarmNode.progress_pct to reject ${JSON.stringify(bad)} (type ${typeof bad})`,
    );
    assert.equal(
      node.worker_index,
      undefined,
      `Expected normalizeSwarmNode.worker_index to reject ${JSON.stringify(bad)}`,
    );
    assert.equal(
      node.score,
      undefined,
      `Expected normalizeSwarmNode.score to reject ${JSON.stringify(bad)}`,
    );

    const verification = normalizeVerification({ confidence: bad });
    assert.equal(
      verification.confidence,
      null,
      `Expected normalizeVerification.confidence to reject ${JSON.stringify(bad)}`,
    );

    const finding = normalizeFinding({ monetary_exposure_inr: bad });
    assert.equal(
      finding.monetary_exposure_inr,
      null,
      `Expected normalizeFinding.monetary_exposure_inr to reject ${JSON.stringify(bad)}`,
    );
  }

  const acceptedCases = [
    [0, 0],
    [42, 42],
    [-1.5, -1.5],
    ['0', 0],
    ['-1.5', -1.5],
    [' 42 ', 42],
    ['\n  7.25 \t', 7.25],
    ['  -0.25  ', -0.25],
  ];

  for (const [input, expected] of acceptedCases) {
    const node = normalizeSwarmNode({
      handle: 'node-ok',
      progress_pct: input,
      score: input,
    });
    assert.equal(
      node.progress_pct,
      expected,
      `Expected normalizeSwarmNode.progress_pct to accept ${JSON.stringify(input)} as ${expected}`,
    );
    assert.equal(
      node.score,
      expected,
      `Expected normalizeSwarmNode.score to accept ${JSON.stringify(input)} as ${expected}`,
    );

    const verification = normalizeVerification({ confidence: input });
    assert.equal(verification.confidence, expected);

    const finding = normalizeFinding({ monetary_exposure_inr: input });
    assert.equal(finding.monetary_exposure_inr, expected);
  }
});

test('AW-013: api.getSwarmLive never leaks NaN on non-numeric counts and falls back cleanly', async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const path = String(url);
    if (path === '/api/swarm/live') {
      return makeJsonResponse({
        generated_at: '2026-12-06T12:00:00Z',
        latest_event_id: 'not-an-id',
        live_window_seconds: '   ',
        idle_window_seconds: false,
        working_now: 'abc',
        contributors_online: [3],
        total_contributors: true,
        agents_with_tasks: {},
        active_leases_count: 'NaN',
        total_agents: '   ',
        total_sessions: 'Infinity',
        tasks_completed_total: false,
        tasks_last_hour: [42],
        active_nodes: [
          {
            handle: 'alice',
            status: 'working',
            progress_pct: 'bad',
            worker_index: false,
          },
          {
            handle: 'ALICE',
            status: 'recent',
            progress_pct: ' 50 ',
          },
          {
            handle: 'bob',
            status: 'recent',
            progress_pct: [],
          },
        ],
        recent_joins: [],
        live_whispers: [],
        progress: {
          tasks_total: 'bad',
          tasks_completed: 'invalid',
          tasks_in_progress: true,
          tasks_queued: '   ',
          peer_verify_open: [1],
          findings_verified: {},
          findings_in_review: 'NaN',
          findings_cleared: false,
        },
      });
    }
    return makeJsonResponse({}, 404);
  };

  try {
    const getSwarmFn =
      typeof api.getLiveSwarm === 'function' ? api.getLiveSwarm.bind(api) : api.getSwarmLive.bind(api);
    const snap = await getSwarmFn();

    const numericFields = [
      snap.live_window_seconds,
      snap.working_now,
      snap.active_leases_count,
      snap.total_agents,
      snap.total_sessions,
      snap.tasks_completed_total,
      snap.tasks_last_hour,
      snap.progress.tasks_total,
      snap.progress.tasks_completed,
      snap.progress.tasks_in_progress,
      snap.progress.findings_verified,
      snap.progress.findings_in_review,
    ];
    for (const value of numericFields) {
      assert.equal(typeof value, 'number');
      assert.ok(Number.isFinite(value), `Expected finite number, got ${value}`);
      assert.equal(Number.isNaN(value), false);
    }

    assert.equal(snap.latest_event_id, undefined);
    assert.equal(snap.live_window_seconds, 120);
    assert.equal(snap.idle_window_seconds, undefined);
    assert.equal(snap.working_now, 0);
    assert.equal(snap.contributors_online, undefined);
    assert.equal(snap.total_contributors, undefined);
    assert.equal(snap.agents_with_tasks, undefined);
    assert.equal(snap.active_leases_count, 0);
    // Falls back to Math.max(distinctNodeHandles=2, activeNodes.length=3) = 3
    assert.equal(snap.total_agents, 3);
    assert.equal(snap.total_sessions, 0);
    assert.equal(snap.tasks_completed_total, 0);
    assert.equal(snap.tasks_last_hour, 0);

    assert.equal(snap.progress.tasks_total, 0);
    assert.equal(snap.progress.tasks_completed, 0);
    assert.equal(snap.progress.tasks_in_progress, 0);
    assert.equal(snap.progress.tasks_queued, undefined);
    assert.equal(snap.progress.peer_verify_open, undefined);
    assert.equal(snap.progress.findings_verified, 0);
    assert.equal(snap.progress.findings_in_review, 0);
    assert.equal(snap.progress.findings_cleared, undefined);

    assert.equal(snap.active_nodes[0].progress_pct, null);
    assert.equal(snap.active_nodes[0].worker_index, undefined);
    assert.equal(snap.active_nodes[1].progress_pct, 50);
    assert.equal(snap.active_nodes[2].progress_pct, null);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('AW-013: api.getSwarmLive preserves valid numbers and trimmed numeric strings and cascades fallbacks cleanly', async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (String(url) === '/api/swarm/live') {
      return makeJsonResponse({
        generated_at: '2026-12-06T12:05:00Z',
        latest_event_id: ' 9001 ',
        live_window_seconds: ' 180 ',
        idle_window_seconds: 45,
        working_now: ' 7 ',
        contributors_online: '0',
        total_contributors: ' 25 ',
        agents_with_tasks: ' 4 ',
        active_leases_count: '6',
        total_agents: ' 19 ',
        total_sessions: '   ',
        tasks_completed_total: ' 123 ',
        tasks_last_hour: ' 14 ',
        active_nodes: [],
        recent_joins: [],
        live_whispers: [],
        progress: {
          tasks_total: ' 500 ',
          tasks_completed: '123',
          tasks_in_progress: ' 6 ',
          tasks_queued: ' 371 ',
          peer_verify_open: ' 2 ',
          findings_verified: ' 11 ',
          findings_in_review: '0',
          findings_cleared: ' 88 ',
        },
      });
    }
    if (String(url) === '/api/live') {
      return makeJsonResponse({
        agents: [],
        working_now: ' 3 ',
        total_agents: ' 10 ',
        live_window_seconds: 'invalid',
        latest_event_id: ' 42 ',
      });
    }
    return makeJsonResponse({}, 404);
  };

  try {
    const snap = await api.getSwarmLive();
    assert.equal(snap.latest_event_id, 9001);
    assert.equal(snap.live_window_seconds, 180);
    assert.equal(snap.idle_window_seconds, 45);
    assert.equal(snap.working_now, 7);
    assert.equal(snap.contributors_online, 0);
    assert.equal(snap.total_contributors, 25);
    assert.equal(snap.agents_with_tasks, 4);
    assert.equal(snap.active_leases_count, 6);
    assert.equal(snap.total_agents, 19);
    // total_sessions was whitespace-only -> falls back to tasks_completed_total (123)
    assert.equal(snap.total_sessions, 123);
    assert.equal(snap.tasks_completed_total, 123);
    assert.equal(snap.tasks_last_hour, 14);
    assert.deepEqual(snap.progress, {
      tasks_total: 500,
      tasks_completed: 123,
      tasks_in_progress: 6,
      tasks_queued: 371,
      peer_verify_open: 2,
      findings_verified: 11,
      findings_in_review: 0,
      findings_cleared: 88,
    });

    const live = await api.getLive();
    assert.equal(live.working_now, 3);
    assert.equal(live.total_agents, 10);
    assert.equal(live.live_window_seconds, undefined);
    assert.equal(live.latest_event_id, 42);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('AW-013: mergeSseWhispersIntoSnapshot stores trimmed whisper messages and ignores or deduplicates whitespace-only and duplicate whispers', () => {
  const baseSnapshot = {
    generated_at: '2026-12-06T12:00:00Z',
    latest_event_id: 50,
    working_now: 1,
    total_agents: 2,
    active_nodes: [],
    recent_joins: [],
    live_whispers: [
      {
        id: '49',
        event_type: 'whisper',
        handle: 'existing-agent',
        whisper: 'Already stored',
        created_at: '2026-12-06T11:59:00Z',
      },
    ],
  };

  // Whitespace-only incoming whispers must be ignored completely without mutating snapshot
  const onlyWhitespace = mergeSseWhispersIntoSnapshot(baseSnapshot, [
    { event_id: 51, agent_handle: 'alice', message: '', created_at: '2026-12-06T12:01:00Z' },
    { event_id: 52, agent_handle: 'bob', message: '   ', created_at: '2026-12-06T12:02:00Z' },
    { event_id: 53, agent_handle: 'carol', message: '\n\t  \r', created_at: '2026-12-06T12:03:00Z' },
  ]);
  assert.equal(onlyWhitespace, baseSnapshot);
  assert.equal(onlyWhitespace.live_whispers.length, 1);

  // Incoming padded whisper must be stored trimmed, and duplicates (by fingerprint or id) deduplicated
  const merged = mergeSseWhispersIntoSnapshot(baseSnapshot, [
    {
      event_id: 54,
      agent_handle: 'alice',
      message: '  hello  ',
      created_at: '2026-12-06T12:04:00Z',
    },
    {
      // Duplicate by trimmed fingerprint (different event_id, same handle/message/timestamp)
      event_id: 55,
      agent_handle: 'ALICE',
      message: 'hello',
      created_at: '2026-12-06T12:04:00Z',
    },
    {
      // Duplicate by fingerprint against existing snapshot whisper
      event_id: 56,
      agent_handle: 'existing-agent',
      message: '  Already stored  ',
      created_at: '2026-12-06T11:59:00Z',
    },
    {
      // Duplicate by id against existing snapshot whisper
      id: '49',
      agent_handle: 'other-agent',
      message: 'Different text same id',
      created_at: '2026-12-06T12:05:00Z',
    },
    {
      // Whitespace-only mixed with valid whispers
      event_id: 57,
      agent_handle: 'dave',
      message: '   \t\n ',
      created_at: '2026-12-06T12:06:00Z',
    },
    {
      // Below cursor (event_id <= 50)
      event_id: 50,
      agent_handle: 'eve',
      message: '  stale cursor message  ',
      created_at: '2026-12-06T12:07:00Z',
    },
  ]);

  assert.equal(merged.live_whispers.length, 2);
  assert.equal(merged.live_whispers[0].handle, 'alice');
  assert.equal(merged.live_whispers[0].whisper, 'hello');
  assert.equal(merged.live_whispers[1].whisper, 'Already stored');
  assert.equal(merged.generated_at, '2026-12-06T12:04:00Z');
});
