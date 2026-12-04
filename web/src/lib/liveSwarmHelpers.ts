import { normalizeHandle } from '../components/GitHubAvatar';

/* =========================================================================
   Shared Live Swarm Snapshot Types (aligned with GET /api/swarm/live)
   ========================================================================= */

export type LiveSwarmNodeStatus = 'working' | 'verifying' | 'recent' | 'idle';

export type LiveSwarmRole =
  | 'auditor'
  | 'verifier'
  | 'peer_verifier'
  | 'adjudicator'
  | 'discoverer'
  | 'reader'
  | 'synthesizer'
  | string
  | null;

export interface LiveSwarmNode {
  handle: string;
  display_name?: string | null;
  status: LiveSwarmNodeStatus | string;
  role?: LiveSwarmRole;
  coding_agent?: string | null;
  coding_agent_model?: string | null;
  provider?: string | null;
  model?: string | null;
  current_task_id?: string | number | null;
  current_task_title?: string | null;
  current_project_slug?: string | null;
  progress_pct?: number | null;
  latest_whisper?: string | null;
  tasks_completed?: number;
  verifications_done?: number;
  verifications_confirmed?: number;
  findings_submitted?: number;
  score?: number;
  score_10m?: number;
  score_1h?: number;
  score_today?: number;
  checks_10m?: number;
  checks_1h?: number;
  checks_today?: number;
  github_verified?: boolean;
  github_verified_at?: string | null;
  last_seen_at?: string | null;
  created_at?: string | null;
}

export interface LiveRecentJoin {
  handle: string;
  display_name?: string | null;
  coding_agent?: string | null;
  coding_agent_model?: string | null;
  provider?: string | null;
  model?: string | null;
  github_verified?: boolean;
  created_at: string;
  last_seen_at?: string | null;
  is_working?: boolean;
}

export interface LiveSwarmWhisper {
  id?: string | number;
  event_type?: string | null;
  handle: string;
  coding_agent?: string | null;
  coding_agent_model?: string | null;
  role?: LiveSwarmRole;
  task_id?: string | number | null;
  project_slug?: string | null;
  finding_id?: string | number | null;
  whisper: string;
  created_at: string;
}

export interface LiveSwarmProgress {
  tasks_total: number;
  tasks_completed: number;
  tasks_in_progress?: number;
  tasks_queued?: number;
  peer_verify_open?: number;
  findings_verified: number;
  findings_in_review: number;
  findings_cleared?: number;
}

export interface LiveSwarmSnapshot {
  generated_at: string;
  latest_event_id?: number;
  live_window_seconds?: number;
  /** Agents seen within the live window (online), whether or not they hold a task. */
  working_now: number;
  /** Agents among them that hold a task lease right now. */
  agents_with_tasks?: number;
  active_leases_count?: number;
  total_agents: number;
  total_sessions?: number;
  tasks_completed_total?: number;
  tasks_last_hour?: number;
  last_activity_at?: string | null;
  active_nodes: LiveSwarmNode[];
  recent_joins: LiveRecentJoin[];
  live_whispers: LiveSwarmWhisper[];
  progress?: LiveSwarmProgress | null;
}

/* =========================================================================
   Dynamic Radial Layout Geometry (Zero-Overlap Single & Concentric 2-Ring)
   ========================================================================= */

export type RadialLayoutDensity = 'normal' | 'compact' | 'dense';

export interface RadialRingSpec {
  ringIndex: 0 | 1;
  count: number;
  rx: number;
  ry: number;
  startAngle: number;
}

export interface OrbitSlotCoords {
  x: number;
  y: number;
  pctX: number;
  pctY: number;
  ringIndex: 0 | 1;
  angle: number;
}

export interface RadialLayoutPlan {
  stageW: number;
  stageH: number;
  hubX: number;
  hubY: number;
  density: RadialLayoutDensity;
  isTwoRing: boolean;
  cardW: number;
  cardH: number;
  cardWidthPct: number;
  haloRadius: number;
  rings: RadialRingSpec[];
  slots: OrbitSlotCoords[];
}

export const MAX_RADIAL_CANVAS_NODES = 16;

function buildRingSlots(
  rings: RadialRingSpec[],
  stageW: number,
  stageH: number,
  hubX: number,
  hubY: number,
): OrbitSlotCoords[] {
  const slots: OrbitSlotCoords[] = [];
  for (const ring of rings) {
    if (ring.count <= 0) continue;
    for (let i = 0; i < ring.count; i++) {
      const angle = ring.startAngle + (i * 2 * Math.PI) / ring.count;
      const x = hubX + ring.rx * Math.cos(angle);
      const y = hubY + ring.ry * Math.sin(angle);
      slots.push({
        x: Math.round(x * 10) / 10,
        y: Math.round(y * 10) / 10,
        pctX: (x / stageW) * 100,
        pctY: (y / stageH) * 100,
        ringIndex: ring.ringIndex,
        angle,
      });
    }
  }
  return slots;
}

/**
 * Compute a zero-overlap radial orbital layout for 0–16 seats:
 * - 1–6 seats:  single balanced elliptical ring on a 920 × 580 stage (`normal` density)
 * - 7–8 seats:  single expanded elliptical ring on a 1080 × 624 stage (`compact` density)
 * - 9–12 seats: concentric 2-ring orbit on an 1180 × 720 stage (`compact` density, staggered spokes)
 * - 13–16 seats: concentric 2-ring orbit on a 1220 × 780–790 stage (`dense` density, staggered spokes)
 */
export function computeRadialLayout(rawSeatCount: number): RadialLayoutPlan {
  const count = Math.max(0, Math.min(MAX_RADIAL_CANVAS_NODES, Math.floor(rawSeatCount)));
  const PI = Math.PI;

  if (count <= 6) {
    const stageW = 920;
    const stageH = 580;
    const hubX = stageW / 2;
    const hubY = stageH / 2;
    const rings: RadialRingSpec[] = [
      { ringIndex: 0, count: Math.max(1, count), rx: 320, ry: 194, startAngle: -PI / 2 },
    ];
    return {
      stageW,
      stageH,
      hubX,
      hubY,
      density: 'normal',
      isTwoRing: false,
      cardW: 212,
      cardH: 106,
      cardWidthPct: 23.2,
      haloRadius: 102,
      rings,
      slots: count > 0 ? buildRingSlots(rings, stageW, stageH, hubX, hubY) : [],
    };
  }

  if (count <= 8) {
    const stageW = 1080;
    const stageH = 624;
    const hubX = stageW / 2;
    const hubY = stageH / 2;
    const rings: RadialRingSpec[] = [
      { ringIndex: 0, count, rx: 416, ry: 218, startAngle: -PI / 2 },
    ];
    return {
      stageW,
      stageH,
      hubX,
      hubY,
      density: 'compact',
      isTwoRing: false,
      cardW: 194,
      cardH: 98,
      cardWidthPct: 18.2,
      haloRadius: 88,
      rings,
      slots: buildRingSlots(rings, stageW, stageH, hubX, hubY),
    };
  }

  if (count <= 12) {
    const stageW = 1180;
    const stageH = 720;
    const hubX = stageW / 2;
    const hubY = stageH / 2;
    const outerCount = 6;
    const innerCount = count - outerCount;
    const innerSpecByCount: Record<number, { rx: number; ry: number; startAngle: number }> = {
      3: { rx: 252, ry: 164, startAngle: -PI / 2 },
      4: { rx: 236, ry: 158, startAngle: -PI / 2 },
      5: { rx: 238, ry: 166, startAngle: PI / 2 },
      6: { rx: 256, ry: 158, startAngle: -PI / 2 },
    };
    const innerSpec = innerSpecByCount[innerCount] ?? { rx: 250, ry: 160, startAngle: -PI / 2 };
    const outerRy = innerCount === 5 ? 286 : 278;
    const outerRx = innerCount === 5 ? 480 : 478;
    const rings: RadialRingSpec[] = [
      { ringIndex: 0, count: innerCount, ...innerSpec },
      { ringIndex: 1, count: outerCount, rx: outerRx, ry: outerRy, startAngle: -PI / 2 + PI / outerCount },
    ];
    return {
      stageW,
      stageH,
      hubX,
      hubY,
      density: 'compact',
      isTwoRing: true,
      cardW: 180,
      cardH: 88,
      cardWidthPct: 15.4,
      haloRadius: 72,
      rings,
      slots: buildRingSlots(rings, stageW, stageH, hubX, hubY),
    };
  }

  const isTopTier = count >= 15;
  const stageW = 1220;
  const stageH = isTopTier ? 790 : 780;
  const hubX = stageW / 2;
  const hubY = stageH / 2;
  const outerCount = isTopTier ? 10 : 8;
  const innerCount = count - outerCount;
  const innerSpec =
    innerCount === 5
      ? { rx: 250, ry: isTopTier ? 168 : 170, startAngle: PI / 2 }
      : { rx: isTopTier ? 248 : 252, ry: isTopTier ? 160 : 162, startAngle: -PI / 2 };
  const outerRx = isTopTier ? 506 : 502;
  const outerRy = isTopTier ? 312 : 306;
  const rings: RadialRingSpec[] = [
    { ringIndex: 0, count: innerCount, ...innerSpec },
    { ringIndex: 1, count: outerCount, rx: outerRx, ry: outerRy, startAngle: -PI / 2 + PI / outerCount },
  ];
  return {
    stageW,
    stageH,
    hubX,
    hubY,
    density: 'dense',
    isTwoRing: true,
    cardW: isTopTier ? 166 : 168,
    cardH: isTopTier ? 82 : 84,
    cardWidthPct: isTopTier ? 13.7 : 13.9,
    haloRadius: 62,
    rings,
    slots: buildRingSlots(rings, stageW, stageH, hubX, hubY),
  };
}

export const DEFAULT_LIVE_WINDOW_SECONDS = 120;
const LIVE_CLOCK_SKEW_GRACE_MS = 15_000;

export function resolveLiveWindowMs(liveWindowSeconds?: number | null): number {
  const sec =
    typeof liveWindowSeconds === 'number' && Number.isFinite(liveWindowSeconds) && liveWindowSeconds > 0
      ? liveWindowSeconds
      : DEFAULT_LIVE_WINDOW_SECONDS;
  return sec * 1000;
}

export function isTimestampFreshlyLive(
  iso: string | null | undefined,
  nowMs: number,
  liveWindowSeconds?: number | null,
): boolean {
  if (!iso) return false;
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return false;
  const maxAgeMs = resolveLiveWindowMs(liveWindowSeconds) + LIVE_CLOCK_SKEW_GRACE_MS;
  return nowMs - ts <= maxAgeMs;
}

export function isNodeHoldingLease(node: LiveSwarmNode): boolean {
  const s = (node.status || '').toLowerCase();
  return s === 'working' || s === 'verifying' || s === 'active';
}

export function isNodeActivelyWorking(node: LiveSwarmNode): boolean {
  const s = (node.status || '').toLowerCase();
  return s === 'working' || s === 'verifying' || s === 'active' || s === 'recent';
}

export function isNodeFreshlyLive(
  node: LiveSwarmNode,
  nowMs: number,
  liveWindowSeconds?: number | null,
): boolean {
  if (!isNodeActivelyWorking(node)) return false;
  return isTimestampFreshlyLive(node.last_seen_at, nowMs, liveWindowSeconds);
}

export function normalizeNodeLiveState(
  node: LiveSwarmNode,
  nowMs: number,
  liveWindowSeconds?: number | null,
): LiveSwarmNode {
  const s = (node.status || '').toLowerCase();
  const fresh = isTimestampFreshlyLive(node.last_seen_at, nowMs, liveWindowSeconds);
  if (s === 'working' || s === 'verifying' || s === 'active') {
    if (fresh) return node;
    return {
      ...node,
      status: 'idle',
      role: null,
      current_task_id: null,
      current_task_title: null,
      current_project_slug: null,
      progress_pct: null,
    };
  }
  if (s === 'recent' && !fresh) {
    return {
      ...node,
      status: 'idle',
      role: null,
      current_task_id: null,
      current_task_title: null,
      current_project_slug: null,
      progress_pct: null,
    };
  }
  return node;
}

export function computeEffectiveWorkingNow(
  snapshot: LiveSwarmSnapshot | null | undefined,
  nowMs: number,
): number {
  if (!snapshot) return 0;
  const windowSec = snapshot.live_window_seconds ?? DEFAULT_LIVE_WINDOW_SECONDS;
  const rawNodes = snapshot.active_nodes ?? [];
  if (rawNodes.length > 0) {
    const seen = new Set<string>();
    const nodes: LiveSwarmNode[] = [];
    for (const n of rawNodes) {
      const key = normalizeHandle(n.handle).toLowerCase();
      if (!key || seen.has(key)) continue;
      seen.add(key);
      nodes.push(n);
    }
    const freshWorking = nodes.filter((n) => isNodeFreshlyLive(n, nowMs, windowSec)).length;
    const totalAgents = snapshot.total_agents ?? nodes.length;
    if (nodes.length >= totalAgents) {
      return freshWorking;
    }
    if (freshWorking === 0 || !isTimestampFreshlyLive(snapshot.generated_at, nowMs, windowSec)) {
      return freshWorking;
    }
    const rawWorkingInNodes = nodes.filter(isNodeActivelyWorking).length;
    const agedOut = Math.max(0, rawWorkingInNodes - freshWorking);
    const overflow = Math.max(0, (snapshot.working_now ?? 0) - nodes.length);
    return freshWorking + (agedOut === 0 ? overflow : 0);
  }
  if ((snapshot.working_now ?? 0) <= 0) return 0;
  return isTimestampFreshlyLive(snapshot.last_activity_at ?? snapshot.generated_at, nowMs, windowSec)
    ? snapshot.working_now
    : 0;
}

export function computeAgentsWithTasks(
  snapshot: LiveSwarmSnapshot | null | undefined,
  nowMs: number,
): number {
  if (!snapshot) return 0;
  const windowSec = snapshot.live_window_seconds ?? DEFAULT_LIVE_WINDOW_SECONDS;
  const seen = new Set<string>();
  for (const n of snapshot.active_nodes ?? []) {
    const key = normalizeHandle(n.handle).toLowerCase();
    const s = (n.status || '').toLowerCase();
    if (
      key &&
      (s === 'working' || s === 'verifying') &&
      n.current_task_id &&
      isTimestampFreshlyLive(n.last_seen_at, nowMs, windowSec)
    ) {
      seen.add(key);
    }
  }
  return seen.size;
}

const GITHUB_USERNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/i;
const NON_GITHUB_FALLBACK_RE = /^civic-/i;
const SYNTHETIC_NON_GITHUB_HANDLES = new Set([
  'hub',
  'system',
  'swarm',
  'swarm-node',
  'unknown-node',
  'peer-node',
  'coordinator',
  'anonymous',
  'guest',
]);

export function githubProfileUrl(
  rawHandle: string | null | undefined,
  githubVerified?: boolean,
): string | null {
  if (!githubVerified) return null;
  const clean = normalizeHandle(rawHandle || '');
  if (!clean) return null;
  if (NON_GITHUB_FALLBACK_RE.test(clean)) return null;
  if (SYNTHETIC_NON_GITHUB_HANDLES.has(clean.toLowerCase())) return null;
  if (clean.includes('--')) return null;
  if (!GITHUB_USERNAME_RE.test(clean)) return null;
  return `https://github.com/${encodeURIComponent(clean)}`;
}

function statusPriority(node: LiveSwarmNode): number {
  const s = (node.status || '').toLowerCase();
  if (s === 'working') return 0;
  if (s === 'verifying') return 1;
  if (s === 'active') return 2;
  if (s === 'recent') return 3;
  return 4;
}

function parseTimestampMs(iso: string | null | undefined): number {
  if (!iso) return 0;
  const ts = Date.parse(iso);
  return Number.isNaN(ts) ? 0 : ts;
}

export function sortLiveSwarmNodes(nodes: LiveSwarmNode[]): LiveSwarmNode[] {
  const seen = new Set<string>();
  const deduped: LiveSwarmNode[] = [];
  for (const node of nodes) {
    const key = normalizeHandle(node.handle).toLowerCase();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    deduped.push(node);
  }
  return deduped.sort((a, b) => {
    const diff = statusPriority(a) - statusPriority(b);
    if (diff !== 0) return diff;
    const seenDiff = parseTimestampMs(b.last_seen_at) - parseTimestampMs(a.last_seen_at);
    if (seenDiff !== 0) return seenDiff;
    const createdDiff = parseTimestampMs(b.created_at) - parseTimestampMs(a.created_at);
    if (createdDiff !== 0) return createdDiff;
    const tasksDiff = (b.tasks_completed ?? 0) - (a.tasks_completed ?? 0);
    if (tasksDiff !== 0) return tasksDiff;
    return normalizeHandle(a.handle).localeCompare(normalizeHandle(b.handle));
  });
}
