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

export interface ModelUsageSummary {
  coding_agent?: string | null;
  coding_agent_model?: string | null;
  provider?: string | null;
  model?: string | null;
  checks?: number;
  active?: boolean;
}

export interface LiveSwarmNode {
  instance_id?: string | null;
  agent_id?: string | null;
  worker_index?: number | null;
  active_instances_for_handle?: number | null;
  active_agents_count?: number;
  models_used?: ModelUsageSummary[];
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
  current_task_kind?: string | null;
  progress_pct?: number | null;
  latest_whisper?: string | null;
  tasks_completed?: number;
  verifications_done?: number;
  verifications_confirmed?: number;
  findings_submitted?: number;
  score?: number;
  score_10m?: number;
  score_1h?: number;
  score_24h?: number;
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
  instance_id?: string | null;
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
  idle_window_seconds?: number;
  /** Agent instances seen within the live window (online), whether or not they hold a task. */
  working_now: number;
  /** Distinct contributor handles with >= 1 agent online within the live window. */
  contributors_online?: number;
  /** Distinct contributor accounts registered on the hub. */
  total_contributors?: number;
  /** Agent instances among them that hold a task lease right now. */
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

/**
 * Canonical unique key for a live agent node or fleet row.
 * Prefers `instance_id` (unique per runtime worker), falls back to `agent_id`,
 * and finally falls back to normalized lowercase `handle` for legacy single-slot rows.
 */
export function nodeKey(node: {
  instance_id?: string | null;
  agent_id?: string | null;
  handle?: string | null;
}): string {
  const inst = typeof node.instance_id === 'string' ? node.instance_id.trim() : '';
  if (inst) return inst.toLowerCase();
  const aid = typeof node.agent_id === 'string' ? node.agent_id.trim() : '';
  if (aid) return aid.toLowerCase();
  return normalizeHandle(node.handle || '').toLowerCase();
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
export const DEFAULT_IDLE_WINDOW_SECONDS = 45;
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
  idleWindowSeconds?: number | null,
): boolean {
  if (!isNodeActivelyWorking(node)) return false;
  const s = (node.status || '').toLowerCase();
  const effWindow =
    s === 'recent' && idleWindowSeconds != null && idleWindowSeconds > 0
      ? Math.min(idleWindowSeconds, liveWindowSeconds ?? DEFAULT_LIVE_WINDOW_SECONDS)
      : liveWindowSeconds;
  return isTimestampFreshlyLive(node.last_seen_at, nowMs, effWindow);
}

/**
 * Determine whether a contributor/fleet `AgentRecord` is freshly live right now:
 * - Rejects explicitly inactive (`is_active === false`), `'revoked'`, and `'idle'` rows even if
 *   their `last_heartbeat` timestamp is still recent (e.g. right after clean `disconnect`).
 * - Honors `idleWindowSeconds` (default 45s) for between-lease `'recent'` rows and
 *   `liveWindowSeconds` (default 120s) for leased/active rows.
 */
export function isAgentRecordFreshlyLive(
  agent: {
    status?: string | null;
    is_active?: boolean;
    last_heartbeat?: string | null;
  },
  nowMs: number,
  liveWindowSeconds?: number | null,
  idleWindowSeconds?: number | null,
): boolean {
  if (agent.is_active === false) return false;
  const statusLower = String(agent.status || '').trim().toLowerCase();
  if (statusLower === 'revoked' || statusLower === 'idle') return false;
  const effectiveLive =
    typeof liveWindowSeconds === 'number' && Number.isFinite(liveWindowSeconds) && liveWindowSeconds > 0
      ? liveWindowSeconds
      : DEFAULT_LIVE_WINDOW_SECONDS;
  const effectiveIdle =
    typeof idleWindowSeconds === 'number' && Number.isFinite(idleWindowSeconds) && idleWindowSeconds > 0
      ? idleWindowSeconds
      : DEFAULT_IDLE_WINDOW_SECONDS;
  const windowSec = statusLower === 'recent' ? Math.min(effectiveIdle, effectiveLive) : effectiveLive;
  return isTimestampFreshlyLive(agent.last_heartbeat, nowMs, windowSec);
}

export function normalizeNodeLiveState(
  node: LiveSwarmNode,
  nowMs: number,
  liveWindowSeconds?: number | null,
  idleWindowSeconds?: number | null,
): LiveSwarmNode {
  const s = (node.status || '').toLowerCase();
  const effWindow =
    s === 'recent' && idleWindowSeconds != null && idleWindowSeconds > 0
      ? Math.min(idleWindowSeconds, liveWindowSeconds ?? DEFAULT_LIVE_WINDOW_SECONDS)
      : liveWindowSeconds;
  const fresh = isTimestampFreshlyLive(node.last_seen_at, nowMs, effWindow);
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

function normalizeIdentityPart(val: string | null | undefined): string {
  return (val || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function nodeHarnessModelKey(node: LiveSwarmNode): string {
  const h = normalizeHandle(node.handle || '').toLowerCase();
  const ca = normalizeIdentityPart(node.coding_agent);
  const cam = normalizeIdentityPart(node.coding_agent_model);
  if (ca || cam) return `${h}|ca|${ca}|${cam}`;
  const prov = normalizeIdentityPart(node.provider);
  const mod = normalizeIdentityPart(node.model);
  return `${h}|prov|${prov}|${mod}`;
}

/**
 * Collapse duplicate no-lease (`recent`) ghost rows sharing the same `(handle, harness, model)`:
 * - Keeps EVERY node actively holding a task lease (`working` / `verifying` / `active`).
 * - Drops `recent` rows when the same `(handle, harness, model)` already has >= 1 leased worker.
 * - Otherwise keeps at most 1 freshest `recent` node per `(handle, harness, model)`.
 */
export function collapseDuplicateIdleNodes(nodes: LiveSwarmNode[]): LiveSwarmNode[] {
  const seenKeys = new Set<string>();
  const uniqueNodes: LiveSwarmNode[] = [];
  for (const node of nodes) {
    const k = nodeKey(node);
    if (!k || seenKeys.has(k)) continue;
    seenKeys.add(k);
    uniqueNodes.push(node);
  }

  const leasedIdentities = new Set<string>();
  for (const node of uniqueNodes) {
    if (isNodeHoldingLease(node)) {
      leasedIdentities.add(nodeHarnessModelKey(node));
    }
  }

  const bestRecentByIdentity = new Map<string, number>();
  for (let i = 0; i < uniqueNodes.length; i++) {
    const node = uniqueNodes[i];
    if ((node.status || '').toLowerCase() !== 'recent') continue;
    const idKey = nodeHarnessModelKey(node);
    if (leasedIdentities.has(idKey)) continue;
    const prevIdx = bestRecentByIdentity.get(idKey);
    if (prevIdx == null) {
      bestRecentByIdentity.set(idKey, i);
    } else {
      const prev = uniqueNodes[prevIdx];
      if (parseTimestampMs(node.last_seen_at) > parseTimestampMs(prev.last_seen_at)) {
        bestRecentByIdentity.set(idKey, i);
      }
    }
  }
  const keptRecent = new Set<number>(bestRecentByIdentity.values());
  return uniqueNodes.filter((node, idx) => {
    if ((node.status || '').toLowerCase() === 'recent') {
      return keptRecent.has(idx);
    }
    return true;
  });
}

export function computeEffectiveWorkingNow(
  snapshot: LiveSwarmSnapshot | null | undefined,
  nowMs: number,
): number {
  if (!snapshot) return 0;
  const windowSec = snapshot.live_window_seconds ?? DEFAULT_LIVE_WINDOW_SECONDS;
  const idleWindowSec = snapshot.idle_window_seconds;
  const rawNodes = snapshot.active_nodes ?? [];
  if (rawNodes.length > 0) {
    const seen = new Set<string>();
    const uniqueNodes: LiveSwarmNode[] = [];
    for (const n of rawNodes) {
      const key = nodeKey(n);
      if (!key || seen.has(key)) continue;
      seen.add(key);
      uniqueNodes.push(n);
    }
    const rawWorkingInNodes = uniqueNodes.filter(isNodeActivelyWorking).length;
    const normalized = uniqueNodes.map((n) =>
      normalizeNodeLiveState(n, nowMs, windowSec, idleWindowSec),
    );
    const collapsed = collapseDuplicateIdleNodes(normalized);
    const freshWorking = collapsed.filter((n) =>
      isNodeFreshlyLive(n, nowMs, windowSec, idleWindowSec),
    ).length;
    if (freshWorking === 0 || !isTimestampFreshlyLive(snapshot.generated_at, nowMs, windowSec)) {
      return freshWorking;
    }
    const droppedOrAged = Math.max(0, rawWorkingInNodes - freshWorking);
    const overflow = Math.max(0, (snapshot.working_now ?? 0) - rawWorkingInNodes);
    return freshWorking + (droppedOrAged === 0 ? overflow : 0);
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
  const rawNodes = snapshot.active_nodes ?? [];
  if (rawNodes.length > 0) {
    const freshSeen = new Set<string>();
    const rawSeen = new Set<string>();
    for (const n of rawNodes) {
      const key = nodeKey(n);
      const s = (n.status || '').toLowerCase();
      if (key && (s === 'working' || s === 'verifying' || s === 'active') && n.current_task_id) {
        rawSeen.add(key);
        if (isTimestampFreshlyLive(n.last_seen_at, nowMs, windowSec)) {
          freshSeen.add(key);
        }
      }
    }
    if (freshSeen.size === 0 || !isTimestampFreshlyLive(snapshot.generated_at, nowMs, windowSec)) {
      return freshSeen.size;
    }
    const agedOut = Math.max(0, rawSeen.size - freshSeen.size);
    const overflow = Math.max(0, (snapshot.agents_with_tasks ?? 0) - rawSeen.size);
    return freshSeen.size + (agedOut === 0 ? overflow : 0);
  }
  if ((snapshot.agents_with_tasks ?? 0) <= 0) return 0;
  return isTimestampFreshlyLive(snapshot.last_activity_at ?? snapshot.generated_at, nowMs, windowSec)
    ? (snapshot.agents_with_tasks ?? 0)
    : 0;
}

/** Count distinct contributor handles currently online within the live window. */
export function computeContributorsOnline(
  snapshot: LiveSwarmSnapshot | null | undefined,
  nowMs: number,
): number {
  if (!snapshot) return 0;
  const windowSec = snapshot.live_window_seconds ?? DEFAULT_LIVE_WINDOW_SECONDS;
  const idleWindowSec = snapshot.idle_window_seconds;
  const rawNodes = snapshot.active_nodes ?? [];
  if (rawNodes.length > 0) {
    const freshHandles = new Set<string>();
    const rawHandles = new Set<string>();
    for (const n of rawNodes) {
      const handleKey = normalizeHandle(n.handle).toLowerCase();
      if (!handleKey) continue;
      if (isNodeActivelyWorking(n)) {
        rawHandles.add(handleKey);
        if (isNodeFreshlyLive(n, nowMs, windowSec, idleWindowSec)) {
          freshHandles.add(handleKey);
        }
      }
    }
    if (freshHandles.size === 0 || !isTimestampFreshlyLive(snapshot.generated_at, nowMs, windowSec)) {
      return freshHandles.size;
    }
    const agedOut = Math.max(0, rawHandles.size - freshHandles.size);
    const backendOnline = snapshot.contributors_online ?? 0;
    const overflow = Math.max(0, backendOnline - rawHandles.size);
    return freshHandles.size + (agedOut === 0 ? overflow : 0);
  }
  if ((snapshot.contributors_online ?? 0) > 0) {
    return isTimestampFreshlyLive(snapshot.last_activity_at ?? snapshot.generated_at, nowMs, windowSec)
      ? (snapshot.contributors_online ?? 0)
      : 0;
  }
  return computeEffectiveWorkingNow(snapshot, nowMs) > 0 ? 1 : 0;
}

/** Total distinct registered contributors (handles), never conflated with multi-instance live count. */
export function computeTotalContributors(
  snapshot: LiveSwarmSnapshot | null | undefined,
  sortedNodes: LiveSwarmNode[] = [],
): number {
  const distinctHandles = new Set<string>();
  for (const n of sortedNodes) {
    const h = normalizeHandle(n.handle).toLowerCase();
    if (h) distinctHandles.add(h);
  }
  return Math.max(
    distinctHandles.size,
    snapshot?.total_contributors ?? snapshot?.total_agents ?? 0,
  );
}

/**
 * Standby contributors not currently online.
 * Always computed in contributor (distinct-handle) units so a single user running 10 agents
 * never shrinks or zeroes out standby contributor counts.
 */
export function computeStandbyContributors(params: {
  totalContributors: number;
  contributorsOnline: number;
  liveAgentCount: number;
  shownStandbyContributors: number;
}): number {
  const { totalContributors, contributorsOnline, liveAgentCount, shownStandbyContributors } = params;
  if (liveAgentCount > 0) {
    return Math.max(0, totalContributors - contributorsOnline);
  }
  return Math.max(0, totalContributors - shownStandbyContributors);
}

/**
 * Fair round-robin radial seating when live agent instances exceed MAX_RADIAL_CANVAS_NODES (16):
 * guarantees every active contributor handle gets a seat on the orbital ring before any single
 * multi-agent contributor fills multiple seats; remaining live instances spill to overflow.
 */
export function selectFairRadialNodes(
  liveNodes: LiveSwarmNode[],
  maxSeats: number = MAX_RADIAL_CANVAS_NODES,
): { canvasNodes: LiveSwarmNode[]; overflowNodes: LiveSwarmNode[] } {
  const cap = Math.max(0, Math.floor(maxSeats));
  if (liveNodes.length <= cap) {
    return { canvasNodes: liveNodes, overflowNodes: [] };
  }
  const queues = new Map<string, LiveSwarmNode[]>();
  const handleOrder: string[] = [];
  for (const node of liveNodes) {
    const h = normalizeHandle(node.handle).toLowerCase() || nodeKey(node);
    let q = queues.get(h);
    if (!q) {
      q = [];
      queues.set(h, q);
      handleOrder.push(h);
    }
    q.push(node);
  }

  const canvasNodes: LiveSwarmNode[] = [];
  const cursors = new Map<string, number>();
  while (canvasNodes.length < cap) {
    let progressed = false;
    for (const h of handleOrder) {
      if (canvasNodes.length >= cap) break;
      const q = queues.get(h)!;
      const idx = cursors.get(h) ?? 0;
      if (idx < q.length) {
        canvasNodes.push(q[idx]);
        cursors.set(h, idx + 1);
        progressed = true;
      }
    }
    if (!progressed) break;
  }

  const selectedKeys = new Set(canvasNodes.map((n) => nodeKey(n)));
  const overflowNodes = liveNodes.filter((n) => !selectedKeys.has(nodeKey(n)));
  return { canvasNodes, overflowNodes };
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
  const deduped = collapseDuplicateIdleNodes(nodes);
  return deduped.sort((a, b) => {
    const diff = statusPriority(a) - statusPriority(b);
    if (diff !== 0) return diff;
    const seenDiff = parseTimestampMs(b.last_seen_at) - parseTimestampMs(a.last_seen_at);
    if (seenDiff !== 0) return seenDiff;
    const createdDiff = parseTimestampMs(b.created_at) - parseTimestampMs(a.created_at);
    if (createdDiff !== 0) return createdDiff;
    const tasksDiff = (b.tasks_completed ?? 0) - (a.tasks_completed ?? 0);
    if (tasksDiff !== 0) return tasksDiff;
    const handleDiff = normalizeHandle(a.handle).localeCompare(normalizeHandle(b.handle));
    if (handleDiff !== 0) return handleDiff;
    const idxA = typeof a.worker_index === 'number' && Number.isFinite(a.worker_index) ? a.worker_index : Number.MAX_SAFE_INTEGER;
    const idxB = typeof b.worker_index === 'number' && Number.isFinite(b.worker_index) ? b.worker_index : Number.MAX_SAFE_INTEGER;
    if (idxA !== idxB) return idxA - idxB;
    return nodeKey(a).localeCompare(nodeKey(b));
  });
}
