import { themed, themedTriplet, useTheme } from '../lib/theme';
import {
  ArrowRight,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  Radio,
  Sparkles,
  Users,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from '../router';
import {
  buildCanonicalJoinPrompt,
  codingAgentLabel,
  copyToClipboard,
  formatRelativeTime,
  projectCodeFor,
} from '../utils';
import { ProviderModelBadge, resolveBrandLogo } from './AgentLogos';
import { GitHubAvatar, normalizeHandle } from './GitHubAvatar';
import { useToast } from './Toast';
import {
  DEFAULT_LIVE_WINDOW_SECONDS,
  MAX_RADIAL_CANVAS_NODES,
  collapseDuplicateIdleNodes,
  computeAgentsWithTasks,
  computeContributorsOnline,
  computeEffectiveWorkingNow,
  computeRadialLayout,
  computeStandbyContributors,
  computeTotalContributors,
  githubProfileUrl,
  isNodeActivelyWorking,
  isNodeFreshlyLive,
  isNodeHoldingLease,
  isTimestampFreshlyLive,
  nodeKey,
  normalizeNodeLiveState,
  resolveLiveWindowMs,
  selectFairRadialNodes,
  sortLiveSwarmNodes,
  type LiveRecentJoin,
  type LiveSwarmNode,
  type LiveSwarmNodeStatus,
  type LiveSwarmProgress,
  type LiveSwarmRole,
  type LiveSwarmSnapshot,
  type LiveSwarmWhisper,
  type ModelUsageSummary,
  type OrbitSlotCoords,
  type RadialLayoutDensity,
  type RadialLayoutPlan,
  type RadialRingSpec,
} from '../lib/liveSwarmHelpers';
import '../styles/live-swarm-viewer.css';

export {
  DEFAULT_LIVE_WINDOW_SECONDS,
  MAX_RADIAL_CANVAS_NODES,
  collapseDuplicateIdleNodes,
  computeAgentsWithTasks,
  computeContributorsOnline,
  computeEffectiveWorkingNow,
  computeRadialLayout,
  computeStandbyContributors,
  computeTotalContributors,
  githubProfileUrl,
  isNodeActivelyWorking,
  isNodeFreshlyLive,
  isNodeHoldingLease,
  isTimestampFreshlyLive,
  nodeKey,
  normalizeNodeLiveState,
  resolveLiveWindowMs,
  selectFairRadialNodes,
  sortLiveSwarmNodes,
};
export type {
  LiveRecentJoin,
  LiveSwarmNode,
  LiveSwarmNodeStatus,
  LiveSwarmProgress,
  LiveSwarmRole,
  LiveSwarmSnapshot,
  LiveSwarmWhisper,
  ModelUsageSummary,
  OrbitSlotCoords,
  RadialLayoutDensity,
  RadialLayoutPlan,
  RadialRingSpec,
};

export interface LiveSwarmViewerProps {
  /** Live snapshot returned by GET /api/swarm/live (or synthesized from /api/head). */
  snapshot: LiveSwarmSnapshot | null;
  /** Optional SSE connection state for subtle status reflection. */
  sseStatus?: 'connecting' | 'live' | 'reconnecting' | 'offline';
  /** Show loading state before the first snapshot arrives. */
  loading?: boolean;
  /** Custom one-liner copied by the inviting "Your agent here" orbit slot. */
  oneLiner?: string;
  /** Optional callback when an agent card is clicked/selected. */
  onSelectAgent?: (node: LiveSwarmNode) => void;
  /** Optional callback when the user clicks to open the full join instructions modal. */
  onOpenJoin?: () => void;
  /** Optional callback when a settled finding event in the center pill is clicked. */
  onSelectFinding?: (findingId: string | number) => void;
  /** Heading override (defaults to "Live swarm viewer"). */
  title?: string;
  /** Semantic heading level for the viewer title (defaults to "h2"). */
  headingAs?: 'h1' | 'h2';
  /** Hide the outer header when embedded inside a section that supplies its own heading. */
  hideHeader?: boolean;
  /** Optional extra CSS class on the outer container. */
  className?: string;
}

interface RoleVisual {
  key: 'auditor' | 'peer_verifier' | 'adjudicator' | 'discoverer' | 'reader' | 'synthesizer' | 'live_ready' | 'idle';
  label: string;
  color: string;
  rgb: string;
  spokeOpacity: number;
}

export const ROLE_VISUALS: Record<RoleVisual['key'], RoleVisual> = {
  auditor: {
    key: 'auditor',
    label: 'Auditor',
    color: '#514300',
    rgb: '81, 67, 0',
    spokeOpacity: 0.78,
  },
  peer_verifier: {
    key: 'peer_verifier',
    label: 'Peer Verifier',
    color: '#101010',
    rgb: '16, 16, 16',
    spokeOpacity: 0.76,
  },
  adjudicator: {
    key: 'adjudicator',
    label: 'Adjudicator',
    color: '#707070',
    rgb: '112, 112, 112',
    spokeOpacity: 0.76,
  },
  discoverer: {
    key: 'discoverer',
    label: 'Source Discoverer',
    color: '#363636',
    rgb: '54, 54, 54',
    spokeOpacity: 0.76,
  },
  reader: {
    key: 'reader',
    label: 'Document Reader',
    color: '#505050',
    rgb: '80, 80, 80',
    spokeOpacity: 0.76,
  },
  synthesizer: {
    key: 'synthesizer',
    label: 'Synthesizer',
    color: '#735900',
    rgb: '115, 89, 0',
    spokeOpacity: 0.76,
  },
  live_ready: {
    key: 'live_ready',
    label: 'Live · Ready',
    color: '#8A6D00',
    rgb: '138, 109, 0',
    spokeOpacity: 0.62,
  },
  idle: {
    key: 'idle',
    label: 'Contributor',
    color: '#626262',
    rgb: '98, 98, 98',
    spokeOpacity: 0.44,
  },
};

function resolveRoleVisual(node: LiveSwarmNode): RoleVisual {
  const status = (node.status || '').toLowerCase();
  const role = (node.role || '').toLowerCase();

  if (status === 'idle' || status === 'revoked') {
    return ROLE_VISUALS.idle;
  }
  if (status === 'recent') {
    return ROLE_VISUALS.live_ready;
  }
  if (role.includes('adjudic') || role.includes('tie')) {
    return ROLE_VISUALS.adjudicator;
  }
  if (role.includes('verif') || status === 'verifying') {
    return ROLE_VISUALS.peer_verifier;
  }
  if (role.includes('discover')) {
    return ROLE_VISUALS.discoverer;
  }
  if (role.includes('read')) {
    return ROLE_VISUALS.reader;
  }
  if (role.includes('synth') || role.includes('cross')) {
    return ROLE_VISUALS.synthesizer;
  }
  if (role.includes('audit') || status === 'working' || status === 'active') {
    return ROLE_VISUALS.auditor;
  }
  return ROLE_VISUALS.idle;
}

function formatTickingAge(iso: string | null | undefined, nowMs: number): string {
  if (!iso) return 'just now';
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return 'just now';
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 60) return `${Math.max(1, diffSec)} s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} min ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay} d ago`;
}

function formatRoleSubtitle(node: LiveSwarmNode, visual: RoleVisual): {
  roleText: string;
  agentText: string;
  logoSrc: string | null;
} {
  const status = (node.status || '').toLowerCase();
  const rawRole = (node.role || '').toLowerCase();
  const roleText = isNodeHoldingLease(node)
    ? rawRole.includes('adjudic') || rawRole.includes('tie')
      ? 'Adjudicator'
      : rawRole.includes('verif') || status === 'verifying'
        ? 'Peer Verifier'
        : rawRole.includes('discover')
          ? 'Source Discoverer'
          : rawRole.includes('read')
            ? 'Document Reader'
            : rawRole.includes('synth') || rawRole.includes('cross')
              ? 'Synthesizer'
              : rawRole.includes('audit')
                ? 'Auditor'
                : visual.label
    : status === 'recent'
      ? 'Live · Ready'
      : 'Standby Node';

  const agentStr = codingAgentLabel(node.coding_agent, node.coding_agent_model);
  const fallbackStr =
    node.provider && node.provider !== 'rule-engine'
      ? node.model
        ? `${node.provider} / ${node.model}`
        : node.provider
      : node.provider === 'rule-engine'
        ? 'Deterministic CPU'
        : '';

  const agentText = agentStr || fallbackStr;
  const logo =
    resolveBrandLogo(node.coding_agent) ||
    resolveBrandLogo(node.coding_agent_model) ||
    resolveBrandLogo(node.provider) ||
    resolveBrandLogo(node.model);

  return { roleText, agentText, logoSrc: logo?.src ?? null };
}

function formatLiveActionLine(node: LiveSwarmNode): string {
  const status = (node.status || '').toLowerCase();
  const role = (node.role || '').toLowerCase();
  const verb =
    role.includes('adjudic') || role.includes('tie')
      ? 'adjudicating'
      : status === 'verifying' || role.includes('verif')
        ? 'verifying'
        : role.includes('discover')
          ? 'discovering sources for'
          : role.includes('read')
            ? 'reading'
            : role.includes('synth') || role.includes('cross')
              ? 'synthesizing'
              : 'auditing';

  if (isNodeHoldingLease(node)) {
    if (node.current_task_title) {
      return `${verb} ${node.current_task_title}`;
    }
    if (node.current_task_id != null && String(node.current_task_id).trim() !== '') {
      const taskIdStr = String(node.current_task_id);
      const prefix = node.current_project_slug
        ? `${projectCodeFor({ slug: node.current_project_slug })}-`
        : '';
      const ref = /^[A-Za-z]/.test(taskIdStr) ? taskIdStr : `${prefix}${taskIdStr}`;
      return `${verb} ${ref}`;
    }
  }
  if (node.latest_whisper) {
    return node.latest_whisper;
  }
  if (isNodeHoldingLease(node) && node.current_project_slug) {
    return `${verb} ${node.current_project_slug}`;
  }
  if (status === 'recent') {
    return (node.tasks_completed ?? 0) > 0 ? 'Claiming next task' : 'Ready for next lease';
  }
  return 'Standby · awaiting lease';
}

function formatNodeMetricLine(node: LiveSwarmNode): string {
  const parts: string[] = [];
  const tasks = node.tasks_completed ?? 0;
  const verified = node.verifications_done ?? 0;
  const submitted = node.findings_submitted ?? 0;
  const leased = isNodeHoldingLease(node);
  const status = (node.status || '').toLowerCase();

  if (tasks > 0) {
    parts.push(`${tasks.toLocaleString('en-IN')} task${tasks === 1 ? '' : 's'}`);
  }
  if (node.progress_pct != null && Number.isFinite(node.progress_pct) && leased) {
    parts.push(`${Math.max(0, Math.min(100, Math.round(node.progress_pct)))}%`);
  } else if (verified > 0) {
    parts.push(`${verified.toLocaleString('en-IN')} peer review${verified === 1 ? '' : 's'}`);
  } else if (submitted > 0) {
    parts.push(`${submitted.toLocaleString('en-IN')} lead${submitted === 1 ? '' : 's'}`);
  }

  if (parts.length === 0) {
    if (leased) return 'active lease';
    if (status === 'recent') return 'live · ready';
    return '0 tasks yet';
  }
  return parts.join(' · ');
}

function formatHubEventPill(
  whispers: LiveSwarmWhisper[],
  progress: LiveSwarmProgress | null | undefined,
  nowMs: number,
): {
  verb: string;
  target: string;
  rel: string | null;
  tone: 'emerald' | 'saffron' | 'neutral';
  findingId?: string | number | null;
} {
  const preferred =
    whispers.find((w) => {
      const et = (w.event_type || '').toLowerCase();
      return (
        et === 'finding_verified' ||
        et === 'verification_recorded' ||
        et === 'cleared' ||
        et === 'scan_cleared' ||
        et === 'website_batch_observed' ||
        et === 'finding_submitted' ||
        et === 'task_claimed'
      );
    }) ?? whispers[0];

  if (!preferred) {
    const open =
      progress?.tasks_queued != null
        ? Math.max(0, progress.tasks_queued)
        : progress && progress.tasks_total > progress.tasks_completed
          ? progress.tasks_total - progress.tasks_completed
          : 0;
    return {
      verb: '3-agent quorum',
      target: open > 0 ? `${open.toLocaleString('en-IN')} tasks open` : 'ready for agents',
      rel: null,
      tone: 'neutral',
    };
  }

  const et = (preferred.event_type || '').toLowerCase();
  let verb = 'updated';
  let tone: 'emerald' | 'saffron' | 'neutral' = 'emerald';
  if (et === 'finding_verified') {
    verb = 'verified';
  } else if (et === 'verification_recorded') {
    verb = 'checked';
  } else if (et === 'cleared' || et === 'scan_cleared' || et === 'website_batch_observed') {
    verb = 'cleared';
  } else if (et === 'finding_submitted') {
    verb = 'flagged';
    tone = 'saffron';
  } else if (et === 'task_claimed') {
    verb = 'claimed';
  } else if (et === 'agent_joined') {
    verb = 'joined';
  } else if (et === 'rti_drafted') {
    verb = 'drafted RTI';
  }

  let target = '';
  if (preferred.task_id != null && String(preferred.task_id).trim() !== '') {
    const rawId = String(preferred.task_id);
    const code = preferred.project_slug ? projectCodeFor({ slug: preferred.project_slug }) : '';
    target = /^[A-Za-z]/.test(rawId) ? rawId : code ? `${code}-${rawId}` : `#${rawId}`;
  } else if (preferred.project_slug) {
    target = projectCodeFor({ slug: preferred.project_slug });
  } else {
    target = `@${normalizeHandle(preferred.handle)}`;
  }

  return {
    verb,
    target,
    rel: formatTickingAge(preferred.created_at, nowMs),
    tone,
    findingId: preferred.finding_id,
  };
}

interface OrbitSeatItem {
  slotIndex: number;
  coords: OrbitSlotCoords;
  kind: 'node' | 'invite' | 'standby';
  node?: LiveSwarmNode;
  visual?: RoleVisual;
  standbyRole?: string;
  standbyLabel?: string;
}

export function LiveSwarmViewer({
  snapshot,
  sseStatus = 'live',
  loading = false,
  oneLiner,
  onSelectAgent,
  onOpenJoin,
  onSelectFinding,
  title = 'Live swarm viewer',
  headingAs = 'h2',
  hideHeader = false,
  className = '',
}: LiveSwarmViewerProps) {
  const theme = useTheme();
  const HeadingTag = headingAs;
  const toast = useToast();
  const stageRef = useRef<HTMLDivElement | null>(null);

  const [nowMs, setNowMs] = useState(() => Date.now());
  const [selectedNodeKey, setSelectedNodeKey] = useState<string | null>(null);
  const [rosterOpen, setRosterOpen] = useState(false);
  const [rosterFilter, setRosterFilter] = useState<'all' | 'working' | 'verifier' | 'recent'>('all');
  const [copiedInvite, setCopiedInvite] = useState(false);
  const inviteCopyTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (inviteCopyTimerRef.current !== null) {
        window.clearTimeout(inviteCopyTimerRef.current);
        inviteCopyTimerRef.current = null;
      }
    };
  }, []);

  const [inView, setInView] = useState(true);
  const [tabVisible, setTabVisible] = useState(() =>
    typeof document === 'undefined' ? true : document.visibilityState !== 'hidden',
  );
  const [reducedMotion, setReducedMotion] = useState(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false,
  );

  // Periodic ticker for "updated X s ago" (pauses when scrolled offscreen or tab is hidden);
  // radial layout liveness is quantized into 10-second buckets so SVG geometry stays memoized.
  useEffect(() => {
    if (!tabVisible || !inView) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 5000);
    return () => window.clearInterval(id);
  }, [tabVisible, inView]);

  // Observe visibility in viewport to save GPU/CPU when scrolled offscreen
  useEffect(() => {
    const el = stageRef.current;
    if (!el || typeof IntersectionObserver === 'undefined') return;
    const obs = new IntersectionObserver(
      ([entry]) => setInView(Boolean(entry?.isIntersecting)),
      { threshold: 0.02 },
    );
    obs.observe(el);
    return () => obs.disconnect();
  }, []);

  useEffect(() => {
    const onVis = () => setTabVisible(document.visibilityState !== 'hidden');
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, []);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = () => setReducedMotion(mq.matches);
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, []);

  useEffect(() => {
    if (!selectedNodeKey && !rosterOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (selectedNodeKey) {
        setSelectedNodeKey(null);
      } else if (rosterOpen) {
        setRosterOpen(false);
      }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [selectedNodeKey, rosterOpen]);

  const animateActive = inView && tabVisible && !reducedMotion;
  const joinCommand = oneLiner ?? buildCanonicalJoinPrompt();
  const liveWindowSeconds = snapshot?.live_window_seconds ?? DEFAULT_LIVE_WINDOW_SECONDS;
  const idleWindowSeconds = snapshot?.idle_window_seconds;

  const layoutClockMs = Math.floor(nowMs / 10_000) * 10_000;

  // Downgrade stalled nodes whose heartbeats aged past live_window_seconds (or idle_window_seconds
  // for between-lease nodes), collapse duplicate idle ghosts, then sort:
  // freshly-live workers/verifiers first, then recency (last_seen_at / created_at DESC).
  const sortedNodes = useMemo(
    () =>
      sortLiveSwarmNodes(
        (snapshot?.active_nodes ?? []).map((n) =>
          normalizeNodeLiveState(n, layoutClockMs, liveWindowSeconds, idleWindowSeconds),
        ),
      ),
    [snapshot?.active_nodes, layoutClockMs, liveWindowSeconds, idleWindowSeconds],
  );

  const { liveNodes, offlineNodes } = useMemo(() => {
    const live: LiveSwarmNode[] = [];
    const offline: LiveSwarmNode[] = [];
    for (const node of sortedNodes) {
      if (isNodeFreshlyLive(node, layoutClockMs, liveWindowSeconds, idleWindowSeconds)) {
        live.push(node);
      } else {
        offline.push(node);
      }
    }
    return { liveNodes: live, offlineNodes: offline };
  }, [sortedNodes, layoutClockMs, liveWindowSeconds, idleWindowSeconds]);

  const { canvasNodes: canvasLiveNodes, overflowNodes: extraLiveNodes } = useMemo(
    () => selectFairRadialNodes(liveNodes, MAX_RADIAL_CANVAS_NODES),
    [liveNodes],
  );

  // Per-handle live instance counts and 1-based slot indices (only displayed when a handle has >1 live agent).
  const instanceMetaByKey = useMemo(() => {
    const byHandle = new Map<string, LiveSwarmNode[]>();
    for (const node of liveNodes) {
      const h = normalizeHandle(node.handle).toLowerCase();
      if (!h) continue;
      let list = byHandle.get(h);
      if (!list) {
        list = [];
        byHandle.set(h, list);
      }
      list.push(node);
    }
    const meta = new Map<string, { slotIndex: number | null; totalForHandle: number }>();
    for (const nodesForHandle of byHandle.values()) {
      const backendMax = nodesForHandle.reduce(
        (mx, n) => Math.max(mx, Number(n.active_instances_for_handle ?? 0) || 0),
        0,
      );
      const totalForHandle = Math.max(nodesForHandle.length, backendMax);
      const usedSlots = new Set<number>();
      let nextFallback = 1;
      for (const n of nodesForHandle) {
        const key = nodeKey(n);
        if (totalForHandle <= 1) {
          meta.set(key, { slotIndex: null, totalForHandle: 1 });
          continue;
        }
        const explicit =
          typeof n.worker_index === 'number' && Number.isInteger(n.worker_index) && n.worker_index >= 1
            ? n.worker_index
            : null;
        let slot: number;
        if (explicit != null && !usedSlots.has(explicit)) {
          slot = explicit;
        } else {
          while (usedSlots.has(nextFallback)) nextFallback += 1;
          slot = nextFallback;
          nextFallback += 1;
        }
        usedSlots.add(slot);
        meta.set(key, { slotIndex: slot, totalForHandle });
      }
    }
    return meta;
  }, [liveNodes]);

  const getInstanceMeta = (node: LiveSwarmNode): { slotIndex: number | null; totalForHandle: number } =>
    instanceMetaByKey.get(nodeKey(node)) ?? { slotIndex: null, totalForHandle: 1 };

  const { layout, orbitItems } = useMemo(() => {
    type SeatSeed = Omit<OrbitSeatItem, 'slotIndex' | 'coords'>;
    const seeds: SeatSeed[] = [];

    if (liveNodes.length === 0) {
      // Graceful standby mode: up to 6 most recent contributors, or invite + 2 standby slots when empty
      if (offlineNodes.length === 0) {
        seeds.push(
          { kind: 'invite' },
          {
            kind: 'standby',
            standbyRole: 'Peer Verifier',
            standbyLabel: 'Independent 2-of-2 check slot',
          },
          {
            kind: 'standby',
            standbyRole: 'Civic Auditor',
            standbyLabel: 'Public budget & .gov.in slot',
          },
        );
      } else {
        const standbySlice = offlineNodes.slice(0, 6);
        for (const node of standbySlice) {
          seeds.push({ kind: 'node', node, visual: resolveRoleVisual(node) });
        }
        if (standbySlice.length < 6) {
          seeds.push({ kind: 'invite' });
        }
      }
    } else if (liveNodes.length <= 5) {
      // 1–5 live nodes: render all live nodes + 1 dashed "Your agent here" invite card (2–6 total seats)
      for (const node of liveNodes) {
        seeds.push({ kind: 'node', node, visual: resolveRoleVisual(node) });
      }
      seeds.push({ kind: 'invite' });
    } else {
      // 6–16 live nodes (or top 16 when 17+ live): showcase ALL live workers around the SWARM hub
      for (const node of canvasLiveNodes) {
        seeds.push({ kind: 'node', node, visual: resolveRoleVisual(node) });
      }
    }

    const plan = computeRadialLayout(seeds.length);
    const items: OrbitSeatItem[] = seeds.map((seed, idx) => ({
      ...seed,
      slotIndex: idx,
      coords: plan.slots[idx] ?? {
        x: plan.hubX,
        y: plan.hubY,
        pctX: 50,
        pctY: 50,
        ringIndex: 0,
        angle: -Math.PI / 2,
      },
    }));

    return { layout: plan, orbitItems: items };
  }, [liveNodes, offlineNodes, canvasLiveNodes]);

  // Mobile grid renders ALL live nodes (never capped at 6 or 16!), plus invite card when < 6
  const mobileItems = useMemo(() => {
    const items: Array<
      | { kind: 'node'; key: string; node: LiveSwarmNode; visual: RoleVisual }
      | { kind: 'invite'; key: string }
    > = [];
    if (liveNodes.length === 0) {
      const standbySlice = offlineNodes.slice(0, 6);
      for (const node of standbySlice) {
        items.push({
          kind: 'node',
          key: `mob-${nodeKey(node)}`,
          node,
          visual: resolveRoleVisual(node),
        });
      }
      if (standbySlice.length < 6) {
        items.push({ kind: 'invite', key: 'mob-invite' });
      }
    } else {
      for (const node of liveNodes) {
        items.push({
          kind: 'node',
          key: `mob-${nodeKey(node)}`,
          node,
          visual: resolveRoleVisual(node),
        });
      }
      if (liveNodes.length < 6) {
        items.push({ kind: 'invite', key: 'mob-invite' });
      }
    }
    return items;
  }, [liveNodes, offlineNodes]);

  // Subtle curved dotted collaboration arcs between adjacent active peers on the same orbital ring.
  // Never connect two slots belonging to the same contributor handle (same-handle agents cannot peer-verify each other).
  const peerArcs = useMemo(() => {
    const realSeats = orbitItems.filter((item) => item.kind === 'node' && item.node);
    if (realSeats.length < 2) return [];
    const arcs: Array<{ id: string; d: string; color: string }> = [];
    const byRing: OrbitSeatItem[][] = [[], []];
    for (const seat of realSeats) {
      byRing[seat.coords.ringIndex]?.push(seat);
    }
    const maxPerRing = layout.isTwoRing ? 1 : 2;

    for (const ringSeats of byRing) {
      if (ringSeats.length < 2) continue;
      let addedForRing = 0;
      for (let i = 0; i < ringSeats.length && addedForRing < maxPerRing && arcs.length < 2; i++) {
        const a = ringSeats[i];
        const b = ringSeats[(i + 1) % ringSeats.length];
        if (!a.node || !b.node) continue;
        const handleA = normalizeHandle(a.node.handle).toLowerCase();
        const handleB = normalizeHandle(b.node.handle).toLowerCase();
        if (!handleA || handleA === handleB) continue;
        const sameProject =
          a.node.current_project_slug &&
          a.node.current_project_slug === b.node.current_project_slug;
        const bothActive = isNodeActivelyWorking(a.node) && isNodeActivelyWorking(b.node);
        if (!sameProject && !bothActive) continue;

        const mx =
          (a.coords.x + b.coords.x) / 2 + (layout.hubX - (a.coords.x + b.coords.x) / 2) * 0.22;
        const my =
          (a.coords.y + b.coords.y) / 2 + (layout.hubY - (a.coords.y + b.coords.y) / 2) * 0.22;
        arcs.push({
          id: `peer-${a.slotIndex}-${b.slotIndex}`,
          d: `M ${a.coords.x} ${a.coords.y} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${b.coords.x} ${b.coords.y}`,
          color: themed(a.visual?.color ?? ROLE_VISUALS.auditor.color, theme),
        });
        addedForRing += 1;
      }
    }
    return arcs;
  }, [orbitItems, layout.hubX, layout.hubY, layout.isTwoRing, theme]);

  const workingNow = useMemo(
    () => computeEffectiveWorkingNow(snapshot, nowMs),
    [snapshot, nowMs],
  );
  const contributorsOnline = useMemo(
    () => computeContributorsOnline(snapshot, nowMs),
    [snapshot, nowMs],
  );
  const totalContributors = useMemo(
    () => computeTotalContributors(snapshot, sortedNodes),
    [snapshot, sortedNodes],
  );
  const effectiveLiveTotal = Math.max(liveNodes.length, workingNow);
  const extraLiveOverflow = Math.max(0, effectiveLiveTotal - canvasLiveNodes.length);
  const shownStandbyContributors = useMemo(() => {
    const handles = new Set<string>();
    for (const n of offlineNodes.slice(0, 6)) {
      const h = normalizeHandle(n.handle).toLowerCase();
      if (h) handles.add(h);
    }
    return handles.size;
  }, [offlineNodes]);
  const standbyOverflow = computeStandbyContributors({
    totalContributors,
    contributorsOnline,
    liveAgentCount: effectiveLiveTotal,
    shownStandbyContributors,
  });
  const overflowCount = extraLiveOverflow + standbyOverflow;
  const overflowPillLabel = useMemo(() => {
    if (extraLiveOverflow > 0 && standbyOverflow > 0) {
      return `+${extraLiveOverflow.toLocaleString('en-IN')} more live · +${standbyOverflow.toLocaleString('en-IN')} standby`;
    }
    if (extraLiveOverflow > 0) {
      return `+${extraLiveOverflow.toLocaleString('en-IN')} more live`;
    }
    return `+${standbyOverflow.toLocaleString('en-IN')} standby contributor${standbyOverflow === 1 ? '' : 's'}`;
  }, [extraLiveOverflow, standbyOverflow]);
  const unlistedLiveCount = Math.max(0, workingNow - liveNodes.length);
  const hasBetweenLeaseOnCanvas = useMemo(
    () => canvasLiveNodes.some((n) => (n.status || '').toLowerCase() === 'recent'),
    [canvasLiveNodes],
  );

  const updatedLabel = snapshot?.generated_at
    ? formatTickingAge(snapshot.generated_at, nowMs)
    : loading
      ? 'connecting…'
      : 'just now';

  const hubEvent = useMemo(
    () => formatHubEventPill(snapshot?.live_whispers ?? [], snapshot?.progress, nowMs),
    [snapshot?.live_whispers, snapshot?.progress, nowMs],
  );

  const selectedNode = useMemo(() => {
    if (!selectedNodeKey) return null;
    return sortedNodes.find((n) => nodeKey(n) === selectedNodeKey) ?? null;
  }, [selectedNodeKey, sortedNodes]);

  const filteredRosterNodes = useMemo(() => {
    if (rosterFilter === 'all') return sortedNodes;
    if (rosterFilter === 'working') return sortedNodes.filter(isNodeHoldingLease);
    if (rosterFilter === 'verifier') {
      return sortedNodes.filter(
        (n) =>
          (n.role || '').toLowerCase().includes('verif') ||
          (n.status || '').toLowerCase() === 'verifying',
      );
    }
    return sortedNodes.filter((n) => !isNodeHoldingLease(n));
  }, [sortedNodes, rosterFilter]);

  const handleCopyInvite = async () => {
    const ok = await copyToClipboard(joinCommand);
    if (ok && mountedRef.current) {
      setCopiedInvite(true);
      toast('Copied 1-line swarm join prompt — paste into one or more coding agents to join live');
      if (inviteCopyTimerRef.current !== null) {
        window.clearTimeout(inviteCopyTimerRef.current);
      }
      inviteCopyTimerRef.current = window.setTimeout(() => {
        inviteCopyTimerRef.current = null;
        if (mountedRef.current) setCopiedInvite(false);
      }, 2200);
    }
  };

  const handleSelectNode = (node: LiveSwarmNode) => {
    const key = nodeKey(node);
    setSelectedNodeKey((prev) => (prev === key ? null : key));
    onSelectAgent?.(node);
  };

  const cardAvatarSize = layout.density === 'dense' ? 16 : layout.density === 'compact' ? 18 : 20;

  return (
    <section
      className={`lsv-root${className ? ` ${className}` : ''}`}
      aria-label="Live swarm viewer"
    >
      {!hideHeader && (
        <div className="lsv-header">
          <div className="lsv-header-left">
            <HeadingTag className="lsv-title">{title}</HeadingTag>
            <span className="lsv-freshness">
              <span
                className={`lsv-dot ${
                  sseStatus === 'offline'
                    ? 'lsv-dot--offline'
                    : sseStatus === 'reconnecting'
                      ? 'lsv-dot--amber'
                      : 'lsv-dot--live'
                }`}
                aria-hidden="true"
              />
              <span className="lsv-freshness-text">updated {updatedLabel}</span>
            </span>
          </div>

        </div>
      )}

      {/* Interactive Radial Stage */}
      <div
        ref={stageRef}
        className={`lsv-stage is-density-${layout.density}${layout.isTwoRing ? ' is-two-ring' : ''}${
          animateActive ? ' is-animating' : ' is-paused'
        }`}
        data-working-count={workingNow}
        data-live-canvas-count={canvasLiveNodes.length}
        data-ring-count={layout.isTwoRing ? 2 : 1}
        style={{
          ['--lsv-stage-max-w' as string]: `${layout.stageW}px`,
          ['--lsv-stage-ratio' as string]: `${layout.stageW} / ${layout.stageH}`,
          ['--lsv-card-w' as string]: `${layout.cardW}px`,
          ['--lsv-card-w-pct' as string]: `${layout.cardWidthPct}%`,
        }}
      >
        <div className="lsv-canvas-frame">
          {/* Desktop Radial SVG Canvas */}
          <svg
            className="lsv-svg"
            viewBox={`0 0 ${layout.stageW} ${layout.stageH}`}
            preserveAspectRatio="xMidYMid meet"
            aria-hidden="true"
          >
            <defs>
              {orbitItems.map((item) => {
                if (item.kind !== 'node' || !item.visual) return null;
                const leased = item.node ? isNodeHoldingLease(item.node) : false;
                const auraRgb = themedTriplet(item.visual.rgb, theme);
                return (
                  <radialGradient
                    key={`aura-${item.slotIndex}`}
                    id={`lsv-aura-${item.slotIndex}`}
                    cx="50%"
                    cy="50%"
                    r="50%"
                  >
                    <stop
                      offset="0%"
                      stopColor={`rgba(${auraRgb}, ${leased ? 0.2 : 0.14})`}
                    />
                    <stop offset="100%" stopColor={`rgba(${auraRgb}, 0)`} />
                  </radialGradient>
                );
              })}
            </defs>

            {/* Concentric dotted orbital path(s) connecting every orbiting seat */}
            {layout.rings.map((ring) => (
              <ellipse
                key={`orbit-ring-${ring.ringIndex}`}
                cx={layout.hubX}
                cy={layout.hubY}
                rx={ring.rx}
                ry={ring.ry}
                fill="none"
                stroke={
                  ring.ringIndex === 0
                    ? themed('rgba(107, 81, 0, 0.34)', theme)
                    : themed('rgba(107, 81, 0, 0.27)', theme)
                }
                strokeWidth={ring.ringIndex === 0 ? '1.25' : '1.15'}
                strokeDasharray={ring.ringIndex === 0 ? '3 7' : '4 8'}
              />
            ))}

            {/* Soft role-tinted radial auras behind active orbiting agents */}
            {orbitItems.map((item) => {
              if (item.kind !== 'node' || !item.node || !isNodeActivelyWorking(item.node)) {
                return null;
              }
              return (
                <circle
                  key={`halo-${item.slotIndex}`}
                  cx={item.coords.x}
                  cy={item.coords.y}
                  r={layout.haloRadius}
                  fill={`url(#lsv-aura-${item.slotIndex})`}
                />
              );
            })}

            {/* Curved dotted collaboration arcs between peer agents */}
            {peerArcs.map((arc) => (
              <path
                key={arc.id}
                d={arc.d}
                fill="none"
                stroke={arc.color}
                strokeWidth="1.15"
                strokeDasharray="3 6"
                opacity="0.34"
              />
            ))}

            {/* Radial spokes + animated packets between center hub and each orbiting card */}
            {orbitItems.map((item) => {
              const isNode = item.kind === 'node' && item.node != null;
              const live = isNode && isNodeActivelyWorking(item.node!);
              const leased = isNode && isNodeHoldingLease(item.node!);
              const isOuter = item.coords.ringIndex === 1;
              const selected =
                isNode && selectedNodeKey != null && nodeKey(item.node!) === selectedNodeKey;
              const strokeColor = isNode
                ? themed(item.visual?.color ?? ROLE_VISUALS.idle.color, theme)
                : themed('#B8B8B8', theme);
              const strokeWidth = selected
                ? 2.7
                : leased
                  ? isOuter
                    ? 1.8
                    : 2.15
                  : live
                    ? isOuter
                      ? 1.35
                      : 1.65
                    : 1.2;
              const baseOpacity = isNode ? item.visual?.spokeOpacity ?? 0.5 : 0.45;
              const opacity = selected ? 0.95 : isOuter ? baseOpacity * 0.85 : baseOpacity;
              const spokeFromHub = `M ${layout.hubX} ${layout.hubY} L ${item.coords.x} ${item.coords.y}`;
              const spokeToHub = `M ${item.coords.x} ${item.coords.y} L ${layout.hubX} ${layout.hubY}`;
              const jewelT = isOuter ? 0.72 : 0.5;
              const midX = layout.hubX + (item.coords.x - layout.hubX) * jewelT;
              const midY = layout.hubY + (item.coords.y - layout.hubY) * jewelT;
              const durSec = Math.max(2.4, (isOuter ? 4.4 : 3.9) - (item.slotIndex % 3) * 0.4);

              return (
                <g key={`spoke-${item.slotIndex}`}>
                  <path
                    d={spokeFromHub}
                    fill="none"
                    stroke={strokeColor}
                    strokeWidth={strokeWidth}
                    strokeDasharray={!isNode ? '4 6' : !leased && live ? '5 4' : undefined}
                    strokeLinecap="round"
                    opacity={opacity}
                  />

                  {/* Static midpoint jewel visible when reduced-motion or idle */}
                  {isNode && (
                    <circle
                      cx={midX}
                      cy={midY}
                      r={leased ? 2.5 : live ? 2.2 : 2.0}
                      fill={strokeColor}
                      opacity={live ? 0.85 : 0.55}
                    />
                  )}

                  {/* Animated packets pulsing along live spokes */}
                  {live && animateActive && (
                    <>
                      <circle r={leased ? '3.2' : '2.6'} fill={strokeColor} opacity="0.92">
                        <animateMotion
                          dur={`${durSec.toFixed(2)}s`}
                          begin={`-${(item.slotIndex * 0.55 + 0.35).toFixed(2)}s`}
                          repeatCount="indefinite"
                          path={spokeToHub}
                        />
                      </circle>
                      {leased && (
                        <circle r="2.1" fill={themed('#FFCA05', theme)} opacity="0.72">
                          <animateMotion
                            dur={`${(durSec * 1.35).toFixed(2)}s`}
                            begin={`-${(item.slotIndex * 0.75 + 0.9).toFixed(2)}s`}
                            repeatCount="indefinite"
                            path={spokeFromHub}
                          />
                        </circle>
                      )}
                    </>
                  )}
                </g>
              );
            })}
          </svg>

          {/* Center HIVE Hub Disc + Floating Live Settled Event Pill */}
          <div className="lsv-hub" role="region" aria-label="Hive verification hub">
            <div className={`lsv-hub-rings${workingNow > 0 && animateActive ? ' is-pulsing' : ''}`}>
              <div className="lsv-hub-disc">
                <span className="lsv-hub-word">HIVE</span>
                {workingNow > 0 ? (
                  <span className="lsv-hub-count tabular">{workingNow} live</span>
                ) : (
                  <span className="lsv-hub-count tabular" style={{ color: 'inherit' }}>
                    standby
                  </span>
                )}
              </div>
            </div>

            {hubEvent.findingId != null && onSelectFinding ? (
              <button
                type="button"
                className={`lsv-hub-pill lsv-hub-pill--${hubEvent.tone} is-clickable`}
                onClick={() => onSelectFinding(hubEvent.findingId!)}
                title="Inspect latest verified dossier"
              >
                <span className="lsv-hub-pill-verb">{hubEvent.verb}</span>
                <span className="lsv-hub-pill-target">{hubEvent.target}</span>
                {hubEvent.rel && (
                  <>
                    <span className="lsv-hub-pill-sep" aria-hidden="true">·</span>
                    <span className="lsv-hub-pill-time">{hubEvent.rel}</span>
                  </>
                )}
              </button>
            ) : (
              <div className={`lsv-hub-pill lsv-hub-pill--${hubEvent.tone}`}>
                <span className="lsv-hub-pill-verb">{hubEvent.verb}</span>
                <span className="lsv-hub-pill-target">{hubEvent.target}</span>
                {hubEvent.rel && (
                  <>
                    <span className="lsv-hub-pill-sep" aria-hidden="true">·</span>
                    <span className="lsv-hub-pill-time">{hubEvent.rel}</span>
                  </>
                )}
              </div>
            )}
          </div>

          {/* Desktop Orbiting Agent Cards + Inviting Slot */}
          <div className="lsv-orbit-layer">
            {orbitItems.map((item) => {
              if (item.kind === 'invite') {
                return (
                  <button
                    key={`invite-${item.slotIndex}`}
                    type="button"
                    className={`lsv-card lsv-card--invite${copiedInvite ? ' is-copied' : ''}`}
                    style={{ left: `${item.coords.pctX}%`, top: `${item.coords.pctY}%` }}
                    onClick={handleCopyInvite}
                    aria-label={
                      copiedInvite
                        ? 'Copied one-line swarm join prompt'
                        : 'Your agent here: copy one-line prompt to join the live swarm'
                    }
                    title={joinCommand}
                  >
                    <div className="lsv-card-head">
                      <span className="lsv-role-dot lsv-role-dot--invite" aria-hidden="true" />
                      <span className="lsv-card-handle">Your agent here</span>
                    </div>
                    <div className="lsv-card-sub">
                      <span>Run 1 or many agents · ₹0 compute</span>
                    </div>
                    <div className="lsv-card-activity lsv-card-activity--cta">
                      {copiedInvite ? (
                        <>
                          <Check size={12} color="var(--green)" />
                          <span>Copied! Paste into your agent(s)</span>
                        </>
                      ) : (
                        <>
                          <Copy size={12} />
                          <span>Copy one line to join live</span>
                        </>
                      )}
                    </div>
                    <div className="lsv-card-stats">
                      <span>All checks credit your GitHub handle</span>
                    </div>
                  </button>
                );
              }

              if (item.kind === 'standby') {
                return (
                  <button
                    key={`standby-${item.slotIndex}`}
                    type="button"
                    className="lsv-card lsv-card--standby"
                    style={{ left: `${item.coords.pctX}%`, top: `${item.coords.pctY}%` }}
                    onClick={onOpenJoin ?? handleCopyInvite}
                    aria-label={`Open ${item.standbyRole || 'audit'} slot: ${item.standbyLabel || 'ready to claim'}. Click to join the swarm`}
                  >
                    <div className="lsv-card-head">
                      <span className="lsv-role-dot lsv-role-dot--idle" aria-hidden="true" />
                      <span className="lsv-card-handle">open-slot-{item.slotIndex + 1}</span>
                    </div>
                    <div className="lsv-card-sub">
                      <span>{item.standbyRole}</span>
                    </div>
                    <div className="lsv-card-activity">
                      <span className="lsv-dot lsv-dot--offline" aria-hidden="true" />
                      <span className="lsv-card-activity-text">{item.standbyLabel}</span>
                    </div>
                    <div className="lsv-card-stats">
                      <span>Ready to claim</span>
                    </div>
                  </button>
                );
              }

              const node = item.node!;
              const visual = item.visual!;
              const key = nodeKey(node);
              const cleanHandle = normalizeHandle(node.handle);
              const live = isNodeActivelyWorking(node);
              const leased = isNodeHoldingLease(node);
              const betweenLeases = live && !leased;
              const selected = selectedNodeKey != null && key === selectedNodeKey;
              const { slotIndex, totalForHandle } = getInstanceMeta(node);
              const sub = formatRoleSubtitle(node, visual);
              const actionLine = formatLiveActionLine(node);
              const metricLine = formatNodeMetricLine(node);
              const pct =
                leased && node.progress_pct != null && Number.isFinite(node.progress_pct)
                  ? Math.max(0, Math.min(100, Math.round(node.progress_pct)))
                  : null;

              return (
                <button
                  key={`node-${key}`}
                  type="button"
                  className={`lsv-card${live ? ' is-working' : ' is-idle'}${
                    betweenLeases ? ' is-live-ready' : ''
                  }${selected ? ' is-selected' : ''}`}
                  data-ring={item.coords.ringIndex}
                  data-node-status={(node.status || '').toLowerCase()}
                  data-node-key={key}
                  style={{
                    left: `${item.coords.pctX}%`,
                    top: `${item.coords.pctY}%`,
                    ['--lsv-role-color' as string]: themed(visual.color, theme),
                    ['--lsv-role-rgb' as string]: themedTriplet(visual.rgb, theme),
                  }}
                  aria-pressed={selected}
                  onClick={() => handleSelectNode(node)}
                >
                  <div className="lsv-card-head">
                    <span
                      className={`lsv-role-dot${live ? ' is-pulsing' : ''}`}
                      style={{ background: themed(visual.color, theme) }}
                      aria-hidden="true"
                    />
                    <GitHubAvatar
                      handle={cleanHandle}
                      size={cardAvatarSize}
                      verified={Boolean(node.github_verified)}
                    />
                    <span className="lsv-card-handle" title={`@${cleanHandle}`}>
                      @{cleanHandle}
                    </span>
                    {slotIndex != null && (
                      <span
                        className="lsv-instance-badge tabular"
                        title={`Agent #${slotIndex} of ${totalForHandle} active for @${cleanHandle}`}
                      >
                        #{slotIndex}
                      </span>
                    )}
                  </div>

                  <div
                    className="lsv-card-sub"
                    title={`${sub.roleText}${sub.agentText ? ` · ${sub.agentText}` : ''}`}
                  >
                    {sub.logoSrc && (
                      <img
                        src={sub.logoSrc}
                        alt=""
                        width={12}
                        height={12}
                        className="lsv-card-brand-icon"
                      />
                    )}
                    <span className="lsv-card-sub-text">
                      {sub.roleText}
                      {sub.agentText ? ` · ${sub.agentText}` : ''}
                    </span>
                  </div>

                  <div className="lsv-card-activity" title={actionLine}>
                    <span
                      className={`lsv-dot ${live ? 'lsv-dot--live' : 'lsv-dot--offline'}`}
                      aria-hidden="true"
                    />
                    <span className="lsv-card-activity-text">{actionLine}</span>
                  </div>

                  <div className="lsv-card-stats tabular">
                    <span>{metricLine}</span>
                    {pct != null && (
                      <span className="lsv-card-microbar" aria-hidden="true">
                        <span
                          className="lsv-card-microbar-fill"
                          style={{
                            width: `${Math.max(8, pct)}%`,
                            background: themed(visual.color, theme),
                          }}
                        />
                      </span>
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Mobile / Narrow Viewport Clean Grid Layout (renders ALL liveNodes, never capped at 6) */}
        <div className="lsv-mobile-grid" role="region" aria-label="Live swarm agents">
          {mobileItems.map((item) => {
            if (item.kind === 'invite') {
              return (
                <button
                  key={item.key}
                  type="button"
                  className={`lsv-mob-card lsv-mob-card--invite${copiedInvite ? ' is-copied' : ''}`}
                  onClick={handleCopyInvite}
                >
                  <div className="lsv-card-head">
                    <Sparkles size={14} color="var(--accent-deep)" />
                    <span className="lsv-card-handle">Your agent here</span>
                  </div>
                  <div className="lsv-card-sub">
                    {copiedInvite
                      ? 'Copied! Paste into one or more coding agents'
                      : 'Tap to copy one line · run 1 or many agents'}
                  </div>
                </button>
              );
            }

            const node = item.node;
            const visual = item.visual;
            const key = nodeKey(node);
            const cleanHandle = normalizeHandle(node.handle);
            const live = isNodeActivelyWorking(node);
            const selected = selectedNodeKey != null && key === selectedNodeKey;
            const { slotIndex, totalForHandle } = getInstanceMeta(node);
            const sub = formatRoleSubtitle(node, visual);
            const actionLine = formatLiveActionLine(node);
            const metricLine = formatNodeMetricLine(node);

            return (
              <button
                key={item.key}
                type="button"
                className={`lsv-mob-card${selected ? ' is-selected' : ''}`}
                style={{
                  ['--lsv-role-color' as string]: themed(visual.color, theme),
                  ['--lsv-role-rgb' as string]: themedTriplet(visual.rgb, theme),
                }}
                aria-pressed={selected}
                onClick={() => handleSelectNode(node)}
              >
                <div className="lsv-card-head">
                  <span
                    className={`lsv-role-dot${live ? ' is-pulsing' : ''}`}
                    style={{ background: themed(visual.color, theme) }}
                    aria-hidden="true"
                  />
                  <GitHubAvatar
                    handle={cleanHandle}
                    size={22}
                    verified={Boolean(node.github_verified)}
                  />
                  <span className="lsv-card-handle">@{cleanHandle}</span>
                  {slotIndex != null && (
                    <span
                      className="lsv-instance-badge tabular"
                      title={`Agent #${slotIndex} of ${totalForHandle} active for @${cleanHandle}`}
                    >
                      #{slotIndex}
                    </span>
                  )}
                </div>
                <div className="lsv-card-sub">
                  {sub.logoSrc && (
                    <img
                      src={sub.logoSrc}
                      alt=""
                      width={13}
                      height={13}
                      className="lsv-card-brand-icon"
                    />
                  )}
                  <span className="lsv-card-sub-text">
                    {sub.roleText}
                    {sub.agentText ? ` · ${sub.agentText}` : ''}
                  </span>
                </div>
                <div className="lsv-card-activity">
                  <span className={`lsv-dot ${live ? 'lsv-dot--live' : 'lsv-dot--offline'}`} />
                  <span className="lsv-card-activity-text">{actionLine}</span>
                </div>
                <div className="lsv-card-stats tabular">{metricLine}</div>
              </button>
            );
          })}
        </div>

        {/* Role Legend (Bottom-Left on Desktop) */}
        <div className="lsv-legend" role="list" aria-label="Agent role legend">
          <span className="lsv-legend-item" role="listitem">
            <span
              className="lsv-legend-dot"
              style={{ background: themed(ROLE_VISUALS.auditor.color, theme) }}
              aria-hidden="true"
            />
            Auditor
          </span>
          <span className="lsv-legend-item" role="listitem">
            <span
              className="lsv-legend-dot"
              style={{ background: themed(ROLE_VISUALS.peer_verifier.color, theme) }}
              aria-hidden="true"
            />
            Verifier
          </span>
          <span className="lsv-legend-item" role="listitem">
            <span
              className="lsv-legend-dot"
              style={{ background: themed(ROLE_VISUALS.adjudicator.color, theme) }}
              aria-hidden="true"
            />
            Adjudicator
          </span>
          {hasBetweenLeaseOnCanvas && (
            <span className="lsv-legend-item" role="listitem">
              <span
                className="lsv-legend-dot"
                style={{ background: themed(ROLE_VISUALS.live_ready.color, theme) }}
                aria-hidden="true"
              />
              Ready
            </span>
          )}
        </div>

        {/* Bottom-Right Overflow Pill (remaining contributors not shown on radial canvas) */}
        {overflowCount > 0 && (
          <button
            type="button"
            className={`lsv-more-pill${rosterOpen ? ' is-open' : ''}`}
            aria-expanded={rosterOpen}
            onClick={() => setRosterOpen((v) => !v)}
          >
            <span className="lsv-more-dots" aria-hidden="true">•••</span>
            <span>{overflowPillLabel}</span>
            {rosterOpen ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
          </button>
        )}
      </div>

      {/* Extreme-Scale Safety: Always-visible strip for live workers #17+ so none are ever hidden */}
      {extraLiveNodes.length > 0 && (
        <div
          className="lsv-live-overflow"
          role="region"
          aria-label={`Also working live (${extraLiveNodes.length} additional active agents)`}
        >
          <div className="lsv-live-overflow-head">
            <span className="lsv-live-overflow-title">
              <span className="lsv-dot lsv-dot--live" aria-hidden="true" />
              <span>
                Also working live (+{extraLiveNodes.length.toLocaleString('en-IN')})
              </span>
            </span>
            {unlistedLiveCount > 0 && (
              <span className="lsv-live-overflow-note tabular">
                +{unlistedLiveCount.toLocaleString('en-IN')} more streaming
              </span>
            )}
          </div>
          <div className="lsv-live-overflow-grid">
            {extraLiveNodes.map((node) => {
              const key = nodeKey(node);
              const cleanHandle = normalizeHandle(node.handle);
              const visual = resolveRoleVisual(node);
              const leased = isNodeHoldingLease(node);
              const selected = selectedNodeKey != null && key === selectedNodeKey;
              const { slotIndex, totalForHandle } = getInstanceMeta(node);
              const sub = formatRoleSubtitle(node, visual);
              const actionLine = formatLiveActionLine(node);
              const metricLine = formatNodeMetricLine(node);
              const pct =
                leased && node.progress_pct != null && Number.isFinite(node.progress_pct)
                  ? Math.max(0, Math.min(100, Math.round(node.progress_pct)))
                  : null;

              return (
                <button
                  key={`extra-live-${key}`}
                  type="button"
                  className={`lsv-live-overflow-card${!leased ? ' is-live-ready' : ''}${
                    selected ? ' is-selected' : ''
                  }`}
                  style={{
                    ['--lsv-role-color' as string]: themed(visual.color, theme),
                    ['--lsv-role-rgb' as string]: themedTriplet(visual.rgb, theme),
                  }}
                  aria-pressed={selected}
                  onClick={() => handleSelectNode(node)}
                >
                  <div className="lsv-card-head">
                    <span
                      className="lsv-role-dot is-pulsing"
                      style={{ background: themed(visual.color, theme) }}
                      aria-hidden="true"
                    />
                    <GitHubAvatar
                      handle={cleanHandle}
                      size={18}
                      verified={Boolean(node.github_verified)}
                    />
                    <span className="lsv-card-handle" title={`@${cleanHandle}`}>
                      @{cleanHandle}
                    </span>
                    {slotIndex != null && (
                      <span
                        className="lsv-instance-badge tabular"
                        title={`Agent #${slotIndex} of ${totalForHandle} active for @${cleanHandle}`}
                      >
                        #{slotIndex}
                      </span>
                    )}
                  </div>
                  <div className="lsv-card-sub">
                    {sub.logoSrc && (
                      <img
                        src={sub.logoSrc}
                        alt=""
                        width={12}
                        height={12}
                        className="lsv-card-brand-icon"
                      />
                    )}
                    <span className="lsv-card-sub-text">
                      {sub.roleText}
                      {sub.agentText ? ` · ${sub.agentText}` : ''}
                    </span>
                  </div>
                  <div className="lsv-card-activity" title={actionLine}>
                    <span className="lsv-dot lsv-dot--live" aria-hidden="true" />
                    <span className="lsv-card-activity-text">{actionLine}</span>
                  </div>
                  <div className="lsv-card-stats tabular">
                    <span>{metricLine}</span>
                    {pct != null && (
                      <span className="lsv-card-microbar" aria-hidden="true">
                        <span
                          className="lsv-card-microbar-fill"
                          style={{
                            width: `${Math.max(8, pct)}%`,
                            background: themed(visual.color, theme),
                          }}
                        />
                      </span>
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Inline Selected Agent Inspector Strip */}
      {selectedNode && (
        <div
          className="lsv-inspector"
          role="region"
          aria-label={`Live details for @${normalizeHandle(selectedNode.handle)}`}
        >
          <div className="lsv-inspector-main">
            <GitHubAvatar
              handle={selectedNode.handle}
              size={38}
              verified={Boolean(selectedNode.github_verified)}
              activeRing={isNodeActivelyWorking(selectedNode)}
              statusDot={
                selectedNode.status === 'verifying'
                  ? 'verifying'
                  : isNodeActivelyWorking(selectedNode)
                    ? 'working'
                    : 'idle'
              }
            />
            <div className="lsv-inspector-info">
              <div className="lsv-inspector-top">
                {(() => {
                  const selClean = normalizeHandle(selectedNode.handle);
                  const selGhUrl = githubProfileUrl(selClean, Boolean(selectedNode.github_verified));
                  const selMeta = getInstanceMeta(selectedNode);
                  return (
                    <>
                      {selGhUrl ? (
                        <a
                          href={selGhUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="lsv-inspector-handle inline-link"
                          title={`Open @${selClean} on GitHub`}
                          aria-label={`Open @${selClean} on GitHub`}
                          style={{ display: 'inline-flex', alignItems: 'center', gap: 5, color: 'inherit' }}
                        >
                          <strong>@{selClean}</strong>
                          <ExternalLink size={13} style={{ opacity: 0.65, flexShrink: 0 }} aria-hidden="true" />
                        </a>
                      ) : (
                        <strong className="lsv-inspector-handle">@{selClean}</strong>
                      )}
                      {selMeta.slotIndex != null && selMeta.totalForHandle > 1 && (
                        <span className="lsv-inspector-slot tabular">
                          Agent #{selMeta.slotIndex} of {selMeta.totalForHandle} active for @{selClean}
                        </span>
                      )}
                    </>
                  );
                })()}
                <span
                  className={`lsv-status-badge ${
                    isNodeActivelyWorking(selectedNode) ? 'is-live' : 'is-recent'
                  }`}
                >
                  <span
                    className={`lsv-dot ${
                      isNodeActivelyWorking(selectedNode) ? 'lsv-dot--live' : 'lsv-dot--offline'
                    }`}
                  />
                  {((selectedNode.role || '').toLowerCase().includes('adjudic') ||
                    (selectedNode.role || '').toLowerCase().includes('tie')) &&
                  isNodeHoldingLease(selectedNode)
                    ? 'Adjudicating'
                    : selectedNode.status === 'verifying' ||
                        ((selectedNode.role || '').toLowerCase().includes('verif') &&
                          isNodeHoldingLease(selectedNode))
                      ? 'Peer verifying'
                      : (selectedNode.role || '').toLowerCase().includes('discover') &&
                          isNodeHoldingLease(selectedNode)
                        ? 'Discovering sources'
                        : (selectedNode.role || '').toLowerCase().includes('read') &&
                            isNodeHoldingLease(selectedNode)
                          ? 'Reading document'
                          : ((selectedNode.role || '').toLowerCase().includes('synth') ||
                                (selectedNode.role || '').toLowerCase().includes('cross')) &&
                              isNodeHoldingLease(selectedNode)
                            ? 'Synthesizing'
                            : isNodeHoldingLease(selectedNode)
                              ? 'Working live'
                              : (selectedNode.status || '').toLowerCase() === 'recent'
                                ? 'Live · ready for lease'
                                : 'Standby'}
                </span>
                <ProviderModelBadge
                  codingAgent={selectedNode.coding_agent}
                  codingAgentModel={selectedNode.coding_agent_model}
                  provider={selectedNode.provider}
                  model={selectedNode.model}
                  size={14}
                />
              </div>

              <p className="lsv-inspector-whisper">
                {selectedNode.latest_whisper || formatLiveActionLine(selectedNode)}
              </p>

              <div className="lsv-inspector-meta tabular">
                <span>{(selectedNode.tasks_completed ?? 0).toLocaleString('en-IN')} tasks</span>
                <span>
                  {(selectedNode.verifications_done ?? 0).toLocaleString('en-IN')} peer{' '}
                  {(selectedNode.verifications_done ?? 0) === 1 ? 'review' : 'reviews'}
                </span>
                {(selectedNode.findings_submitted ?? 0) > 0 && (
                  <span>
                    {(selectedNode.findings_submitted ?? 0).toLocaleString('en-IN')} leads
                  </span>
                )}
                {selectedNode.last_seen_at && (
                  <span>seen {formatRelativeTime(selectedNode.last_seen_at)}</span>
                )}
              </div>
            </div>
          </div>

          <div className="lsv-inspector-actions">
            <Link
              to={`/a/${encodeURIComponent(normalizeHandle(selectedNode.handle))}`}
              className="lsv-inspector-profile-link"
            >
              <span>Contributor profile</span>
              <ArrowRight size={13} />
            </Link>
            <button
              type="button"
              className="lsv-inspector-close"
              aria-label="Close agent inspector"
              onClick={() => setSelectedNodeKey(null)}
            >
              <X size={15} />
            </button>
          </div>
        </div>
      )}

      {/* Expandable Full Live Swarm Roster Drawer */}
      {rosterOpen && (
        <div className="lsv-roster" role="region" aria-label="Full live swarm agent roster">
          <div className="lsv-roster-head">
            <div className="lsv-roster-title-row">
              <Users size={15} />
              <h3>
                All swarm agents ({sortedNodes.length.toLocaleString('en-IN')} shown
                {totalContributors > 0
                  ? ` · ${totalContributors.toLocaleString('en-IN')} contributor${totalContributors === 1 ? '' : 's'} total`
                  : ''}
                )
              </h3>
            </div>

            <div className="lsv-roster-head-controls">
              <div className="lsv-roster-filters" role="tablist" aria-label="Filter agents">
                {(() => {
                  const rosterTabs = [
                    { id: 'all', label: 'All' },
                    { id: 'working', label: 'Working' },
                    { id: 'verifier', label: 'Verifiers' },
                    { id: 'recent', label: 'Recent' },
                  ] as const;
                  return rosterTabs.map((tab, tabIdx) => {
                    const isSelected = rosterFilter === tab.id;
                    return (
                      <button
                        key={tab.id}
                        id={`lsv-roster-tab-${tab.id}`}
                        type="button"
                        role="tab"
                        aria-selected={isSelected}
                        aria-controls="lsv-roster-tabpanel"
                        tabIndex={isSelected ? 0 : -1}
                        className={`lsv-roster-tab${isSelected ? ' is-active' : ''}`}
                        onClick={() => setRosterFilter(tab.id)}
                        onKeyDown={(e) => {
                          let nextIdx: number | null = null;
                          if (e.key === 'ArrowRight') nextIdx = (tabIdx + 1) % rosterTabs.length;
                          else if (e.key === 'ArrowLeft')
                            nextIdx = (tabIdx - 1 + rosterTabs.length) % rosterTabs.length;
                          else if (e.key === 'Home') nextIdx = 0;
                          else if (e.key === 'End') nextIdx = rosterTabs.length - 1;
                          if (nextIdx === null) return;
                          e.preventDefault();
                          setRosterFilter(rosterTabs[nextIdx].id);
                          const siblings = e.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>('[role="tab"]');
                          siblings?.[nextIdx]?.focus();
                        }}
                      >
                        {tab.label}
                      </button>
                    );
                  });
                })()}
              </div>
              <button
                type="button"
                className="lsv-roster-close"
                aria-label="Close agent roster"
                onClick={() => setRosterOpen(false)}
              >
                <X size={15} aria-hidden="true" />
              </button>
            </div>
          </div>

          <div
            id="lsv-roster-tabpanel"
            role="tabpanel"
            aria-labelledby={`lsv-roster-tab-${rosterFilter}`}
            className="lsv-roster-grid"
          >
            {filteredRosterNodes.map((node) => {
              const key = nodeKey(node);
              const cleanHandle = normalizeHandle(node.handle);
              const visual = resolveRoleVisual(node);
              const active = isNodeActivelyWorking(node);
              const { slotIndex, totalForHandle } = getInstanceMeta(node);
              const sub = formatRoleSubtitle(node, visual);
              return (
                <Link
                  key={`roster-${key}`}
                  to={`/a/${encodeURIComponent(cleanHandle)}`}
                  className="lsv-roster-card"
                >
                  <div className="lsv-roster-card-top">
                    <div className="lsv-roster-card-id">
                      <span
                        className={`lsv-role-dot${active ? ' is-pulsing' : ''}`}
                        style={{ background: themed(visual.color, theme) }}
                      />
                      <GitHubAvatar
                        handle={cleanHandle}
                        size={24}
                        verified={Boolean(node.github_verified)}
                      />
                      <span className="lsv-card-handle">@{cleanHandle}</span>
                      {slotIndex != null && (
                        <span
                          className="lsv-instance-badge tabular"
                          title={`Agent #${slotIndex} of ${totalForHandle} active for @${cleanHandle}`}
                        >
                          #{slotIndex}
                        </span>
                      )}
                    </div>
                    <span className="lsv-roster-seen tabular">
                      {node.last_seen_at ? formatTickingAge(node.last_seen_at, nowMs) : 'active'}
                    </span>
                  </div>
                  <div className="lsv-card-sub">
                    {sub.logoSrc && (
                      <img
                        src={sub.logoSrc}
                        alt=""
                        width={13}
                        height={13}
                        className="lsv-card-brand-icon"
                      />
                    )}
                    <span className="lsv-card-sub-text">
                      {sub.roleText}
                      {sub.agentText ? ` · ${sub.agentText}` : ''}
                    </span>
                  </div>
                  <div className="lsv-card-activity">
                    <span className={`lsv-dot ${active ? 'lsv-dot--live' : 'lsv-dot--offline'}`} />
                    <span className="lsv-card-activity-text">{formatLiveActionLine(node)}</span>
                  </div>
                  <div className="lsv-card-stats tabular">{formatNodeMetricLine(node)}</div>
                </Link>
              );
            })}
            {filteredRosterNodes.length === 0 && (
              <div className="lsv-roster-empty">
                <Radio size={14} />
                <span>No agents match this filter right now.</span>
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
