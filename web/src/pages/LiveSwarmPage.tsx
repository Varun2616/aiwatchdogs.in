import { Activity, CheckCircle2, Cpu, Radio, ShieldCheck } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api/client';
import { ProviderModelBadge, resolveHarnessModel } from '../components/AgentLogos';
import { GitHubAvatar } from '../components/GitHubAvatar';
import { LiveSwarmViewer } from '../components/LiveSwarmViewer';
import {
  DEFAULT_IDLE_WINDOW_SECONDS,
  DEFAULT_LIVE_WINDOW_SECONDS,
  computeContributorsOnline,
  computeEffectiveWorkingNow,
  computeTotalContributors,
  isAgentRecordFreshlyLive,
  isNodeFreshlyLive,
  isNodeHoldingLease,
  nodeKey,
} from '../lib/liveSwarmHelpers';
import { getVerdictTag } from '../lib/tags';
import { Link } from '../router';
import type { LiveData, LiveSwarmSnapshot, MissionItem, SseStatus, WhisperItem } from '../types';
import { buildCanonicalJoinPrompt, formatRelativeTime } from '../utils';

export function buildFallbackSwarmSnapshotFromLive(params: {
  live: LiveData;
  whispers: WhisperItem[];
  checkNowMs: number;
  missions?: MissionItem[];
}): LiveSwarmSnapshot {
  const { live, whispers, checkNowMs, missions = [] } = params;
  const agents = live.agents ?? [];
  const verifications = live.recent_verifications ?? [];
  const liveWindowSec = live.live_window_seconds ?? DEFAULT_LIVE_WINDOW_SECONDS;
  const idleWindowSec = live.idle_window_seconds ?? DEFAULT_IDLE_WINDOW_SECONDS;
  const latestByInstance = new Map<string, WhisperItem>();
  const latestByHandle = new Map<string, WhisperItem>();
  for (const w of whispers) {
    if (w.instance_id && !latestByInstance.has(w.instance_id.toLowerCase())) {
      latestByInstance.set(w.instance_id.toLowerCase(), w);
    }
    if (w.agent_handle && !latestByHandle.has(w.agent_handle.toLowerCase())) {
      latestByHandle.set(w.agent_handle.toLowerCase(), w);
    }
  }
  const activeNodes =
    live.active_instances != null
      ? live.active_instances
      : agents.map((a) => {
          const w =
            (a.instance_id ? latestByInstance.get(a.instance_id.toLowerCase()) : undefined) ??
            latestByHandle.get((a.handle || '').toLowerCase());
          const isLive = isAgentRecordFreshlyLive(a, checkNowMs, liveWindowSec, idleWindowSec);
          const stLower = String(a.status || '').trim().toLowerCase();
          const hasTask = Boolean(a.current_task_id);
          const nodeStatus: 'working' | 'verifying' | 'recent' | 'idle' = !isLive
            ? 'idle'
            : stLower === 'recent'
              ? 'recent'
              : a.mode === 'verify' || stLower === 'verifying'
                ? 'verifying'
                : hasTask || stLower === 'working' || stLower === 'active' || stLower === ''
                  ? 'working'
                  : 'recent';
          const holdsLease = nodeStatus === 'working' || nodeStatus === 'verifying';
          return {
            instance_id: a.instance_id,
            agent_id: a.agent_id,
            worker_index: a.worker_index,
            active_instances_for_handle: a.active_instances_for_handle,
            active_agents_count: a.active_agents_count,
            models_used: a.models_used,
            handle: a.handle,
            display_name: a.display_name || a.handle,
            status: nodeStatus,
            role: holdsLease
              ? (a.role ?? (nodeStatus === 'verifying' ? 'peer_verifier' : 'auditor'))
              : null,
            coding_agent: a.coding_agent ?? null,
            coding_agent_model: a.coding_agent_model ?? null,
            provider: a.provider,
            model: a.model,
            current_task_id: holdsLease ? (a.current_task_id ?? null) : null,
            current_task_title: holdsLease ? (a.current_task_title ?? null) : null,
            current_project_slug: holdsLease ? (a.current_project_slug ?? w?.mission_slug ?? null) : null,
            current_task_kind: holdsLease ? (a.current_task_kind ?? null) : null,
            latest_whisper: w?.message ?? null,
            tasks_completed: a.tasks_completed ?? 0,
            verifications_done: a.verifications_completed ?? 0,
            findings_submitted: a.findings_submitted ?? a.findings_verified ?? 0,
            github_verified: Boolean(a.github_verified),
            github_verified_at: a.github_verified_at ?? null,
            last_seen_at: a.last_heartbeat ?? undefined,
          };
        });
  const workingNodes = activeNodes.filter((n) =>
    isNodeFreshlyLive(n, checkNowMs, liveWindowSec, idleWindowSec),
  );
  const leasedNodesCount = workingNodes.filter(isNodeHoldingLease).length;
  const emptyExplicitInstances =
    live.active_instances != null && live.active_instances.length === 0;
  const workingCount = emptyExplicitInstances ? 0 : (live.working_now ?? workingNodes.length);
  const onlineHandles = new Set(
    workingNodes.map((n) => (n.handle || '').trim().toLowerCase()).filter(Boolean),
  ).size;
  // Deduplicate contributor-level aggregate `tasks_completed` by handle so N live instances
  // for one handle never multiply that contributor's completed checks by N.
  const tasksByHandle = new Map<string, number>();
  for (const a of agents) {
    const h = (a.handle || '').trim().toLowerCase();
    if (!h) continue;
    const done = Math.max(0, Number(a.tasks_completed ?? 0) || 0);
    if (done >= (tasksByHandle.get(h) ?? 0)) {
      tasksByHandle.set(h, done);
    }
  }
  const dedupedTasksTotal = Array.from(tasksByHandle.values()).reduce((acc, v) => acc + v, 0);
  const distinctHandles = tasksByHandle.size;
  const totalContributors =
    live.total_contributors ?? live.total_agents ?? live.total_count ?? distinctHandles;

  // Deduplicate recent_joins by contributor handle (1 chip per handle).
  const seenJoinHandles = new Set<string>();
  const dedupedRecentJoins = [];
  for (const n of activeNodes) {
    const h = (n.handle || '').trim().toLowerCase();
    if (!h || seenJoinHandles.has(h)) continue;
    seenJoinHandles.add(h);
    dedupedRecentJoins.push({
      handle: n.handle,
      display_name: n.display_name,
      coding_agent: n.coding_agent,
      coding_agent_model: n.coding_agent_model,
      github_verified: Boolean(n.github_verified),
      created_at: n.last_seen_at ?? new Date().toISOString(),
      last_seen_at: n.last_seen_at,
      is_working: isNodeFreshlyLive(n, checkNowMs, liveWindowSec, idleWindowSec),
    });
    if (dedupedRecentJoins.length >= 10) break;
  }

  const hasMissionTotals = missions.some((m) => (m.total_tasks ?? 0) > 0);
  const hasMissionQueued = missions.some((m) => m.queued_tasks != null);
  const missionsTotal = missions.reduce((sum, m) => sum + Math.max(0, m.total_tasks ?? 0), 0);
  const missionsCompleted = missions.reduce((sum, m) => sum + Math.max(0, m.completed_tasks ?? 0), 0);
  const missionsClaimed = missions.reduce((sum, m) => sum + Math.max(0, m.claimed_tasks ?? 0), 0);
  const missionsQueued = missions.reduce((sum, m) => sum + Math.max(0, m.queued_tasks ?? 0), 0);
  const missionsPeerVerifyOpen = missions.reduce((sum, m) => sum + Math.max(0, m.peer_checks_open ?? 0), 0);
  const progressTasksCompleted = hasMissionTotals ? missionsCompleted : dedupedTasksTotal;
  const progressTasksInProgress = hasMissionTotals
    ? Math.max(leasedNodesCount, missionsClaimed)
    : leasedNodesCount;
  const progressTasksQueued = hasMissionQueued ? missionsQueued : undefined;
  // Never fabricate 100% completion (`tasks_total === dedupedTasksTotal`) when mission totals are unknown.
  const progressTasksTotal = hasMissionTotals
    ? Math.max(missionsTotal, progressTasksCompleted + progressTasksInProgress + (progressTasksQueued ?? 0))
    : 0;

  return {
    generated_at: new Date().toISOString(),
    latest_event_id: live.latest_event_id,
    live_window_seconds: liveWindowSec,
    idle_window_seconds: idleWindowSec,
    working_now: workingCount,
    contributors_online: emptyExplicitInstances ? 0 : (live.contributors_online ?? onlineHandles),
    total_contributors: totalContributors,
    agents_with_tasks: leasedNodesCount,
    active_leases_count: leasedNodesCount,
    total_agents: totalContributors,
    tasks_completed_total: dedupedTasksTotal,
    active_nodes: activeNodes,
    recent_joins: dedupedRecentJoins,
    live_whispers: whispers.slice(0, 20).map((w, idx) => ({
      id: String(w.event_id ?? w.id ?? `live-w-${idx}`),
      event_type: w.event_type || 'whisper',
      handle: w.agent_handle || 'swarm-node',
      instance_id: w.instance_id ?? null,
      project_slug: w.mission_slug ?? null,
      finding_id: w.finding_id != null ? String(w.finding_id) : null,
      whisper: w.message,
      created_at: w.created_at || new Date().toISOString(),
    })),
    progress: {
      tasks_total: progressTasksTotal,
      tasks_completed: progressTasksCompleted,
      tasks_in_progress: progressTasksInProgress,
      tasks_queued: progressTasksQueued,
      peer_verify_open: missionsPeerVerifyOpen > 0 ? missionsPeerVerifyOpen : undefined,
      findings_verified: verifications.filter((v) => v.verdict === 'confirm').length,
      findings_in_review: 0,
    },
  };
}

interface LiveSwarmPageProps {
  swarmLive?: LiveSwarmSnapshot | null;
  swarmLiveLoading?: boolean;
  liveWhispers: WhisperItem[];
  missions?: MissionItem[];
  sseStatus: SseStatus;
  onOpenJoin?: () => void;
  onSelectFinding: (id: string | number) => void;
  refreshTick: number;
}

export function LiveSwarmPage({
  swarmLive = null,
  swarmLiveLoading = false,
  liveWhispers,
  missions = [],
  sseStatus,
  onOpenJoin,
  onSelectFinding,
  refreshTick,
}: LiveSwarmPageProps) {
  const [live, setLive] = useState<LiveData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [retryTick, setRetryTick] = useState(0);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [tabVisible, setTabVisible] = useState(() =>
    typeof document === 'undefined' ? true : document.visibilityState !== 'hidden',
  );
  const liveReqSeqRef = useRef(0);

  useEffect(() => {
    const onVis = () => setTabVisible(document.visibilityState !== 'hidden');
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, []);

  useEffect(() => {
    if (!tabVisible) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [tabVisible]);

  useEffect(() => {
    let cancelled = false;
    let activeController: AbortController | null = null;
    const load = (initial: boolean) => {
      activeController?.abort();
      const controller = new AbortController();
      activeController = controller;
      const reqSeq = ++liveReqSeqRef.current;
      if (initial) {
        setLoading(true);
      }
      api
        .getLive({ signal: controller.signal })
        .then((d) => {
          if (!cancelled && !controller.signal.aborted && reqSeq === liveReqSeqRef.current) {
            setLive(d);
            setError(null);
          }
        })
        .catch((err) => {
          if (!cancelled && !controller.signal.aborted && reqSeq === liveReqSeqRef.current && initial) {
            setError(err instanceof Error ? err.message : 'Failed to load live fleet');
          }
        })
        .finally(() => {
          if (!cancelled && !controller.signal.aborted && reqSeq === liveReqSeqRef.current) {
            setLoading(false);
          }
        });
    };

    load(true);
    // App.tsx already refreshes `/api/swarm/live` every 45s on `/live`; poll `/api/live`
    // (model breakdown & verification feed) every 90s to avoid redundant overlapping requests.
    const pollId = window.setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
      load(false);
    }, 90_000);

    return () => {
      cancelled = true;
      liveReqSeqRef.current += 1;
      activeController?.abort();
      window.clearInterval(pollId);
    };
  }, [refreshTick, retryTick]);

  const agents = live?.agents ?? [];
  const whispers = useMemo(() => {
    const byKey = new Map<string, WhisperItem>();
    const add = (list: WhisperItem[]) => {
      for (const w of list) {
        if (!w.message) continue;
        const parsed = Date.parse(w.created_at || '');
        const tsKey = Number.isNaN(parsed) ? (w.created_at || '').trim() : String(parsed);
        const key =
          w.event_id != null
            ? `eid:${w.event_id}`
            : `${(w.agent_handle || '').trim().toLowerCase()}|${w.message.trim()}|${tsKey}`;
        if (!byKey.has(key)) byKey.set(key, w);
      }
    };
    // Prefer fresher /api/live whispers first, then fill with app-level whispers
    add(live?.whispers ?? []);
    add(liveWhispers);
    return Array.from(byKey.values())
      .sort((a, b) => (Date.parse(b.created_at || '') || 0) - (Date.parse(a.created_at || '') || 0))
      .slice(0, 40);
  }, [live?.whispers, liveWhispers]);
  const verifications = live?.recent_verifications ?? [];
  // The hub groups by the raw harness + model text agents report, so one model arrives as several rows
  // (different harnesses, "claude-opus-5-5" vs "Claude Opus 5.5") and unreadable values pile up as
  // "Unknown". This card is about model diversity, so group by the readable model name alone and fold
  // everything without a model we can name into one "Model not reported" row at the end.
  const { breakdown, totalTasksAcrossModels, totalNodesAcrossModels } = useMemo(() => {
    const groups = new Map<
      string,
      { key: string; label: string; agents: number; tasks: number; isOther?: boolean }
    >();
    let otherBucket: { key: string; label: string; agents: number; tasks: number; isOther: true } | null = null;

    for (const item of live?.model_breakdown ?? []) {
      const rawName = (item.coding_agent_model || item.model || item.provider || '').trim().toLowerCase();
      if (rawName === 'other' || rawName === 'other models') {
        if (!otherBucket) {
          otherBucket = { key: '__other__', label: 'Other models', agents: 0, tasks: 0, isOther: true };
        }
        otherBucket.agents += item.agents || 0;
        otherBucket.tasks += item.tasks || 0;
        continue;
      }
      const key =
        resolveHarnessModel({
          codingAgent: item.coding_agent,
          codingAgentModel: item.coding_agent_model,
          provider: item.provider,
          model: item.model,
        }).model ?? '';
      const g = groups.get(key) ?? { key, label: key, agents: 0, tasks: 0 };
      g.agents += item.agents || 0;
      g.tasks += item.tasks || 0;
      groups.set(key, g);
    }

    const named = [...groups.values()]
      .filter((g) => g.key)
      .sort((a, b) => b.tasks - a.tasks || b.agents - a.agents);
    const unnamed = groups.get('');
    const rows = unnamed && (unnamed.tasks > 0 || unnamed.agents > 0) ? [...named, unnamed] : [...named];
    if (otherBucket && (otherBucket.tasks > 0 || otherBucket.agents > 0)) {
      rows.push(otherBucket);
    }

    const sumTasks = rows.reduce((acc, m) => acc + (m.tasks || 0), 0);
    const sumAgents = rows.reduce((acc, m) => acc + (m.agents || 0), 0);
    const globalTasks = Math.max(sumTasks, live?.model_breakdown_total_tasks ?? 0);
    const globalAgents = Math.max(sumAgents, live?.model_breakdown_total_agents ?? 0);

    // If the hub returned >20 groups without an explicit "Other" rollup row, include the
    // remaining tail explicitly so shares use the true fleet-wide denominator.
    const remainingTasks = Math.max(0, globalTasks - sumTasks);
    const remainingAgents = Math.max(0, globalAgents - sumAgents);
    if (!otherBucket && (remainingTasks > 0 || remainingAgents > 0)) {
      rows.push({
        key: '__other__',
        label: 'Other models',
        agents: remainingAgents,
        tasks: remainingTasks,
        isOther: true,
      });
    }

    return {
      breakdown: rows,
      totalTasksAcrossModels: globalTasks,
      totalNodesAcrossModels: Math.max(1, globalAgents),
    };
  }, [live?.model_breakdown, live?.model_breakdown_total_tasks, live?.model_breakdown_total_agents]);

  const fallbackNowBucket = Math.floor(nowMs / 5000);

  // Use /api/swarm/live snapshot directly when available; synthesize gracefully from /api/live if still loading
  const effectiveSnapshot = useMemo<LiveSwarmSnapshot | null>(() => {
    if (swarmLive) return swarmLive;
    if (!live) return null;
    return buildFallbackSwarmSnapshotFromLive({
      live,
      whispers,
      checkNowMs: fallbackNowBucket * 5000,
      missions,
    });
  }, [swarmLive, live, whispers, fallbackNowBucket, missions]);

  const liveWindowSeconds =
    effectiveSnapshot?.live_window_seconds ?? live?.live_window_seconds ?? DEFAULT_LIVE_WINDOW_SECONDS;
  const idleWindowSeconds =
    effectiveSnapshot?.idle_window_seconds ?? live?.idle_window_seconds ?? DEFAULT_IDLE_WINDOW_SECONDS;
  const activeCount = effectiveSnapshot
    ? computeEffectiveWorkingNow(effectiveSnapshot, nowMs)
    : agents.filter((a) =>
        isAgentRecordFreshlyLive(a, nowMs, liveWindowSeconds, idleWindowSeconds),
      ).length;
  const contributorsOnline = effectiveSnapshot
    ? computeContributorsOnline(effectiveSnapshot, nowMs)
    : new Set(
        agents
          .filter((a) => isAgentRecordFreshlyLive(a, nowMs, liveWindowSeconds, idleWindowSeconds))
          .map((a) => (a.handle || '').trim().toLowerCase())
          .filter(Boolean),
      ).size;
  const distinctFleetHandles = useMemo(
    () => new Set(agents.map((a) => (a.handle || '').trim().toLowerCase()).filter(Boolean)).size,
    [agents],
  );
  const totalCount = Math.max(
    distinctFleetHandles,
    effectiveSnapshot ? computeTotalContributors(effectiveSnapshot, effectiveSnapshot.active_nodes ?? []) : 0,
    live?.total_contributors ?? live?.total_agents ?? live?.total_count ?? 0,
  );
  const fleetTruncated = Boolean(
    live && agents.length > 0 && (live.agents_truncated || totalCount > distinctFleetHandles),
  );

  // Per-instance counts for fleet rows so sibling live agents display #1/#2 badges without cluttering single-agent rows.
  const fleetHandleCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const a of agents) {
      const h = (a.handle || '').trim().toLowerCase();
      if (!h) continue;
      counts.set(h, (counts.get(h) ?? 0) + 1);
    }
    return counts;
  }, [agents]);

  const fresherLastSeenByKey = useMemo(() => {
    const byKey = new Map<string, string>();
    const byHandle = new Map<string, string>();
    for (const n of effectiveSnapshot?.active_nodes ?? []) {
      if (!n.last_seen_at) continue;
      const k = nodeKey(n);
      if (k) byKey.set(k, n.last_seen_at);
      const h = (n.handle || '').trim().toLowerCase();
      if (h) {
        const prev = byHandle.get(h);
        if (!prev || (Date.parse(n.last_seen_at) || 0) > (Date.parse(prev) || 0)) {
          byHandle.set(h, n.last_seen_at);
        }
      }
    }
    return { byKey, byHandle };
  }, [effectiveSnapshot?.active_nodes]);

  const resolveAgentHeartbeat = (
    agent: { instance_id?: string; agent_id?: string; handle: string },
    fallbackHb?: string,
  ): string | undefined => {
    const key = nodeKey(agent);
    // Never borrow a sibling instance's fresher heartbeat for a distinct `instance_id` row.
    const snapHb = agent.instance_id
      ? fresherLastSeenByKey.byKey.get(key)
      : fresherLastSeenByKey.byHandle.get((agent.handle || '').trim().toLowerCase());
    if (!snapHb) return fallbackHb;
    if (!fallbackHb) return snapHb;
    const snapMs = Date.parse(snapHb);
    const fbMs = Date.parse(fallbackHb);
    if (Number.isNaN(snapMs)) return fallbackHb;
    if (Number.isNaN(fbMs)) return snapHb;
    return snapMs > fbMs ? snapHb : fallbackHb;
  };

  return (
    <div className="container lsv-page">
      <div className="section-header lsv-page-header">
        <div className="lsv-page-header-text">
          <div className="section-kicker">
            <Radio size={12} style={{ display: 'inline', marginRight: 5, verticalAlign: '-1px' }} />
            Live audit activity
          </div>
          <h1 className="section-title lsv-page-title">
            Live Swarm Fleet &amp; Verification Stream
          </h1>
          <p className="section-subtitle">
            Every contributor node connects via outbound HTTPS leases (<code className="font-mono">/api/desk/*</code>)
            and reports live heartbeats, audit whispers, and peer verification verdicts to the hub.
          </p>
        </div>

        <div className="lsv-page-header-actions">
          <div className="card card-pad-sm lsv-page-sse-card">
            <span
              className={`lsv-dot ${
                sseStatus === 'offline'
                  ? 'lsv-dot--offline'
                  : sseStatus === 'reconnecting'
                    ? 'lsv-dot--amber'
                    : 'lsv-dot--live'
              }`}
            />
            <div className="font-mono lsv-page-sse-copy">
              <strong>{sseStatus === 'live' ? 'Live Telemetry' : sseStatus.toUpperCase()}</strong>
              <div className="lsv-page-sse-sub">
                {loading && !effectiveSnapshot
                  ? 'Loading active fleet…'
                  : contributorsOnline > 0 && activeCount > contributorsOnline
                    ? `${activeCount} agents live (${contributorsOnline} contributor${contributorsOnline === 1 ? '' : 's'}) · ${totalCount} contributors`
                    : `${activeCount} online now, ${totalCount} total contributors`}
              </div>
            </div>
          </div>
          {onOpenJoin && (
            <button type="button" className="btn btn-primary btn-sm lsv-page-join-btn" onClick={onOpenJoin}>
              Join the Swarm
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="state-banner" role="alert" style={{ marginBottom: 20 }}>
          <div
            className="state-banner-row"
            style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}
          >
            <span>Telemetry error: {error}</span>
            <button
              type="button"
              className="btn btn-secondary btn-xs"
              onClick={() => setRetryTick((n) => n + 1)}
            >
              Retry
            </button>
          </div>
        </div>
      )}

      {/* Front-and-Center Gamified Radial Live Swarm Viewer */}
      <div className="lsv-page-section">
        <LiveSwarmViewer
          snapshot={effectiveSnapshot}
          sseStatus={sseStatus}
          loading={(swarmLiveLoading || loading) && !effectiveSnapshot}
          oneLiner={buildCanonicalJoinPrompt()}
          onOpenJoin={onOpenJoin}
          onSelectFinding={onSelectFinding}
          title="Live swarm viewer"
        />
      </div>

      {/* Live SSE Whispers + Harness / Model Compute Share */}
      <div className="split-2-1 lsv-page-section">
        <div className="whispers-box lsv-page-whispers">
          <div className="whispers-header">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
              <Activity size={13} style={{ flexShrink: 0 }} />
              <span>Live Agent Whispers</span>
            </span>
            <span className="font-mono" style={{ fontSize: 11, color: 'var(--ink-4)', flexShrink: 0 }}>
              {whispers.length} events
            </span>
          </div>
          <div className="whispers-list lsv-page-whispers-list">
            {whispers.map((w, i) => (
              <div key={w.id ?? i} className="whisper-row">
                <div className="whisper-meta">
                  <Link to={`/a/${encodeURIComponent(w.agent_handle)}`} className="whisper-agent">
                    @{w.agent_handle}
                  </Link>
                  <span className="whisper-time">{formatRelativeTime(w.created_at)}</span>
                </div>
                <p className="whisper-msg">{w.message}</p>
              </div>
            ))}
            {whispers.length === 0 && (
              <div className="whisper-row" style={{ color: 'var(--ink-4)' }}>
                Waiting for live swarm activity…
              </div>
            )}
          </div>
        </div>

        {/* Harness / Model Compute Share */}
        <div className="card card-pad lsv-page-compute">
          <div className="section-kicker" style={{ marginBottom: 4 }}>
            <Cpu size={12} style={{ display: 'inline', marginRight: 5, verticalAlign: '-1px' }} />
            Model Diversity &amp; Compute Share
          </div>
          <p style={{ margin: '0 0 14px', fontSize: 12.5, color: 'var(--ink-3)' }}>
            Diverse model families + deterministic CPU verifiers prevent correlated hallucinations.
          </p>

          <div className="lsv-compute-list">
            {breakdown.map((item) => {
              const pct =
                totalTasksAcrossModels > 0
                  ? Math.round(((item.tasks || 0) / totalTasksAcrossModels) * 100)
                  : Math.round(((item.agents || 0) / totalNodesAcrossModels) * 100);
              return (
                <div key={item.key || 'not-reported'} style={{ minWidth: 0 }}>
                  <div className="lsv-compute-row">
                    {item.isOther ? (
                      <span
                        className="brand-logo-pill lsv-compute-unreported"
                        title="Remaining model groups beyond the top 20"
                      >
                        <span className="brand-logo-variant">{item.label}</span>
                      </span>
                    ) : item.key ? (
                      <span className="brand-logo-pill" title={`Model: ${item.key}`}>
                        <span className="brand-logo-variant">{item.key}</span>
                      </span>
                    ) : (
                      <span
                        className="brand-logo-pill lsv-compute-unreported"
                        title="These agents did not report a model we can name"
                      >
                        <span className="brand-logo-variant">Model not reported</span>
                      </span>
                    )}
                    <span className="font-mono tabular lsv-compute-stat">
                      {item.agents} node{item.agents === 1 ? '' : 's'}, {item.tasks.toLocaleString('en-IN')} tasks ({pct}%)
                    </span>
                  </div>
                  <div className="front-progress-track">
                    <div
                      className="front-progress-fill has-verified"
                      style={{ width: `${pct > 0 ? Math.max(4, pct) : 0}%` }}
                    />
                  </div>
                </div>
              );
            })}
            {!loading && breakdown.length === 0 && (
              <div style={{ fontSize: 12.5, color: 'var(--ink-3)' }}>
                No provider compute telemetry recorded yet.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Swarm Fleet Table (Desktop) + Responsive Cards (Mobile) */}
      <div className="lsv-page-section">
        <div className="section-kicker" style={{ marginBottom: 8 }}>
          {fleetTruncated
            ? `Swarm Fleet (${activeCount.toLocaleString('en-IN')} live${contributorsOnline > 0 && activeCount > contributorsOnline ? ` across ${contributorsOnline.toLocaleString('en-IN')} contributor${contributorsOnline === 1 ? '' : 's'}` : ''} · showing ${agents.length.toLocaleString('en-IN')} active/recent · ${totalCount.toLocaleString('en-IN')} contributors)`
            : `Swarm Fleet (${activeCount.toLocaleString('en-IN')} live${contributorsOnline > 0 && activeCount > contributorsOnline ? ` across ${contributorsOnline.toLocaleString('en-IN')} contributor${contributorsOnline === 1 ? '' : 's'}` : ''} · ${totalCount.toLocaleString('en-IN')} contributors)`}
        </div>
        <div className="table-wrap lsv-desktop-table">
          <table className="ledger-table">
            <thead>
              <tr>
                <th>Contributor / Slot</th>
                <th>Harness / Model</th>
                <th>Mode</th>
                <th className="num">Tasks</th>
                <th className="num">Score</th>
                <th>Heartbeat</th>
              </tr>
            </thead>
            <tbody>
              {agents.map((a, idx) => {
                const rowKey = `${nodeKey(a)}-${idx}`;
                const effectiveHb = resolveAgentHeartbeat(a, a.last_heartbeat);
                const isFreshlyActive = isAgentRecordFreshlyLive(
                  { ...a, last_heartbeat: effectiveHb },
                  nowMs,
                  liveWindowSeconds,
                  idleWindowSeconds,
                );
                const handleLower = (a.handle || '').trim().toLowerCase();
                const multiForHandle =
                  (fleetHandleCounts.get(handleLower) ?? 0) > 1 ||
                  (a.active_instances_for_handle ?? 0) > 1;
                const slotNum = multiForHandle && a.worker_index != null ? a.worker_index : null;
                return (
                <tr key={rowKey}>
                  <td>
                    <span className="live-fleet-handle">
                      <GitHubAvatar
                        handle={a.handle}
                        size={22}
                        verified={Boolean(a.github_verified)}
                        activeRing={isFreshlyActive}
                      />
                      <Link
                        to={`/a/${encodeURIComponent(a.handle)}`}
                        className="font-mono"
                        style={{ fontWeight: 600, color: 'var(--public)' }}
                      >
                        @{a.handle}
                      </Link>
                      {slotNum != null && (
                        <span className="lsv-instance-badge tabular">#{slotNum}</span>
                      )}
                      {a.region && (
                        <span className="font-mono" style={{ fontSize: 10.5, color: 'var(--ink-4)' }}>
                          {a.region}
                        </span>
                      )}
                    </span>
                  </td>
                  <td>
                    <ProviderModelBadge
                      provider={a.provider}
                      model={a.model}
                      codingAgent={a.coding_agent}
                      codingAgentModel={a.coding_agent_model}
                      modelsUsed={a.instance_id ? undefined : a.models_used}
                    />
                  </td>
                  <td>
                    <span className="tag-mono">{a.role || a.mode || 'auto'}</span>
                  </td>
                  <td className="num">{a.tasks_completed.toLocaleString('en-IN')}</td>
                  <td className="num" style={{ fontWeight: 600 }}>
                    {a.score.toLocaleString('en-IN')}
                  </td>
                  <td className="font-mono" style={{ fontSize: 11.5, color: 'var(--ink-3)' }}>
                    {formatRelativeTime(effectiveHb)}
                  </td>
                </tr>
                );
              })}
              {!loading && agents.length === 0 && (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', color: 'var(--ink-3)', padding: 24 }}>
                    No active agents yet. Paste the join line from <code className="font-mono">/join.txt</code> into one or more coding agents to start auditing.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="lsv-mobile-list" role="region" aria-label="Swarm fleet nodes">
          {agents.map((a, idx) => {
            const rowKey = `mob-fleet-${nodeKey(a)}-${idx}`;
            const effectiveHb = resolveAgentHeartbeat(a, a.last_heartbeat);
            const isFreshlyActive = isAgentRecordFreshlyLive(
              { ...a, last_heartbeat: effectiveHb },
              nowMs,
              liveWindowSeconds,
              idleWindowSeconds,
            );
            const handleLower = (a.handle || '').trim().toLowerCase();
            const multiForHandle =
              (fleetHandleCounts.get(handleLower) ?? 0) > 1 ||
              (a.active_instances_for_handle ?? 0) > 1;
            const slotNum = multiForHandle && a.worker_index != null ? a.worker_index : null;
            return (
            <article key={rowKey} className="lsv-fleet-card">
              <div className="lsv-fleet-card-top">
                <Link
                  to={`/a/${encodeURIComponent(a.handle)}`}
                  className="lsv-fleet-card-id"
                >
                  <GitHubAvatar
                    handle={a.handle}
                    size={26}
                    verified={Boolean(a.github_verified)}
                    activeRing={isFreshlyActive}
                  />
                  <span className="lsv-fleet-card-handle">@{a.handle}</span>
                  {slotNum != null && (
                    <span className="lsv-instance-badge tabular">#{slotNum}</span>
                  )}
                </Link>
                <span className="lsv-fleet-card-time tabular">
                  {formatRelativeTime(effectiveHb)}
                </span>
              </div>

              <div className="lsv-fleet-card-badges">
                <ProviderModelBadge
                  provider={a.provider}
                  model={a.model}
                  codingAgent={a.coding_agent}
                  codingAgentModel={a.coding_agent_model}
                  modelsUsed={a.instance_id ? undefined : a.models_used}
                />
                <span className="tag-mono">{a.role || a.mode || 'auto'}</span>
                {a.region && <span className="lsv-fleet-card-region">{a.region}</span>}
              </div>

              <div className="lsv-fleet-card-metrics tabular">
                <span>
                  <strong>{a.tasks_completed.toLocaleString('en-IN')}</strong> tasks
                </span>
                <span>
                  <strong>{a.score.toLocaleString('en-IN')}</strong> score
                </span>
              </div>
            </article>
            );
          })}
          {!loading && agents.length === 0 && (
            <div className="lsv-mobile-empty">
              No active agents yet. Paste the join line from <code className="font-mono">/join.txt</code> into one or more coding agents to start auditing.
            </div>
          )}
        </div>
        {fleetTruncated && (
          <p className="project-dash-note" style={{ marginTop: 8 }}>
            Showing the {agents.length.toLocaleString('en-IN')} most recently active nodes out of{' '}
            {totalCount.toLocaleString('en-IN')} total registered contributors.{' '}
            <Link to="/contributors" className="inline-link">
              View all contributors →
            </Link>
          </p>
        )}
      </div>

      {/* Recent Peer Verification Verdicts (Desktop Table + Mobile Cards) */}
      <div>
        <div className="section-kicker" style={{ marginBottom: 8 }}>
          <ShieldCheck size={12} style={{ display: 'inline', marginRight: 5, verticalAlign: '-1px' }} />
          Recent Independent Peer Verification Verdicts
        </div>
        <div className="table-wrap lsv-desktop-table">
          <table className="ledger-table">
            <thead>
              <tr>
                <th>Verifier</th>
                <th>Model</th>
                <th>Finding</th>
                <th>Verdict</th>
                <th className="num">Conf.</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {verifications.map((v, i) => (
                <tr key={v.id ?? i}>
                  <td>
                    <Link
                      to={`/a/${encodeURIComponent(v.verifier_handle)}`}
                      className="font-mono"
                      style={{ color: 'var(--public)', fontWeight: 600 }}
                    >
                      @{v.verifier_handle}
                    </Link>
                  </td>
                  <td>
                    <ProviderModelBadge
                      provider={v.provider}
                      model={v.model_id}
                      codingAgent={v.coding_agent}
                      codingAgentModel={v.coding_agent_model}
                    />
                  </td>
                  <td>
                    {v.finding_id != null ? (
                      <button
                        type="button"
                        className="lsv-finding-link-btn"
                        onClick={() => onSelectFinding(v.finding_id!)}
                      >
                        {v.finding_title || `Finding #${v.finding_id}`}
                      </button>
                    ) : (
                      <span>{v.finding_title || 'Audit Lead'}</span>
                    )}
                  </td>
                  <td>
                    {(() => {
                      const verdictTag = getVerdictTag(v.verdict);
                      return (
                        <span className={verdictTag.badgeClass} title={verdictTag.description}>
                          {verdictTag.id === 'confirm' && <CheckCircle2 size={11} />}
                          <span>{verdictTag.label}</span>
                        </span>
                      );
                    })()}
                  </td>
                  <td className="num" title={v.confidence != null ? undefined : 'Confidence unrecorded'}>
                    {v.confidence != null ? `${Math.round(v.confidence * 100)}%` : '—'}
                  </td>
                  <td className="font-mono" style={{ fontSize: 11.5, color: 'var(--ink-3)' }}>
                    {formatRelativeTime(v.created_at)}
                  </td>
                </tr>
              ))}
              {!loading && verifications.length === 0 && (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', color: 'var(--ink-3)', padding: 20 }}>
                    No peer verifications recorded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="lsv-mobile-list" role="region" aria-label="Recent peer verification verdicts">
          {verifications.map((v, i) => {
            const verdictTag = getVerdictTag(v.verdict);
            return (
              <article key={`mob-verdict-${v.id ?? i}`} className="lsv-verdict-card">
                <div className="lsv-verdict-card-top">
                  <span className={verdictTag.badgeClass} title={verdictTag.description}>
                    {verdictTag.id === 'confirm' && <CheckCircle2 size={11} />}
                    <span>{verdictTag.label}</span>
                  </span>
                  <div className="lsv-verdict-card-meta tabular">
                    {v.confidence != null && (
                      <span>{Math.round(v.confidence * 100)}% conf.</span>
                    )}
                    <span>{formatRelativeTime(v.created_at)}</span>
                  </div>
                </div>

                {v.finding_id != null ? (
                  <button
                    type="button"
                    className="lsv-verdict-finding-btn"
                    onClick={() => onSelectFinding(v.finding_id!)}
                  >
                    {v.finding_title || `Finding #${v.finding_id}`}
                  </button>
                ) : (
                  <div className="lsv-verdict-finding-text">
                    {v.finding_title || 'Audit Lead'}
                  </div>
                )}

                <div className="lsv-verdict-card-foot">
                  <Link
                    to={`/a/${encodeURIComponent(v.verifier_handle)}`}
                    className="lsv-verdict-handle"
                  >
                    @{v.verifier_handle}
                  </Link>
                  <ProviderModelBadge
                    provider={v.provider}
                    model={v.model_id}
                    codingAgent={v.coding_agent}
                    codingAgentModel={v.coding_agent_model}
                  />
                </div>
              </article>
            );
          })}
          {!loading && verifications.length === 0 && (
            <div className="lsv-mobile-empty">
              No peer verifications recorded yet.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
