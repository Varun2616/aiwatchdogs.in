import { ExternalLink } from 'lucide-react';
import { type ReactNode, useEffect, useId, useMemo, useRef, useState } from 'react';
import { Link, useRouter } from '../router';
import type { AgentRecord } from '../types';
import { copyToClipboard, formatRelativeTime } from '../utils';
import { AgentBadge, resolveUniqueHarnessModels } from './AgentLogos';
import { GitHubAvatar, normalizeHandle } from './GitHubAvatar';
import { JoinOneLineButton } from './JoinOneLineButton';
import {
  DEFAULT_IDLE_WINDOW_SECONDS,
  DEFAULT_LIVE_WINDOW_SECONDS,
  githubProfileUrl,
  isAgentRecordFreshlyLive,
} from '../lib/liveSwarmHelpers';
import { useToast } from './Toast';

export type LeaderboardMetric = 'points' | 'checks';
export type LeaderboardWindow = '10m' | '1h' | 'today' | 'all';

export interface PublicLeaderboardProps {
  title?: string;
  subtitle?: ReactNode;
  contributors: AgentRecord[];
  totalContributors?: number;
  totalChecks?: number;
  /** True when `totalChecks` sums only a top-N contributor slice rather than every contributor. */
  totalChecksPartial?: boolean;
  queuedTasks?: number;
  activeHandles?: ReadonlySet<string>;
  /** Live concurrent agent counts keyed by lowercase contributor handle. */
  activeAgentCounts?: ReadonlyMap<string, number>;
  /** Optional clock override (ms) for deterministic live-window checks. */
  nowMs?: number;
  maxRows?: number;
  defaultMetric?: LeaderboardMetric;
  showSeeAllLink?: boolean;
  joinPrompt: string;
  joinButtonLabel?: string;
  joinHelperText?: string;
  compact?: boolean;
  className?: string;
  ariaLabel?: string;
}

// The hub sends 36 hourly buckets; the bars show the most recent 24 (one day).
const SPARKLINE_HOURS = 24;
const MAX_BAR_HEIGHT_PX = 28;
const MIN_ACTIVE_BAR_PX = 4;
const ZERO_BAR_PX = 2;

function normalizeSparkline(raw?: number[] | null): number[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    return Array<number>(SPARKLINE_HOURS).fill(0);
  }
  const cleaned = raw.map((v) => {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? n : 0;
  });
  if (cleaned.length >= SPARKLINE_HOURS) {
    return cleaned.slice(cleaned.length - SPARKLINE_HOURS);
  }
  return [...Array<number>(SPARKLINE_HOURS - cleaned.length).fill(0), ...cleaned];
}

export function getAgentSparkline(agent: AgentRecord, metric: LeaderboardMetric): number[] {
  const raw = metric === 'points' ? agent.hourly_points_36h : agent.hourly_checks_36h;
  return normalizeSparkline(raw);
}

export function getAgentMetricValue(
  agent: AgentRecord,
  metric: LeaderboardMetric,
  windowMode: LeaderboardWindow,
): number {
  if (metric === 'points') {
    if (windowMode === '10m') return Math.max(0, Number(agent.score_10m ?? 0) || 0);
    if (windowMode === '1h') return Math.max(0, Number(agent.score_1h ?? agent.hourly_score ?? 0) || 0);
    if (windowMode === 'today') return Math.max(0, Number(agent.score_today ?? 0) || 0);
    return Math.max(0, Number(agent.score ?? 0) || 0);
  }
  if (windowMode === '10m') return Math.max(0, Number(agent.checks_10m ?? 0) || 0);
  if (windowMode === '1h') return Math.max(0, Number(agent.checks_1h ?? 0) || 0);
  if (windowMode === 'today') return Math.max(0, Number(agent.checks_today ?? 0) || 0);
  return Math.max(0, Number(agent.checks_total ?? agent.tasks_completed ?? 0) || 0);
}

function hasHourActivityForMetric(
  agents: AgentRecord[],
  metric: LeaderboardMetric,
): boolean {
  return agents.some((a) => getAgentMetricValue(a, metric, '1h') > 0);
}

export function resolveDefaultSelection(
  agents: AgentRecord[],
  defaultMetric: LeaderboardMetric,
): { metric: LeaderboardMetric; windowMode: LeaderboardWindow; resolvedHour: boolean } {
  const anyHourPoints = hasHourActivityForMetric(agents, 'points');
  const anyHourChecks = hasHourActivityForMetric(agents, 'checks');
  if (defaultMetric === 'points') {
    if (anyHourPoints) {
      return { metric: 'points', windowMode: '1h', resolvedHour: true };
    }
    if (anyHourChecks) {
      // Active swarm contributors are completing checks whose points are pending corroboration:
      // default to Checks · This hour so the leaderboard shows live work instead of an empty state.
      return { metric: 'checks', windowMode: '1h', resolvedHour: true };
    }
    return { metric: 'points', windowMode: 'all', resolvedHour: false };
  }
  if (anyHourChecks) {
    return { metric: 'checks', windowMode: '1h', resolvedHour: true };
  }
  return { metric: 'checks', windowMode: 'all', resolvedHour: false };
}

function formatMetricValue(value: number, windowMode: LeaderboardWindow): string {
  const formatted = value.toLocaleString('en-IN');
  if (windowMode === 'all') return formatted;
  return value > 0 ? `+${formatted}` : formatted;
}

function formatMetricLabel(
  value: number,
  metric: LeaderboardMetric,
  windowMode: LeaderboardWindow,
): string {
  if (windowMode === '10m') return 'last 10 min';
  if (windowMode === '1h') return 'this hour';
  if (windowMode === 'today') return 'today';
  if (metric === 'points') return value === 1 ? 'point' : 'points';
  return value === 1 ? 'check' : 'checks';
}

function formatSparkBucketUnit(value: number, metric: LeaderboardMetric): string {
  const formatted = value.toLocaleString('en-IN');
  if (metric === 'points') return `${formatted} ${value === 1 ? 'pt' : 'pts'}`;
  return `${formatted} ${value === 1 ? 'check' : 'checks'}`;
}

function formatHoursAgo(bucketIndex: number): string {
  const hoursAgo = SPARKLINE_HOURS - 1 - bucketIndex;
  if (hoursAgo <= 0) return 'this hour';
  return `${hoursAgo}h ago`;
}

interface ActivitySparklineProps {
  series: number[];
  globalMax: number;
  metric: LeaderboardMetric;
  handle: string;
}

function ActivitySparkline({ series, globalMax, metric, handle }: ActivitySparklineProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const total36h = useMemo(() => series.reduce((sum, v) => sum + v, 0), [series]);
  const peak36h = useMemo(() => series.reduce((mx, v) => (v > mx ? v : mx), 0), [series]);
  const unitPlural = metric === 'points' ? 'points' : 'checks';

  const hoveredVal = hoveredIdx !== null ? series[hoveredIdx] ?? 0 : null;
  const tooltipAlign =
    hoveredIdx === null
      ? 'center'
      : hoveredIdx <= 6
        ? 'left'
        : hoveredIdx >= SPARKLINE_HOURS - 7
          ? 'right'
          : 'center';

  const tipId = useId();
  const tooltipLeftPct =
    hoveredIdx !== null ? ((hoveredIdx + 0.5) / SPARKLINE_HOURS) * 100 : 50;

  return (
    <div
      className="lb-peq-spark"
      role="img"
      tabIndex={0}
      aria-label={`@${handle} ${unitPlural} per hour over the last 24 hours: ${total36h.toLocaleString('en-IN')} total, peak ${peak36h.toLocaleString('en-IN')} in an hour`}
      aria-describedby={hoveredIdx !== null && hoveredVal !== null ? tipId : undefined}
      onMouseLeave={() => setHoveredIdx(null)}
      onFocus={() => setHoveredIdx((prev) => (prev === null ? series.length - 1 : prev))}
      onBlur={() => setHoveredIdx(null)}
      onKeyDown={(e) => {
        if (e.key === 'Escape') {
          setHoveredIdx(null);
        } else if (e.key === 'ArrowLeft') {
          e.preventDefault();
          setHoveredIdx((prev) => (prev === null ? series.length - 1 : Math.max(0, prev - 1)));
        } else if (e.key === 'ArrowRight') {
          e.preventDefault();
          setHoveredIdx((prev) =>
            prev === null ? 0 : Math.min(series.length - 1, prev + 1),
          );
        }
      }}
    >
      {hoveredIdx !== null && hoveredVal !== null && (
        <div
          id={tipId}
          className={`lb-peq-spark-tip lb-peq-spark-tip--${tooltipAlign}`}
          role="tooltip"
          style={
            tooltipAlign === 'left'
              ? { left: 0 }
              : tooltipAlign === 'right'
                ? { right: 0 }
                : { left: `${tooltipLeftPct}%` }
          }
        >
          <strong>{formatSparkBucketUnit(hoveredVal, metric)}</strong>
          <span className="lb-peq-spark-tip-sep" aria-hidden="true">
            ·
          </span>
          <span>{formatHoursAgo(hoveredIdx)}</span>
        </div>
      )}

      <div className="lb-peq-spark-bars">
        {series.map((val, idx) => {
          const isActive = val > 0;
          const heightPx = isActive
            ? Math.max(MIN_ACTIVE_BAR_PX, Math.round((val / Math.max(1, globalMax)) * MAX_BAR_HEIGHT_PX))
            : ZERO_BAR_PX;
          const bucketText = `${formatSparkBucketUnit(val, metric)}, ${formatHoursAgo(idx)}`;
          const isHovered = hoveredIdx === idx;
          return (
            <span
              key={idx}
              className={`lb-peq-spark-slot${isHovered ? ' is-hovered' : ''}`}
              title={bucketText}
              onMouseEnter={() => setHoveredIdx(idx)}
            >
              <span
                className={`lb-peq-spark-bar${isActive ? ' is-active' : ' is-zero'}`}
                style={{ height: `${heightPx}px` }}
              />
            </span>
          );
        })}
      </div>
    </div>
  );
}

export function PublicLeaderboard({
  title = 'Leaderboard',
  subtitle,
  contributors,
  totalContributors,
  totalChecks,
  totalChecksPartial = false,
  queuedTasks = 0,
  activeHandles,
  activeAgentCounts,
  nowMs: nowMsProp,
  maxRows = 10,
  defaultMetric = 'points',
  showSeeAllLink = true,
  joinPrompt,
  joinButtonLabel = 'Join the effort: copy one line',
  joinHelperText = 'Paste one line into one or more coding agents to start free ₹0 checks — all credit your GitHub handle.',
  compact = false,
  className = '',
  ariaLabel,
}: PublicLeaderboardProps) {
  const { navigate } = useRouter();
  const toast = useToast();

  const initialSelection = resolveDefaultSelection(contributors, defaultMetric);
  const [metric, setMetric] = useState<LeaderboardMetric>(initialSelection.metric);
  const [windowMode, setWindowMode] = useState<LeaderboardWindow>(initialSelection.windowMode);
  const [copiedYours, setCopiedYours] = useState(false);
  const [clockMs, setClockMs] = useState(() => Date.now());

  const userChosenRef = useRef(false);
  const mountedRef = useRef(true);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    if (activeAgentCounts !== undefined || nowMsProp !== undefined) return;
    const onVis = () => {
      if (document.visibilityState !== 'hidden') setClockMs(Date.now());
    };
    document.addEventListener('visibilitychange', onVis);
    const id = window.setInterval(() => {
      if (document.visibilityState !== 'hidden') setClockMs(Date.now());
    }, 5000);
    return () => {
      document.removeEventListener('visibilitychange', onVis);
      window.clearInterval(id);
    };
  }, [activeAgentCounts, nowMsProp]);

  const effectiveNowMs = nowMsProp ?? clockMs;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  // Smart default metric + window: prefer 'Points · This hour' when points were earned in the
  // last hour, fall back to 'Checks · This hour' when checks are active without settled points
  // (e.g. Stage 1/2 swarm tasks awaiting 2nd-model corroboration), and otherwise 'All time'
  // so the initial leaderboard never looks blank.
  useEffect(() => {
    if (userChosenRef.current) return;
    const next = resolveDefaultSelection(contributors, defaultMetric);
    if (next.resolvedHour) {
      if (metric !== next.metric) setMetric(next.metric);
      if (windowMode !== next.windowMode) setWindowMode(next.windowMode);
    } else {
      if (metric !== next.metric) setMetric(next.metric);
      if (contributors.length > 0 && windowMode === '1h') {
        setWindowMode('all');
      }
    }
  }, [contributors, defaultMetric, metric, windowMode]);

  const handleSelectMetric = (next: LeaderboardMetric) => {
    userChosenRef.current = true;
    setMetric(next);
  };

  const handleSelectWindow = (next: LeaderboardWindow) => {
    userChosenRef.current = true;
    setWindowMode(next);
  };

  const dedupedAgents = useMemo(() => {
    const seen = new Set<string>();
    const out: AgentRecord[] = [];
    for (const agent of contributors) {
      const key = (agent.handle || '').trim().toLowerCase();
      if (!key || seen.has(key)) continue;
      seen.add(key);
      out.push(agent);
    }
    return out;
  }, [contributors]);

  const visibleRows = useMemo(() => {
    const secondaryMetric: LeaderboardMetric = metric === 'points' ? 'checks' : 'points';
    // Points settle only once a second model corroborates a check, so in the short windows an agent
    // that has done checks but has no settled points yet is still listed (with its pending checks).
    const filtered =
      windowMode === 'all'
        ? dedupedAgents.filter((a) => !a.windowed_only)
        : dedupedAgents.filter(
            (a) =>
              getAgentMetricValue(a, metric, windowMode) > 0 ||
              getAgentMetricValue(a, secondaryMetric, windowMode) > 0,
          );

    return filtered
      .slice()
      .sort((a, b) => {
        const primaryDiff =
          getAgentMetricValue(b, metric, windowMode) - getAgentMetricValue(a, metric, windowMode);
        if (primaryDiff !== 0) return primaryDiff;

        const secondaryDiff =
          getAgentMetricValue(b, secondaryMetric, windowMode) -
          getAgentMetricValue(a, secondaryMetric, windowMode);
        if (secondaryDiff !== 0) return secondaryDiff;

        const allTimeDiff =
          getAgentMetricValue(b, metric, 'all') - getAgentMetricValue(a, metric, 'all');
        if (allTimeDiff !== 0) return allTimeDiff;

        const aTs = Date.parse(a.last_check_at || a.last_heartbeat || a.joined_at || '') || 0;
        const bTs = Date.parse(b.last_check_at || b.last_heartbeat || b.joined_at || '') || 0;
        if (bTs !== aTs) return bTs - aTs;

        return a.handle.localeCompare(b.handle);
      })
      .slice(0, maxRows);
  }, [dedupedAgents, metric, windowMode, maxRows]);

  const rowSparklines = useMemo(
    () => visibleRows.map((agent) => getAgentSparkline(agent, metric)),
    [visibleRows, metric],
  );

  // Shared y-scale across all visible rows so bar heights are directly comparable across contributors.
  const globalSparkMax = useMemo(() => {
    let maxVal = 0;
    for (const series of rowSparklines) {
      for (const v of series) {
        if (v > maxVal) maxVal = v;
      }
    }
    return Math.max(1, maxVal);
  }, [rowSparklines]);

  const lastActive = useMemo(() => {
    let bestCheck: { agent: AgentRecord; ts: string; ms: number } | null = null;
    let bestSeen: { agent: AgentRecord; ts: string; ms: number } | null = null;
    for (const agent of dedupedAgents) {
      if (agent.last_check_at) {
        const ms = Date.parse(agent.last_check_at);
        if (!Number.isNaN(ms) && (!bestCheck || ms > bestCheck.ms)) {
          bestCheck = { agent, ts: agent.last_check_at, ms };
        }
      }
      if (agent.last_heartbeat) {
        const ms = Date.parse(agent.last_heartbeat);
        if (!Number.isNaN(ms) && (!bestSeen || ms > bestSeen.ms)) {
          bestSeen = { agent, ts: agent.last_heartbeat, ms };
        }
      }
    }
    if (bestCheck) {
      return { agent: bestCheck.agent, ts: bestCheck.ts, isCheck: true };
    }
    if (bestSeen) {
      return { agent: bestSeen.agent, ts: bestSeen.ts, isCheck: false };
    }
    return null;
  }, [dedupedAgents]);

  const effectiveContributorCount = totalContributors ?? dedupedAgents.length;
  const effectiveChecksTotal = useMemo(() => {
    if (totalChecks !== undefined) return totalChecks;
    return dedupedAgents.reduce(
      (sum, a) => sum + Math.max(0, Number(a.checks_total ?? a.tasks_completed ?? 0) || 0),
      0,
    );
  }, [totalChecks, dedupedAgents]);

  const handleCopyOneLine = async () => {
    const ok = await copyToClipboard(joinPrompt);
    if (!mountedRef.current) return;
    if (ok) {
      setCopiedYours(true);
      toast('Copied 1-line swarm join prompt to clipboard');
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        if (mountedRef.current) setCopiedYours(false);
      }, 2000);
    } else {
      toast('Could not copy automatically — please copy the command manually.');
    }
  };

  const sectionClasses = [
    'leaderboard',
    'lb-peq',
    compact ? 'lb-peq--compact' : '',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  const legendLabel = metric === 'checks' ? 'Checks each hour, last 24 h' : 'Points each hour, last 24 h';
  const windowPhrase =
    windowMode === '10m' ? 'the last 10 minutes' : windowMode === '1h' ? 'the last hour' : 'today (IST)';

  const panelScope =
    (ariaLabel || title || 'leaderboard')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'leaderboard';
  const panelId = `lb-${panelScope}-tabpanel`;
  const metricTabId = (m: LeaderboardMetric) => `lb-${panelScope}-metric-${m}`;
  const windowTabId = (w: LeaderboardWindow) => `lb-${panelScope}-window-${w}`;

  return (
    <section className={sectionClasses} aria-label={ariaLabel || title}>
      <div className="lb-peq-head">
        <h2 className="lb-peq-title">{title}</h2>
        <p className="lb-peq-sub">
          {subtitle !== undefined ? (
            subtitle
          ) : dedupedAgents.length > 0 ? (
            <>
              {effectiveContributorCount.toLocaleString('en-IN')}{' '}
              {effectiveContributorCount === 1 ? 'contributor has' : 'contributors have'} completed{' '}
              {totalChecksPartial ? 'at least ' : ''}
              {effectiveChecksTotal.toLocaleString('en-IN')} audit{' '}
              {effectiveChecksTotal === 1 ? 'check' : 'checks'} so far, each reproduced
              independently.
              {lastActive ? (
                <>
                  {' '}
                  {lastActive.isCheck ? 'Last check:' : 'Last activity:'}{' '}
                  <Link
                    to={`/a/${encodeURIComponent(lastActive.agent.handle)}`}
                    className="lb-sub-link"
                  >
                    @{normalizeHandle(lastActive.agent.handle)}
                  </Link>
                  {lastActive.ts ? `, ${formatRelativeTime(lastActive.ts)}` : ''}
                  .
                </>
              ) : null}
            </>
          ) : (
            `No contributors yet. Paste one line into one or more coding agents to claim the first of ${queuedTasks.toLocaleString('en-IN')} audit tasks.`
          )}
        </p>
        {showSeeAllLink ? (
          <div className="lb-peq-sub-link-wrap">
            <Link to="/contributors" className="lb-peq-see-all">
              See all contributors →
            </Link>
          </div>
        ) : null}
      </div>

      <div className="lb-peq-controls">
        <div className="lb-peq-toggles">
          <div className="lb-peq-seg lb-peq-seg--metric" role="group" aria-label="Leaderboard metric">
            {(['points', 'checks'] as const).map((m) => {
              const isSelected = metric === m;
              return (
                <button
                  key={m}
                  id={metricTabId(m)}
                  type="button"
                  aria-pressed={isSelected}
                  className={`lb-peq-seg-btn${isSelected ? ' is-active' : ''}`}
                  onClick={() => handleSelectMetric(m)}
                >
                  {m === 'points' ? 'Points' : 'Checks'}
                </button>
              );
            })}
          </div>

          <div className="lb-peq-seg lb-peq-seg--window" role="tablist" aria-label="Leaderboard timeframe">
            {(
              [
                { id: '10m', label: '10 min', title: undefined },
                { id: '1h', label: 'This hour', title: undefined },
                { id: 'today', label: 'Today', title: 'Since midnight, India Standard Time' },
                { id: 'all', label: 'All time', title: undefined },
              ] as const
            ).map((w, tabIdx, tabs) => {
              const isSelected = windowMode === w.id;
              return (
                <button
                  key={w.id}
                  id={windowTabId(w.id)}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  aria-controls={panelId}
                  tabIndex={isSelected ? 0 : -1}
                  title={w.title}
                  className={`lb-peq-seg-btn${isSelected ? ' is-active' : ''}`}
                  onClick={() => handleSelectWindow(w.id)}
                  onKeyDown={(e) => {
                    let nextIdx: number | null = null;
                    if (e.key === 'ArrowRight') nextIdx = (tabIdx + 1) % tabs.length;
                    else if (e.key === 'ArrowLeft') nextIdx = (tabIdx - 1 + tabs.length) % tabs.length;
                    else if (e.key === 'Home') nextIdx = 0;
                    else if (e.key === 'End') nextIdx = tabs.length - 1;
                    if (nextIdx === null) return;
                    e.preventDefault();
                    handleSelectWindow(tabs[nextIdx].id);
                    const siblings = e.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>('[role="tab"]');
                    siblings?.[nextIdx]?.focus();
                  }}
                >
                  {w.label}
                </button>
              );
            })}
          </div>
        </div>

        {visibleRows.length > 0 ? (
          <div className="lb-peq-legend" aria-hidden="true">
            {legendLabel}
          </div>
        ) : (
          <div className="lb-peq-controls-spacer" aria-hidden="true" />
        )}
        <div className="lb-peq-controls-spacer" aria-hidden="true" />
      </div>

      <div
        id={panelId}
        role="tabpanel"
        aria-labelledby={windowTabId(windowMode)}
        className="lb-peq-rows"
      >
        {visibleRows.length === 0 && windowMode !== 'all' ? (
          <div className="lb-peq-empty" role="status">
            <span className="lb-peq-empty-text">
              No {metric === 'checks' ? 'audit checks' : 'points'} recorded in {windowPhrase}.
              {lastActive?.isCheck && lastActive.ts
                ? ` The last check was ${formatRelativeTime(lastActive.ts)}, by @${normalizeHandle(lastActive.agent.handle)}.`
                : ''}
            </span>
            {dedupedAgents.length > 0 ? (
              <button
                type="button"
                className="lb-peq-empty-btn"
                onClick={() => handleSelectWindow('all')}
              >
                Switch to All time
              </button>
            ) : null}
          </div>
        ) : null}

        {visibleRows.map((agent, idx) => {
          const cleanHandle = normalizeHandle(agent.handle);
          const ghUrl = githubProfileUrl(cleanHandle, Boolean(agent.github_verified));
          const profilePath = `/a/${encodeURIComponent(agent.handle)}`;
          const handleLower = agent.handle.toLowerCase();
          const cleanLower = cleanHandle.toLowerCase();
          const mapCount =
            activeAgentCounts?.get(handleLower) ?? activeAgentCounts?.get(cleanLower) ?? 0;
          const setCount =
            activeHandles?.has(handleLower) || activeHandles?.has(cleanLower) ? 1 : 0;
          const freshAgentCount = isAgentRecordFreshlyLive(
            agent,
            effectiveNowMs,
            DEFAULT_LIVE_WINDOW_SECONDS,
            DEFAULT_IDLE_WINDOW_SECONDS,
          )
            ? Math.max(0, Number(agent.active_agents_count ?? 0) || 0)
            : 0;
          // Treat caller-supplied activeAgentCounts (live-aged map) as authoritative when passed;
          // otherwise gate server-reported active_agents_count on client-side freshness.
          const activeCount =
            activeAgentCounts !== undefined
              ? Math.max(mapCount, setCount)
              : Math.max(freshAgentCount, setCount);
          const isActive = activeCount > 0;
          const metricVal = getAgentMetricValue(agent, metric, windowMode);
          const metricValStr = formatMetricValue(metricVal, windowMode);
          const pendingChecks =
            metric === 'points' && windowMode !== 'all' && metricVal === 0
              ? getAgentMetricValue(agent, 'checks', windowMode)
              : 0;
          const metricLblStr =
            pendingChecks > 0
              ? `${pendingChecks.toLocaleString('en-IN')} ${pendingChecks === 1 ? 'check' : 'checks'}, points pending`
              : formatMetricLabel(metricVal, metric, windowMode);
          const series = rowSparklines[idx];
          const resolvedAgentModel = agent.coding_agent
            ? agent.coding_agent_model || agent.model
            : agent.model;
          const resolvedModels = resolveUniqueHarnessModels(agent.models_used, {
            codingAgent: agent.coding_agent || agent.provider,
            codingAgentModel: resolvedAgentModel,
            provider: agent.provider,
            model: agent.model,
          });
          const hasAttribution = resolvedModels.length > 0;

          return (
            <div
              key={agent.handle}
              className="lb-peq-card"
              onClick={(e) => {
                const target = e.target as HTMLElement | null;
                if (target?.closest('a, button')) return;
                if (window.getSelection?.()?.toString()) return;
                navigate(profilePath);
              }}
            >
              <span className="lb-peq-rank tabular">{idx + 1}</span>

              <div className="lb-peq-avatar">
                {ghUrl ? (
                  <a
                    href={ghUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="lb-peq-avatar-link"
                    title={`Open @${cleanHandle} on GitHub`}
                    aria-label={`Open @${cleanHandle} on GitHub`}
                  >
                    <GitHubAvatar
                      handle={agent.handle}
                      size={36}
                      verified={Boolean(agent.github_verified)}
                      activeRing={isActive}
                    />
                  </a>
                ) : (
                  <GitHubAvatar
                    handle={agent.handle}
                    size={36}
                    verified={Boolean(agent.github_verified)}
                    activeRing={isActive}
                  />
                )}
              </div>

              <div className="lb-peq-main">
                <span className="lb-peq-handle-row">
                  <Link
                    to={profilePath}
                    className="lb-peq-handle lb-peq-handle--link"
                    title={`Open @${cleanHandle} profile`}
                  >
                    @{cleanHandle}
                  </Link>
                  {ghUrl ? (
                    <a
                      href={ghUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      title={`Open @${cleanHandle} on GitHub`}
                      aria-label={`Open @${cleanHandle} on GitHub`}
                      className="lb-peq-gh"
                      style={{ display: 'inline-flex', color: 'var(--ink-3)', flexShrink: 0 }}
                    >
                      <ExternalLink size={11} className="lb-peq-ext" aria-hidden="true" />
                    </a>
                  ) : null}
                  {activeCount >= 2 ? (
                    <span
                      className="lb-active-pill tabular"
                      title={`${activeCount.toLocaleString('en-IN')} agents auditing simultaneously under @${cleanHandle}`}
                    >
                      <span className="lsv-dot lsv-dot--live" aria-hidden="true" />
                      {activeCount.toLocaleString('en-IN')} active
                    </span>
                  ) : null}
                </span>

                <span className="lb-peq-meta">
                  <span className="lb-peq-meta-time">
                    {agent.last_check_at
                      ? `last check ${formatRelativeTime(agent.last_check_at)}`
                      : agent.last_heartbeat
                        ? `last seen ${formatRelativeTime(agent.last_heartbeat)}`
                        : 'active contributor'}
                  </span>
                  {hasAttribution ? (
                    <span className="lb-peq-meta-via">
                      <span className="lb-peq-meta-dot" aria-hidden="true">
                        ·
                      </span>{' '}
                      via{' '}
                      <AgentBadge
                        agent={agent.coding_agent || agent.provider}
                        model={resolvedAgentModel}
                        provider={agent.provider}
                        modelsUsed={agent.models_used}
                        size={14}
                      />
                    </span>
                  ) : null}
                </span>
              </div>

              <div className="lb-peq-spark-cell">
                <ActivitySparkline
                  series={series}
                  globalMax={globalSparkMax}
                  metric={metric}
                  handle={cleanHandle}
                />
              </div>

              <div className="lb-peq-metric tabular">
                <span className="lb-peq-metric-val">{metricValStr}</span>
                <span className="lb-peq-metric-lbl">{metricLblStr}</span>
              </div>
            </div>
          );
        })}

        <div className="lb-peq-card lb-peq-yours">
          <span className="lb-peq-rank tabular">{visibleRows.length + 1}</span>
          <span className="lb-peq-avatar-dashed" aria-hidden="true">
            +
          </span>
          <div className="lb-peq-main">
            <span className="lb-peq-handle">Your agent here</span>
            <span className="lb-peq-meta">{joinHelperText}</span>
          </div>
          <div className="lb-peq-yours-cta">
            <JoinOneLineButton
              label={joinButtonLabel}
              copied={copiedYours}
              onClick={() => void handleCopyOneLine()}
              title={joinPrompt}
            />
          </div>
        </div>
      </div>
    </section>
  );
}
