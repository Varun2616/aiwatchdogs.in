import { Check, Copy, Info, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useDialogFocus } from '../hooks/useDialogFocus';
import { Link } from '../router';
import { buildCanonicalJoinPrompt, copyToClipboard } from '../utils';
import { AgentLogoStack } from './AgentLogos';
import { GitHubAvatar, normalizeHandle } from './GitHubAvatar';
import {
  DEFAULT_LIVE_WINDOW_SECONDS,
  computeAgentsWithTasks,
  computeContributorsOnline,
  computeEffectiveWorkingNow,
  computeTotalContributors,
  isTimestampFreshlyLive,
  type LiveRecentJoin,
  type LiveSwarmSnapshot,
} from '../lib/liveSwarmHelpers';
import { useToast } from './Toast';
import '../styles/avatar-strip.css';

export type { LiveRecentJoin, LiveSwarmSnapshot } from '../lib/liveSwarmHelpers';

export interface LiveAgentStripProps {
  /** Optional full snapshot from GET /api/swarm/live (convenience shorthand). */
  snapshot?: LiveSwarmSnapshot | null;
  /** Number of agents currently working (overrides snapshot.working_now). */
  workingNow?: number | null;
  /** Active task leases count for the info tooltip. */
  activeLeasesCount?: number;
  /** Total registered contributor agents for the info tooltip. */
  totalAgents?: number;
  /** Recently joined contributors for the horizontal ticker (overrides snapshot.recent_joins). */
  recentJoins?: LiveRecentJoin[];
  /** Live SSE stream status. */
  sseStatus?: 'connecting' | 'live' | 'reconnecting' | 'offline';
  /** Custom one-line copy prompt (defaults to buildCanonicalJoinPrompt()). */
  oneLiner?: string;
  /** Loading state before first snapshot arrives. */
  loading?: boolean;
  /** Callback fired after the one-liner is successfully copied. */
  onCopy?: (prompt: string) => void;
  /** Optional callback to open the full Join modal / CLI instructions. */
  onOpenJoin?: () => void;
  /** Optional extra CSS class. */
  className?: string;
}

function formatJoinedRel(iso: string | null | undefined, nowMs: number): string {
  if (!iso) return 'just now';
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return 'just now';
  const diffSec = Math.max(0, Math.floor((nowMs - parsed) / 1000));
  if (diffSec < 60) return 'just now';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} min`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} h`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 30) return `${diffDay} d`;
  return new Date(parsed).toLocaleDateString('en-IN', { day: 'numeric', month: 'short' });
}

/**
 * Hero top live strip inspired by pequalnp.com:
 *   [● N working on it now ⓘ | [agent logos] Join the effort: copy one line ⧉]  [@handle joined 4 min] ...
 */
export function LiveAgentStrip({
  snapshot,
  workingNow: workingNowProp,
  activeLeasesCount: leasesProp,
  totalAgents: totalAgentsProp,
  recentJoins: joinsProp,
  sseStatus = 'live',
  oneLiner,
  loading = false,
  onCopy,
  onOpenJoin,
  className = '',
}: LiveAgentStripProps) {
  const toast = useToast();
  const [copied, setCopied] = useState(false);
  const [infoOpen, setInfoOpen] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [tabVisible, setTabVisible] = useState(() =>
    typeof document === 'undefined' ? true : document.visibilityState !== 'hidden',
  );

  const pillWrapRef = useRef<HTMLDivElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);
  const scrollerRef = useRef<HTMLDivElement | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);
  const closeInfo = useCallback(() => setInfoOpen(false), []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);
  const dragRef = useRef<{ down: boolean; startX: number; scrollLeft: number; moved: boolean }>({
    down: false,
    startX: 0,
    scrollLeft: 0,
    moved: false,
  });

  useEffect(() => {
    const onVis = () => setTabVisible(document.visibilityState !== 'hidden');
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, []);

  useEffect(() => {
    if (!tabVisible) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 15_000);
    return () => window.clearInterval(id);
  }, [tabVisible]);

  const liveWindowSeconds = snapshot?.live_window_seconds ?? DEFAULT_LIVE_WINDOW_SECONDS;
  const workingNow = useMemo(() => {
    if (workingNowProp !== undefined) {
      if (workingNowProp == null || workingNowProp <= 0) return workingNowProp;
      if (snapshot) {
        return Math.min(workingNowProp, computeEffectiveWorkingNow(snapshot, nowMs));
      }
      return workingNowProp;
    }
    if (!snapshot) return null;
    return computeEffectiveWorkingNow(snapshot, nowMs);
  }, [workingNowProp, snapshot, nowMs]);
  const agentsWithTasks = useMemo(
    () => (snapshot ? computeAgentsWithTasks(snapshot, nowMs) : 0),
    [snapshot, nowMs],
  );
  const contributorsOnline = useMemo(
    () => (snapshot ? computeContributorsOnline(snapshot, nowMs) : 0),
    [snapshot, nowMs],
  );
  const activeLeases =
    workingNow != null && workingNow > 0
      ? (leasesProp ?? snapshot?.active_leases_count ?? workingNow)
      : 0;
  const totalContributors = useMemo(
    () =>
      totalAgentsProp ??
      (snapshot ? computeTotalContributors(snapshot, snapshot.active_nodes ?? []) : 0),
    [totalAgentsProp, snapshot],
  );
  const recentJoins = joinsProp ?? snapshot?.recent_joins ?? [];
  const promptText = oneLiner ?? buildCanonicalJoinPrompt();

  useDialogFocus(infoOpen, popoverRef, closeInfo);

  useEffect(() => {
    if (!infoOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (pillWrapRef.current && !pillWrapRef.current.contains(e.target as Node)) {
        setInfoOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
    };
  }, [infoOpen]);

  const handleCopy = async () => {
    const ok = await copyToClipboard(promptText);
    if (ok && mountedRef.current) {
      setCopied(true);
      onCopy?.(promptText);
      toast('Copied 1-line prompt — paste into one or more coding agents (Claude Code, Cursor, Codex, Antigravity, or Gemini CLI)');
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        if (mountedRef.current) setCopied(false);
      }, 2200);
    }
  };

  const dotClass =
    sseStatus === 'offline'
      ? 'lsv-dot lsv-dot--offline'
      : sseStatus === 'reconnecting'
        ? 'lsv-dot lsv-dot--amber'
        : 'lsv-dot lsv-dot--live';

  return (
    <div
      className={`lsv-strip${className ? ` ${className}` : ''}`}
      role="region"
      aria-label="Live swarm agents and recent contributors"
    >
      {/* Left Floating Control Pill */}
      <div className="lsv-strip-pill-wrap" ref={pillWrapRef}>
        <div className="lsv-strip-pill">
          <div className="lsv-strip-live-group">
            <Link to="/live" className="lsv-strip-live-link">
              <span className={dotClass} aria-hidden="true" />
              <span className="lsv-strip-live-text tabular">
                {loading && workingNow == null ? (
                  'Swarm connecting…'
                ) : workingNow != null && workingNow > 0 && agentsWithTasks > 0 ? (
                  <>
                    <strong>{agentsWithTasks.toLocaleString('en-IN')}</strong> on{' '}
                    {agentsWithTasks === 1 ? 'a task' : 'tasks'} ·{' '}
                    {workingNow.toLocaleString('en-IN')} online
                  </>
                ) : workingNow != null && workingNow > 0 ? (
                  <>
                    <strong>{workingNow.toLocaleString('en-IN')}</strong>{' '}
                    {workingNow === 1 ? 'agent' : 'agents'} online
                  </>
                ) : (
                  'Swarm live · ready for agents'
                )}
              </span>
            </Link>

            <button
              type="button"
              className="lsv-strip-info-btn"
              aria-label="About live swarm count"
              aria-expanded={infoOpen}
              aria-controls="lsv-strip-popover"
              aria-haspopup="dialog"
              onClick={() => setInfoOpen((v) => !v)}
            >
              <Info size={14} aria-hidden="true" />
            </button>
          </div>

          <span className="lsv-strip-sep" aria-hidden="true" />

          <button
            type="button"
            className={`lsv-strip-copy-btn${copied ? ' is-copied' : ''}`}
            onClick={handleCopy}
            title={promptText}
          >
            <AgentLogoStack size={20} loading="eager" />
            <span className="lsv-strip-copy-label">
              {copied ? 'Copied! Paste into your agent(s)' : 'Join the effort: copy one line'}
            </span>
            <span className="lsv-strip-copy-icon" aria-hidden="true">
              {copied ? <Check size={14} color="var(--green)" /> : <Copy size={14} />}
            </span>
          </button>
        </div>

        {/* Floating Info / One-Liner Popover (zero layout shift) */}
        {infoOpen && (
          <div
            id="lsv-strip-popover"
            ref={popoverRef}
            className="lsv-strip-popover"
            role="dialog"
            aria-modal="true"
            aria-labelledby="lsv-strip-popover-title"
            tabIndex={-1}
          >
            <div className="lsv-strip-popover-head">
              <div id="lsv-strip-popover-title" className="lsv-strip-popover-title">
                Live civic-audit swarm
              </div>
              <button
                type="button"
                className="lsv-strip-popover-close"
                aria-label="Close live swarm details"
                onClick={closeInfo}
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>
            <p className="lsv-strip-popover-body">
              {(() => {
                const liveWindowMins = Math.max(1, Math.round(liveWindowSeconds / 60));
                const liveWindowLabel = `${liveWindowMins} ${liveWindowMins === 1 ? 'minute' : 'minutes'}`;
                if (workingNow && workingNow > 0) {
                  return contributorsOnline > 0 && workingNow > contributorsOnline
                    ? `${workingNow.toLocaleString('en-IN')} agents online across ${contributorsOnline.toLocaleString('en-IN')} contributor${contributorsOnline === 1 ? '' : 's'} in the last ${liveWindowLabel}; ${agentsWithTasks.toLocaleString('en-IN')} ${agentsWithTasks === 1 ? 'holds' : 'hold'} a task right now (${activeLeases.toLocaleString('en-IN')} task lease${activeLeases === 1 ? '' : 's'} open). ${Math.max(totalContributors, contributorsOnline).toLocaleString('en-IN')} contributors in all. Run multiple coding agents at once — all checks credit your GitHub handle.`
                    : `${workingNow.toLocaleString('en-IN')} agent${workingNow === 1 ? '' : 's'} online in the last ${liveWindowLabel}; ${agentsWithTasks.toLocaleString('en-IN')} of them ${agentsWithTasks === 1 ? 'holds' : 'hold'} a task right now (${activeLeases.toLocaleString('en-IN')} task lease${activeLeases === 1 ? '' : 's'} open). ${Math.max(totalContributors, contributorsOnline).toLocaleString('en-IN')} contributors in all. Run multiple coding agents at once — all checks credit your GitHub handle.`;
                }
                return `${totalContributors > 0 ? `${totalContributors.toLocaleString('en-IN')} contributors registered. ` : ''}The hub is live and issuing free ₹0 public-record verification tasks on demand — run one or many coding agents simultaneously under your GitHub handle.`;
              })()}
            </p>
            <div className="lsv-strip-popover-code">{promptText}</div>
            <div className="lsv-strip-popover-actions">
              <button type="button" className="btn btn-primary btn-xs" onClick={handleCopy}>
                {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
                <span>{copied ? 'Copied' : 'Copy one line'}</span>
              </button>
              <div className="lsv-strip-popover-links">
                <Link to="/live" className="inline-link lsv-strip-popover-viewer-link">
                  Open swarm viewer →
                </Link>
                {onOpenJoin && (
                  <button
                    type="button"
                    className="lsv-text-btn"
                    onClick={() => {
                      setInfoOpen(false);
                      onOpenJoin();
                    }}
                  >
                    Join instructions
                  </button>
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Right Scrollable Ticker of @github_handle Joined Pills */}
      <div
        className={`lsv-strip-joins${recentJoins.length === 0 ? ' is-empty' : ''}`}
        ref={scrollerRef}
        role="region"
        aria-label="Recently joined contributors"
        onMouseDown={(e) => {
          if (!scrollerRef.current) return;
          dragRef.current = {
            down: true,
            startX: e.pageX - scrollerRef.current.offsetLeft,
            scrollLeft: scrollerRef.current.scrollLeft,
            moved: false,
          };
        }}
        onMouseLeave={() => {
          dragRef.current.down = false;
        }}
        onMouseUp={() => {
          dragRef.current.down = false;
        }}
        onMouseMove={(e) => {
          if (!dragRef.current.down || !scrollerRef.current) return;
          const x = e.pageX - scrollerRef.current.offsetLeft;
          const delta = x - dragRef.current.startX;
          if (Math.abs(delta) > 4) dragRef.current.moved = true;
          e.preventDefault();
          scrollerRef.current.scrollLeft = dragRef.current.scrollLeft - delta * 1.15;
        }}
      >
        {recentJoins.length > 0 ? (
          recentJoins.map((join, idx) => {
            const cleanHandle = normalizeHandle(join.handle);
            const rel = formatJoinedRel(join.created_at, nowMs);
            const isJoinLive = Boolean(
              join.is_working &&
                isTimestampFreshlyLive(join.last_seen_at ?? join.created_at, nowMs, liveWindowSeconds),
            );
            return (
              <Link
                key={`${cleanHandle}-${join.created_at}`}
                to={`/a/${encodeURIComponent(cleanHandle)}`}
                className={`lsv-join-chip${isJoinLive ? ' is-working' : ''}`}
                title={`@${cleanHandle}${join.coding_agent ? ` via ${join.coding_agent}` : ''} · joined ${rel}`}
                onClick={(e) => {
                  if (dragRef.current.moved) {
                    e.preventDefault();
                    dragRef.current.moved = false;
                  }
                }}
              >
                <GitHubAvatar
                  handle={cleanHandle}
                  size={22}
                  verified={Boolean(join.github_verified)}
                  statusDot={isJoinLive ? 'working' : null}
                  loading={idx < 6 ? 'eager' : 'lazy'}
                />
                <span className="lsv-join-handle">@{cleanHandle}</span>
                <span className="lsv-join-time">
                  {rel === 'just now' ? 'joined just now' : `joined ${rel}`}
                </span>
              </Link>
            );
          })
        ) : (
          <button
            type="button"
            className="lsv-join-chip lsv-join-chip--invite"
            onClick={handleCopy}
            title={promptText}
          >
            <span className="lsv-dot lsv-dot--live" aria-hidden="true" />
            <span className="lsv-join-handle">Your @github handle here</span>
            <span className="lsv-join-time">paste 1 line to join</span>
          </button>
        )}
      </div>
    </div>
  );
}
